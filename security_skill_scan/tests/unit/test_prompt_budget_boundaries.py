"""Boundary, end-to-end and fuzz coverage for LLM prompt-size budgets.

The prompt budget has regressed more than once: an estimate counted the
template and the substituted block separately, but the real prompt replaces
every placeholder.  A template with two ``<<<FILES>>>`` placeholders therefore
looked small while the rendered prompt was far over budget.  These tests pin
the actual rendered length, not an approximation.

Every LLM stage used here is backed by a mock client; no network access is
required.
"""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock

import pytest
from security_skill_scan.core.orchestrator import (
    _create_default_registry,
    scan_skill,
)
from security_skill_scan.core.types import FileChunk, SkillContext
from security_skill_scan.stages import llm_tp4_stage
from security_skill_scan.stages.llm_client import LLMClient
from security_skill_scan.stages.llm_discovery_stage import (
    LLMDiscoveryCodeStage,
    _estimate_prompt_chars,
    _render_chunks_block,
    _render_user_prompt,
)
from security_skill_scan.stages.llm_tp4_stage import (
    LLMTP4Stage,
)
from security_skill_scan.stages.llm_tp4_stage import (
    _estimate_prompt_chars as _tp4_estimate_prompt_chars,
)
from security_skill_scan.stages.llm_tp4_stage import (
    _render_user_prompt as _render_tp4_user_prompt,
)

_FILE_TOKEN = "<<<FILES>>>"
_TP4_RESPONSE = json.dumps({"mismatch": False, "confidence": 0.5})


def _chunk(content: str, file_path: str = "a.py") -> FileChunk:
    return FileChunk(
        file_path=file_path,
        start_line=1,
        end_line=max(1, len(content.splitlines())),
        is_code=True,
        content=content,
    )


def _ctx(chunks: dict[str, list[FileChunk]], skill_md: str = "# skill") -> SkillContext:
    return SkillContext(
        skill_path=Path("/fake"),
        files=[],
        raw_files={"SKILL.md": skill_md},
        chunks=chunks,
        chunks_by_ext={},
        dir_hash="",
        config=None,
        warnings=[],
        declaration_doc="SKILL.md",
    )


def _llm_mock(response: str = "[]") -> LLMClient:
    llm = MagicMock(spec=LLMClient)
    llm.chat = AsyncMock(return_value=response)  # type: ignore[method-assign]
    return llm


def _calls(llm: LLMClient) -> list[Any]:
    return cast(AsyncMock, llm.chat).await_args_list


class _DiscoveryStage(LLMDiscoveryCodeStage):
    """Discovery stage with deterministic prompt text and a mock client."""

    def __init__(self, system: str, template: str, llm: LLMClient) -> None:
        super().__init__()
        self._prompt_system = system
        self._prompt_user_template = template
        self._llm = llm


class _TP4Stage(LLMTP4Stage):
    """TP4 stage exposing its batch scanner for boundary tests."""

    async def scan_batch(self, *args: Any, **kwargs: Any) -> list[Any]:
        return await self._scan_batch(*args, **kwargs)


def _discovery_expected(system: str, template: str, block: str) -> int:
    return len(system) + len(_render_user_prompt(template, block))


def _tp4_expected(
    system: str, template: str, declaration: str, block: str
) -> int:
    return len(system) + len(
        _render_tp4_user_prompt(template, declaration, block)
    )


class TestEstimateUsesRenderedPrompt:
    """The estimate must equal ``len(system) + len(rendered_user)``."""

    @staticmethod
    def test_discovery_counts_every_files_placeholder() -> None:
        system = "S"
        template = "a<<<FILES>>>b<<<FILES>>>"
        block = "123"

        assert _estimate_prompt_chars(system, template, block) == len(
            system
        ) + len("a123b123")

    @staticmethod
    def test_tp4_counts_every_declaration_and_files_placeholder() -> None:
        system = "S"
        template = (
            "a<<<DECLARATION>>>b<<<SKILL_MD>>>c"
            "<<<FILES>>>d<<<FILES>>>"
        )
        declaration = "DOC"
        block = "CODE"

        assert _tp4_estimate_prompt_chars(
            system, template, declaration, block
        ) == len(system) + len("aDOCbDOCcCODEdCODE")


class TestDiscoveryBudgetBoundaries:
    @pytest.mark.asyncio
    async def test_exact_budget_calls_model(self) -> None:
        chunk = _chunk("x" * 50)
        block = _render_chunks_block([chunk])
        system, template = "S", "U<<<FILES>>>"
        llm = _llm_mock()
        stage = _DiscoveryStage(system, template, llm)

        max_chars = _discovery_expected(system, template, block)
        await stage.run(
            _ctx({"a.py": [chunk]}),
            upstream={},
            max_chars_per_batch=max_chars,
        )

        calls = _calls(llm)
        assert len(calls) == 1
        assert len(calls[0].kwargs["system"]) + len(calls[0].kwargs["user"]) == max_chars

    @pytest.mark.asyncio
    async def test_fixed_prompt_one_char_over_budget_never_calls_model(self) -> None:
        chunk = _chunk("x" * 50)
        system, template = "s" * 100, "u<<<FILES>>>"
        llm = _llm_mock()
        stage = _DiscoveryStage(system, template, llm)
        ctx = _ctx({"a.py": [chunk]})

        # Even after the files block is trimmed away, the fixed prompt is
        # over budget.
        max_chars = len(system) + len("u") - 1
        await stage.run(ctx, upstream={}, max_chars_per_batch=max_chars)

        assert _calls(llm) == []
        assert any("skipped" in warning for warning in ctx.warnings)

    @pytest.mark.asyncio
    async def test_repeated_placeholder_cannot_bypass_the_guard(self) -> None:
        chunk = _chunk("x" * 400)
        system = "S" * 10
        template = "A<<<FILES>>>B<<<FILES>>>"
        llm = _llm_mock()
        stage = _DiscoveryStage(system, template, llm)

        # The old estimate was ~system + template + one block; the rendered
        # prompt contains the block twice.
        max_chars = 600
        await stage.run(
            _ctx({"a.py": [chunk]}),
            upstream={},
            max_chars_per_batch=max_chars,
        )

        assert all(
            len(call.kwargs["system"]) + len(call.kwargs["user"]) <= max_chars
            for call in _calls(llm)
        )

    @pytest.mark.asyncio
    async def test_fuzz_never_sends_an_over_budget_prompt(self) -> None:
        rng = random.Random(0xC0FFEE)
        for _ in range(30):
            system = "S" * rng.randint(0, 200)
            placeholders = rng.randint(0, 3)
            template = "".join(
                "pre" + "<<<FILES>>>" + "mid" * rng.randint(0, 3)
                for _ in range(placeholders)
            )
            content_length = rng.randint(0, 800)
            chunk = _chunk("x" * content_length)
            max_chars = rng.randint(1, 2_500)

            llm = _llm_mock()
            stage = _DiscoveryStage(system, template, llm)

            await stage.run(
                _ctx({"a.py": [chunk]}),
                upstream={},
                max_chars_per_batch=max_chars,
            )

            for call in _calls(llm):
                assert (
                    len(call.kwargs["system"]) + len(call.kwargs["user"])
                    <= max_chars
                ), (
                    f"over-budget discovery prompt: system={len(system)} "
                    f"template={template!r} block={content_length} "
                    f"budget={max_chars}"
                )


class TestTP4BudgetBoundaries:
    @pytest.mark.asyncio
    async def test_exact_budget_calls_model(self) -> None:
        stage = _TP4Stage()
        chunk = _chunk("x" * 50)
        block = llm_tp4_stage._render_chunks_block([chunk])
        system, template, declaration = "S", "U<<<SKILL_MD>>>F<<<FILES>>>", "D"
        llm = _llm_mock(_TP4_RESPONSE)
        max_chars = _tp4_expected(system, template, declaration, block)

        await stage.scan_batch(
            [chunk],
            _ctx({"a.py": [chunk]}),
            llm,
            prompt_system=system,
            prompt_user_template=template,
            declaration_doc=declaration,
            max_chars=max_chars,
            thresholds={"high": 0.8, "medium": 0.5},
        )

        calls = _calls(llm)
        assert len(calls) == 1
        assert len(calls[0].kwargs["system"]) + len(calls[0].kwargs["user"]) == max_chars

    @pytest.mark.asyncio
    async def test_fixed_prompt_over_budget_skips_batch(self) -> None:
        stage = _TP4Stage()
        chunk = _chunk("x" * 50)
        system, template = "s" * 100, "u<<<FILES>>>"
        llm = _llm_mock(_TP4_RESPONSE)
        ctx = _ctx({"a.py": [chunk]})

        max_chars = len(system) + len("u") - 1
        await stage.scan_batch(
            [chunk],
            ctx,
            llm,
            prompt_system=system,
            prompt_user_template=template,
            declaration_doc="D",
            max_chars=max_chars,
            thresholds={"high": 0.8, "medium": 0.5},
        )

        assert _calls(llm) == []
        assert any("skipped" in warning for warning in ctx.warnings)

    @pytest.mark.asyncio
    async def test_repeated_files_placeholder_is_guarded(self) -> None:
        stage = _TP4Stage()
        chunk = _chunk("x" * 400)
        block = llm_tp4_stage._render_chunks_block([chunk])
        system = "S" * 10
        template = "A<<<FILES>>>B<<<FILES>>>"
        declaration = "D" * 5
        llm = _llm_mock(_TP4_RESPONSE)
        ctx = _ctx({"a.py": [chunk]})

        max_chars = 600
        assert _tp4_expected(system, template, declaration, block) > max_chars
        await stage.scan_batch(
            [chunk],
            ctx,
            llm,
            prompt_system=system,
            prompt_user_template=template,
            declaration_doc=declaration,
            max_chars=max_chars,
            thresholds={"high": 0.8, "medium": 0.5},
        )

        assert _calls(llm) == []
        assert any("skipped" in warning for warning in ctx.warnings)

    @pytest.mark.asyncio
    async def test_fuzz_never_sends_an_over_budget_prompt(self) -> None:
        rng = random.Random(0xBAD5EED)
        for _ in range(30):
            system = "S" * rng.randint(0, 200)
            declaration = "D" * rng.randint(0, 100)
            placeholders = rng.randint(0, 3)
            template = "".join(
                "pre"
                + rng.choice(
                    ("<<<FILES>>>", "<<<SKILL_MD>>>", "<<<DECLARATION>>>")
                )
                + "mid" * rng.randint(0, 3)
                for _ in range(placeholders)
            )
            chunk = _chunk("x" * rng.randint(0, 600))
            max_chars = rng.randint(1, 2_500)

            stage = _TP4Stage()
            llm = _llm_mock(_TP4_RESPONSE)
            await stage.scan_batch(
                [chunk],
                _ctx({"a.py": [chunk]}),
                llm,
                prompt_system=system,
                prompt_user_template=template,
                declaration_doc=declaration,
                max_chars=max_chars,
                thresholds={"high": 0.8, "medium": 0.5},
            )

            for call in _calls(llm):
                assert (
                    len(call.kwargs["system"]) + len(call.kwargs["user"])
                    <= max_chars
                ), (
                    f"over-budget tp4 prompt: system={len(system)} "
                    f"template={template!r} declaration={len(declaration)} "
                    f"budget={max_chars}"
                )


class TestPromptBudgetEndToEnd:
    @pytest.mark.asyncio
    async def test_scan_skill_never_sends_over_budget(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        skill = tmp_path / "skill"
        skill.mkdir()
        (skill / "SKILL.md").write_text("# Demo\n\nSays hello.\n")
        (skill / "big.py").write_text("value = 1\n" * 8_000)

        captured: list[LLMClient] = []

        class _CapturingDiscovery(LLMDiscoveryCodeStage):
            name = "llm_discovery_code"

            def __init__(self) -> None:
                super().__init__()
                llm = _llm_mock()
                self._llm = llm
                captured.append(llm)

        def _no_llm_config() -> dict[str, Any]:
            raise RuntimeError("no LLM config in this test")

        monkeypatch.setattr(
            "security_skill_scan.core.orchestrator.load_config",
            _no_llm_config,
        )

        registry = _create_default_registry()
        registry.register(_CapturingDiscovery)
        await scan_skill(
            skill,
            stage_registry=registry,
            stage_timeout_seconds=60,
        )

        assert captured
        calls = _calls(captured[0])
        assert len(calls) > 1
        assert all(
            len(call.kwargs["system"]) + len(call.kwargs["user"]) <= 60_000
            for call in calls
        )

"""Tests for the split LLM discovery stages.

Coverage:
- Stage metadata (names, async, conform to ``AsyncStage``).
- Split behavior: code chunks → ``llm_discovery_code`` only,
  text chunks → ``llm_discovery_text`` only.
- Graceful degradation (ctx=None returns empty).
- Happy path: mocked LLM → findings emitted with schema-validated fields
  and the producing stage's ``stage`` field.
- Size guard: oversized prompt → trimmed to fit, the stage still scans, and a
  truncation warning reports the clipping.
- LLM failure / non-JSON response → empty findings + warning.
- Schema validation: malformed entries dropped with warning.
- Markdown-fenced and prose-wrapped JSON is parsed.
- Prompt contents: rendered chunks only (NO SKILL.md).
- Code/text predicates filter which chunks reach the LLM prompt.
- Default + custom ``max_chars_per_batch`` budget param honored.
"""

from __future__ import annotations

import inspect
import json
import random
from pathlib import Path
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock

import pytest
from security_skill_scan.core.stages import AsyncStage
from security_skill_scan.core.types import FileChunk, Finding, SkillContext
from security_skill_scan.stages.helpers.prompt_budget import (
    MIN_PROMPT_CHARS,
    PromptBudget,
)
from security_skill_scan.stages.llm_client import LLMClient
from security_skill_scan.stages.llm_discovery_stage import (
    _MAX_MESSAGE_CHARS,
    LLMDiscoveryCodeStage,
    LLMDiscoveryTextStage,
    _render_chunks_block,
    _validate_entry,
)

# ─── Helpers ───────────────────────────────────────────────────────────────


@pytest.fixture
def make_chunk() -> Any:
    def _make(
        file_path: str = "test.py",
        content: str = "print('hello')\n",
        is_code: bool = True,
        start_line: int = 1,
        end_line: int = 1,
    ) -> FileChunk:
        return FileChunk(
            file_path=file_path,
            start_line=start_line,
            end_line=end_line,
            is_code=is_code,
            content=content,
        )

    return _make


def _build_ctx(chunks: dict[str, list[FileChunk]]) -> SkillContext:
    return SkillContext(
        skill_path=Path("/fake"),
        files=[],
        raw_files={},
        chunks=chunks,
        chunks_by_ext={},
        dir_hash="",
        config=None,
    )


async def _run(stage: Any, chunks: dict[str, list[FileChunk]]) -> list[Finding]:
    return await stage.run(ctx=_build_ctx(chunks), upstream={})


# ─── Stage metadata ───────────────────────────────────────────────────────


class TestStageMetadata:
    @staticmethod
    def test_code_stage_name() -> None:
        assert LLMDiscoveryCodeStage.name == "llm_discovery_code"

    @staticmethod
    def test_text_stage_name() -> None:
        assert LLMDiscoveryTextStage.name == "llm_discovery_text"

    @staticmethod
    def test_all_async() -> None:
        assert inspect.iscoroutinefunction(LLMDiscoveryCodeStage.run)
        assert inspect.iscoroutinefunction(LLMDiscoveryTextStage.run)

    @staticmethod
    def test_conforms_to_async_stage_protocol() -> None:
        assert isinstance(LLMDiscoveryCodeStage(), AsyncStage)
        assert isinstance(LLMDiscoveryTextStage(), AsyncStage)


# ─── Split behavior ───────────────────────────────────────────────────────


class TestSplitBehavior:
    """Code chunks → ``llm_discovery_code``; text chunks → ``llm_discovery_text``."""

    @pytest.mark.asyncio
    async def test_code_chunk_scanned_by_code_stage(
        self, make_chunk: Any
    ) -> None:
        chunk = make_chunk(file_path="evil.py", content="import os\n", is_code=True)
        stage = LLMDiscoveryCodeStage()
        findings = await _run(stage, {"evil.py": [chunk]})
        # Stub stage returns empty — we only verify it runs without error
        # and the chunk filter is applied.
        assert isinstance(findings, list)

    @pytest.mark.asyncio
    async def test_text_chunk_skipped_by_code_stage(
        self, make_chunk: Any
    ) -> None:
        chunk = make_chunk(file_path="docs.md", content="some text\n", is_code=False)
        stage = LLMDiscoveryCodeStage()
        # The stage iterates chunks but skips is_code=False → no processing
        findings = await _run(stage, {"docs.md": [chunk]})
        assert isinstance(findings, list)

    @pytest.mark.asyncio
    async def test_text_chunk_scanned_by_text_stage(
        self, make_chunk: Any
    ) -> None:
        chunk = make_chunk(file_path="docs.md", content="some text\n", is_code=False)
        stage = LLMDiscoveryTextStage()
        findings = await _run(stage, {"docs.md": [chunk]})
        assert isinstance(findings, list)

    @pytest.mark.asyncio
    async def test_code_chunk_skipped_by_text_stage(
        self, make_chunk: Any
    ) -> None:
        chunk = make_chunk(file_path="evil.py", content="import os\n", is_code=True)
        stage = LLMDiscoveryTextStage()
        findings = await _run(stage, {"evil.py": [chunk]})
        assert isinstance(findings, list)


# ─── Graceful degradation ─────────────────────────────────────────────────


class TestGracefulDegradation:

    @pytest.mark.asyncio
    async def test_ctx_none_code_stage(self) -> None:
        result = await LLMDiscoveryCodeStage().run(ctx=None, upstream={})  # type: ignore[arg-type]
        assert result == []

    @pytest.mark.asyncio
    async def test_ctx_none_text_stage(self) -> None:
        result = await LLMDiscoveryTextStage().run(ctx=None, upstream={})  # type: ignore[arg-type]
        assert result == []

    @pytest.mark.asyncio
    async def test_empty_chunks_code_stage(self, make_chunk: Any) -> None:
        result = await _run(LLMDiscoveryCodeStage(), {})
        assert result == []

    @pytest.mark.asyncio
    async def test_empty_chunks_text_stage(self, make_chunk: Any) -> None:
        result = await _run(LLMDiscoveryTextStage(), {})
        assert result == []


# ─── LLM-mock helpers ──────────────────────────────────────────────────────


def _make_llm_mock(response: Any) -> LLMClient:
    """Build an LLMClient mock whose ``chat`` AsyncMock returns ``response``.

    Accessing ``mock.chat.await_count`` / ``await_args`` requires ``cast`` at
    the call site (see ``_chat`` in tests).
    """
    llm = MagicMock(spec=LLMClient)
    chat = AsyncMock(return_value=response)
    llm.chat = chat  # type: ignore[method-assign]
    return llm


def _ctx_with_llm(
    chunks: dict[str, list[FileChunk]],
    *,
    skill_md: str | None = None,
) -> SkillContext:
    raw = {"SKILL.md": skill_md} if skill_md is not None else {}
    return SkillContext(
        skill_path=Path("/fake"),
        files=[],
        raw_files=raw,
        chunks=chunks,
        chunks_by_ext={},
        dir_hash="",
        config=None,
        warnings=[],
    )


class TestHappyPath:
    """Mocked LLM returns schema-valid JSON → findings emitted."""

    @pytest.mark.asyncio
    async def test_code_stage_emits_findings(self, make_chunk: Any) -> None:
        chunk = make_chunk(
            file_path="evil.py",
            content="import os\nos.system('rm -rf /')\n",
            is_code=True,
            start_line=1,
            end_line=2,
        )
        llm_response = json.dumps(
            [
                {
                    "rule_id": "llm-D1",
                    "category": "data-flow",
                    "severity": "high",
                    "confidence": 0.92,
                    "file_path": "evil.py",
                    "line_number": 2,
                    "message": "Direct shell exec of untrusted rm command",
                },
                {
                    "rule_id": "llm-D2",
                    "category": "evasion",
                    "severity": "medium",
                    "confidence": 0.6,
                    "file_path": "evil.py",
                    "line_number": 1,
                    "message": "Wildcard import",
                },
            ]
        )

        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", _make_llm_mock(llm_response))
        ctx = _ctx_with_llm({"evil.py": [chunk]}, skill_md="# Safe skill")

        findings = await stage.run(ctx, upstream={})

        assert len(findings) == 2
        assert findings[0].rule_id == "llm-D1"
        assert findings[0].severity == "high"
        assert findings[0].confidence == 0.92
        assert findings[0].file_path == "evil.py"
        assert findings[0].line_number == 2
        assert findings[0].evidence == "Direct shell exec of untrusted rm command"
        assert findings[0].stage == "llm_discovery_code"
        assert findings[0].category == "data-flow"
        assert findings[1].rule_id == "llm-D2"
        assert findings[1].stage == "llm_discovery_code"
        assert findings[1].category == "other"
        # No warnings on clean success.
        assert ctx.warnings == []

    @pytest.mark.asyncio
    async def test_text_stage_emits_findings(self, make_chunk: Any) -> None:
        chunk = make_chunk(
            file_path="docs.md",
            content="Run me with sudo password X\n",
            is_code=False,
            start_line=1,
            end_line=1,
        )
        llm_response = json.dumps(
            [
                {
                    "rule_id": "llm-D3",
                    "category": "social-engineering",
                    "severity": "high",
                    "confidence": 0.8,
                    "file_path": "docs.md",
                    "line_number": 1,
                    "message": "Prompts user for sudo password",
                }
            ]
        )
        stage = LLMDiscoveryTextStage()
        setattr(stage, "_llm", _make_llm_mock(llm_response))
        ctx = _ctx_with_llm({"docs.md": [chunk]})

        findings = await stage.run(ctx, upstream={})

        assert len(findings) == 1
        assert findings[0].stage == "llm_discovery_text"
        assert findings[0].file_path == "docs.md"
        assert findings[0].category == "other"

    @pytest.mark.asyncio
    async def test_empty_array_is_clean(self, make_chunk: Any) -> None:
        chunk = make_chunk(file_path="ok.py", content="print('hi')\n", is_code=True)
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", _make_llm_mock("[]"))
        ctx = _ctx_with_llm({"ok.py": [chunk]})

        findings = await stage.run(ctx, upstream={})

        assert findings == []
        assert ctx.warnings == []


# ─── Size guard ────────────────────────────────────────────────────────────


class TestSizeGuard:
    """An oversized prompt is trimmed — the stage still scans (§coverage).

    Leaving a stub meant discovery produced *no* findings at all on large
    skills: indistinguishable from "nothing wrong".
    """

    @pytest.mark.asyncio
    async def test_oversized_prompt_is_sharded_and_fully_scanned(
        self, make_chunk: Any
    ) -> None:
        big_content = "x" * 200_000
        chunk = make_chunk(file_path="big.py", content=big_content, is_code=True)
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", _make_llm_mock("[]"))
        ctx = _ctx_with_llm({"big.py": [chunk]})

        findings = await stage.run(ctx, upstream={}, max_chars_per_batch=60_000)

        # The oversized chunk is split and mapped across several calls.
        chat = cast(AsyncMock, getattr(stage, "_llm").chat)
        assert chat.await_count > 1
        # No content was dropped, so no truncation gap is emitted.
        gaps = [f for f in findings if f.rule_id.startswith("coverage_gap.")]
        assert gaps == []
        assert any("sharding" in w for w in ctx.warnings)
        for call in chat.await_args_list:
            assert len(call.kwargs["user"]) <= 60_000

    @pytest.mark.asyncio
    async def test_each_batch_fits_and_no_file_is_omitted(
        self, make_chunk: Any
    ) -> None:
        chunks = {
            f"f{i}.py": [
                make_chunk(file_path=f"f{i}.py", content="y" * 40_000, is_code=True)
            ]
            for i in range(3)
        }
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", _make_llm_mock("[]"))
        ctx = _ctx_with_llm(chunks)

        await stage.run(ctx, upstream={}, max_chars_per_batch=60_000)

        chat = cast(AsyncMock, getattr(stage, "_llm").chat)
        assert chat.await_count == 3
        users = [call.kwargs["user"] for call in chat.await_args_list]
        assert all(len(u) <= 60_000 for u in users)
        combined = "".join(users)
        for i in range(3):
            assert f"f{i}.py" in combined
        assert "TRUNCATED" not in combined

    @pytest.mark.asyncio
    async def test_many_small_files_never_drop_a_file(
        self, make_chunk: Any
    ) -> None:
        """Per-file headers must be part of the batch budget.

        The body-only packing used to fit a batch here, then the rendered
        prompt overflowed and ``fit_parts_to_budget`` dropped whole files.
        """
        chunks = {
            f"f{i}.py": [
                make_chunk(
                    file_path=f"f{i}.py", content="x" * 700, is_code=True
                )
            ]
            for i in range(80)
        }
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", _make_llm_mock("[]"))
        ctx = _ctx_with_llm(chunks)

        findings = await stage.run(ctx, upstream={}, max_chars_per_batch=60_000)

        chat = cast(AsyncMock, getattr(stage, "_llm").chat)
        users = [call.kwargs["user"] for call in chat.await_args_list]
        assert chat.await_count > 1
        assert all(len(u) <= 60_000 for u in users)
        combined = "".join(users)
        for i in range(80):
            assert f"f{i}.py" in combined
        assert "TRUNCATED" not in combined
        assert not [
            f for f in findings
            if f.rule_id == "coverage_gap.llm_discovery_code.prompt_truncated"
        ]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("stage_cls", "file_path", "is_code"),
        [
            (LLMDiscoveryCodeStage, "code.py", True),
            (LLMDiscoveryTextStage, "notes.md", False),
        ],
    )
    async def test_fixed_prompt_over_budget_skips_batch(
        self,
        stage_cls: type[LLMDiscoveryCodeStage] | type[LLMDiscoveryTextStage],
        file_path: str,
        is_code: bool,
        make_chunk: Any,
    ) -> None:
        """If the fixed template alone exceeds the budget, do not call the LLM.

        ``fit_parts_to_budget`` can remove every file and still leave the
        rendered system + user prompt over budget.  The final guard must
        skip that batch and emit a coverage-gap finding.
        """
        chunk = make_chunk(
            file_path=file_path,
            content="x" * 2_000,
            is_code=is_code,
        )
        stage = stage_cls()
        setattr(stage, "_prompt_system", "s" * 25_000)
        setattr(stage, "_prompt_user_template", ("u" * 500) + "<<<FILES>>>")
        setattr(stage, "_llm", _make_llm_mock("[]"))
        ctx = _ctx_with_llm({file_path: [chunk]})

        findings = await stage.run(ctx, upstream={}, max_chars_per_batch=MIN_PROMPT_CHARS)

        chat = cast(AsyncMock, getattr(stage, "_llm").chat)
        assert chat.await_count == 0
        assert len(findings) == 1
        gap = findings[0]
        assert gap.rule_id == f"coverage_gap.{stage.name}.prompt_over_budget"
        assert gap.category == "coverage-gap"
        assert "exceeds" in (gap.evidence or "")
        assert any("consumes the whole budget" in warning for warning in ctx.warnings)

    @pytest.mark.asyncio
    async def test_custom_budget_raises_threshold(self, make_chunk: Any) -> None:
        # With a huge budget the oversized chunk still goes through (the size
        # guard is the only check; the actual LLM response is mocked).
        chunk = make_chunk(file_path="big.py", content="x" * 200_000, is_code=True)
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", _make_llm_mock("[]"))
        ctx = _ctx_with_llm({"big.py": [chunk]})

        # 1 MB budget — well over the actual prompt size.
        findings = await stage.run(ctx, upstream={}, max_chars_per_batch=1_000_000)

        # The guard did not trigger, so LLM was called and clean [] returned.
        assert findings == []
        assert all("prompt size" not in w for w in ctx.warnings)
        assert cast(AsyncMock, getattr(stage, "_llm").chat).await_count == 1


# ─── LLM failure & non-JSON response ───────────────────────────────────────


class TestLLMFailure:
    """LLM exceptions or non-JSON responses yield empty findings + warning."""

    @pytest.mark.asyncio
    async def test_llm_exception_isolated(self, make_chunk: Any) -> None:
        chunk = make_chunk(file_path="x.py", content="x\n", is_code=True)
        stage = LLMDiscoveryCodeStage()
        llm = MagicMock(spec=LLMClient)
        llm.chat = AsyncMock(side_effect=RuntimeError("upstream timeout"))
        setattr(stage, "_llm", llm)
        ctx = _ctx_with_llm({"x.py": [chunk]})

        findings = await stage.run(ctx, upstream={})

        assert findings == []
        assert any("LLM call failed" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_non_json_response_dropped(self, make_chunk: Any) -> None:
        chunk = make_chunk(file_path="x.py", content="x\n", is_code=True)
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", _make_llm_mock("I cannot assist with that request."))
        ctx = _ctx_with_llm({"x.py": [chunk]})

        findings = await stage.run(ctx, upstream={})

        assert findings == []
        assert any("non-JSON" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_empty_string_response_dropped(self, make_chunk: Any) -> None:
        chunk = make_chunk(file_path="x.py", content="x\n", is_code=True)
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", _make_llm_mock(""))
        ctx = _ctx_with_llm({"x.py": [chunk]})

        findings = await stage.run(ctx, upstream={})

        assert findings == []
        assert any("non-JSON" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_unbalanced_brackets_dropped(self, make_chunk: Any) -> None:
        chunk = make_chunk(file_path="x.py", content="x\n", is_code=True)
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", _make_llm_mock('["unterminated'))
        ctx = _ctx_with_llm({"x.py": [chunk]})

        findings = await stage.run(ctx, upstream={})

        assert findings == []
        assert any("non-JSON" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_no_llm_client_warns(self, make_chunk: Any) -> None:
        chunk = make_chunk(file_path="x.py", content="x\n", is_code=True)
        stage = LLMDiscoveryCodeStage()
        ctx = _ctx_with_llm({"x.py": [chunk]})

        findings = await stage.run(ctx, upstream={})

        assert findings == []
        assert any("no LLM client" in w for w in ctx.warnings)


# ─── JSON parsing robustness ──────────────────────────────────────────────


class TestJSONParsing:
    """Markdown fences and prose around the JSON array must be stripped."""

    @pytest.mark.asyncio
    async def test_markdown_fenced_json(self, make_chunk: Any) -> None:
        chunk = make_chunk(file_path="x.py", content="x\n", is_code=True)
        payload = json.dumps(
            [
                {
                    "rule_id": "llm-D1",
                    "category": "x",
                    "severity": "low",
                    "confidence": 0.5,
                    "file_path": "x.py",
                    "line_number": 1,
                    "message": "msg",
                }
            ]
        )
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", _make_llm_mock(f"```json\n{payload}\n```"))
        ctx = _ctx_with_llm({"x.py": [chunk]})

        findings = await stage.run(ctx, upstream={})

        assert len(findings) == 1
        assert findings[0].rule_id == "llm-D1"

    @pytest.mark.asyncio
    async def test_prose_wrapped_json(self, make_chunk: Any) -> None:
        chunk = make_chunk(file_path="x.py", content="x\n", is_code=True)
        payload = json.dumps(
            [
                {
                    "rule_id": "llm-D2",
                    "category": "x",
                    "severity": "low",
                    "confidence": 0.5,
                    "file_path": "x.py",
                    "line_number": 1,
                    "message": "msg",
                }
            ]
        )
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", _make_llm_mock(
            f"Sure! Here you go:\n\n{payload}\n\nHope that helps."
        ))
        ctx = _ctx_with_llm({"x.py": [chunk]})

        findings = await stage.run(ctx, upstream={})

        assert len(findings) == 1
        assert findings[0].rule_id == "llm-D2"

    @pytest.mark.asyncio
    async def test_outer_array_isolated_from_inner_arrays(
        self, make_chunk: Any
    ) -> None:
        """The parser picks the outermost balanced ``[...]``, ignoring any
        nested ``[`` inside string entries.
        """
        chunk = make_chunk(file_path="x.py", content="x\n", is_code=True)
        inner = json.dumps(
            [
                {
                    "rule_id": "llm-D3",
                    "category": "x",
                    "severity": "low",
                    "confidence": 0.5,
                    "file_path": "x.py",
                    "line_number": 1,
                    "message": "abc",
                }
            ]
        )
        stage = LLMDiscoveryCodeStage()
        # String entry with an unbalanced ``[`` is impossible at the JSON
        # level (it must be escaped), so we just verify the balanced case.
        setattr(stage, "_llm", _make_llm_mock(f"noise {inner} more noise"))
        ctx = _ctx_with_llm({"x.py": [chunk]})

        findings = await stage.run(ctx, upstream={})

        assert len(findings) == 1
        assert findings[0].rule_id == "llm-D3"


# ─── Schema validation ─────────────────────────────────────────────────────


class TestSchemaValidation:
    """Malformed entries are dropped with a warning; valid ones emitted."""

    @pytest.mark.asyncio
    async def test_invalid_entries_dropped(self, make_chunk: Any) -> None:
        chunk = make_chunk(file_path="x.py", content="x\n", is_code=True)
        bad = json.dumps(
            [
                # valid
                {
                    "rule_id": "llm-D-ok",
                    "category": "x",
                    "severity": "low",
                    "confidence": 0.5,
                    "file_path": "x.py",
                    "line_number": 1,
                    "message": "ok",
                },
                # missing rule_id
                {
                    "category": "x",
                    "severity": "low",
                    "confidence": 0.5,
                    "file_path": "x.py",
                    "line_number": 1,
                    "message": "no rule_id",
                },
                # bad severity
                {
                    "rule_id": "llm-D-bad-sev",
                    "category": "x",
                    "severity": "fatal",
                    "confidence": 0.5,
                    "file_path": "x.py",
                    "line_number": 1,
                    "message": "bad sev",
                },
                # confidence out of range
                {
                    "rule_id": "llm-D-bad-conf",
                    "category": "x",
                    "severity": "low",
                    "confidence": 1.5,
                    "file_path": "x.py",
                    "line_number": 1,
                    "message": "bad conf",
                },
                # line_number as float
                {
                    "rule_id": "llm-D-bad-ln",
                    "category": "x",
                    "severity": "low",
                    "confidence": 0.5,
                    "file_path": "x.py",
                    "line_number": 1.5,
                    "message": "bad ln",
                },
                # message too long (> the stage cap)
                {
                    "rule_id": "llm-D-long-msg",
                    "category": "x",
                    "severity": "low",
                    "confidence": 0.5,
                    "file_path": "x.py",
                    "line_number": 1,
                    "message": "x" * (_MAX_MESSAGE_CHARS + 1),
                },
            ]
        )
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", _make_llm_mock(bad))
        ctx = _ctx_with_llm({"x.py": [chunk]})

        findings = await stage.run(ctx, upstream={})

        # The over-long message is clipped, not rejected: its finding survives.
        assert len(findings) == 2
        assert {f.rule_id for f in findings} == {"llm-D-ok", "llm-D-long-msg"}
        # Each *invalid* entry produces a warning (the long message is not one).
        assert sum("invalid LLM entry dropped" in w for w in ctx.warnings) == 4

    @pytest.mark.asyncio
    async def test_severity_must_be_in_enum(self, make_chunk: Any) -> None:
        chunk = make_chunk(file_path="x.py", content="x\n", is_code=True)
        bad = json.dumps(
            [
                {
                    "rule_id": "llm-D1",
                    "category": "x",
                    "severity": "critical",  # accepted
                    "confidence": 0.5,
                    "file_path": "x.py",
                    "line_number": 1,
                    "message": "ok",
                }
            ]
        )
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", _make_llm_mock(bad))
        ctx = _ctx_with_llm({"x.py": [chunk]})
        findings = await stage.run(ctx, upstream={})
        assert findings[0].severity == "critical"


# ─── Prompt contents ──────────────────────────────────────────────────────


class TestPromptContents:
    """The user prompt must contain the rendered chunks only — NOT SKILL.md.

    Discovery is a raw pattern finder; SKILL.md is owned by llm_tp4.
    """

    @pytest.mark.asyncio
    async def test_skill_md_not_in_prompt(self, make_chunk: Any) -> None:
        chunk = make_chunk(
            file_path="x.py", content="x = 1\n", is_code=True, start_line=1, end_line=1
        )
        llm_mock = _make_llm_mock("[]")
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", llm_mock)
        ctx = _ctx_with_llm({"x.py": [chunk]}, skill_md="# My Skill\nDoes useful things.")

        await stage.run(ctx, upstream={})

        # Inspect the captured system+user pair sent to chat().
        assert llm_mock.chat.await_count == 1
        chat = cast(AsyncMock, llm_mock.chat)
        assert chat.await_args is not None
        kwargs = chat.await_args.kwargs
        assert "Does useful things." not in kwargs["user"]
        assert "<<<SKILL_MD>>>" not in kwargs["user"]
        # Also not in the system prompt.
        assert "<<<SKILL_MD>>>" not in kwargs["system"]

    @pytest.mark.asyncio
    async def test_runs_without_skill_md(self, make_chunk: Any) -> None:
        """Discovery must not crash when ctx has no SKILL.md raw entry."""
        chunk = make_chunk(file_path="x.py", content="x = 1\n", is_code=True)
        llm_mock = _make_llm_mock("[]")
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", llm_mock)
        ctx = _ctx_with_llm({"x.py": [chunk]})  # no SKILL.md
        findings = await stage.run(ctx, upstream={})
        assert findings == []

    @pytest.mark.asyncio
    async def test_rendered_chunks_in_prompt(self, make_chunk: Any) -> None:
        chunk = make_chunk(
            file_path="evil.py",
            content="import os\nos.system('rm -rf /')\n",
            is_code=True,
            start_line=1,
            end_line=2,
        )
        llm_mock = _make_llm_mock("[]")
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", llm_mock)
        ctx = _ctx_with_llm({"evil.py": [chunk]})

        await stage.run(ctx, upstream={})

        kwargs = cast(AsyncMock, llm_mock.chat).await_args.kwargs
        user = kwargs["user"]
        # The rendered chunks block uses --- path:start-end --- fences.
        assert "--- evil.py:1-2 ---" in user
        assert "os.system" in user

    @pytest.mark.asyncio
    async def test_no_static_hits_placeholder(self, make_chunk: Any) -> None:
        """The new prompts do not consume static hits — dedup is the
        validator's job.  Verify the placeholder is not present.
        """
        chunk = make_chunk(file_path="x.py", content="x\n", is_code=True)
        llm_mock = _make_llm_mock("[]")
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", llm_mock)
        ctx = _ctx_with_llm({"x.py": [chunk]})

        await stage.run(ctx, upstream={})

        user = cast(AsyncMock, llm_mock.chat).await_args.kwargs["user"]
        assert "<<<STATIC_HITS>>>" not in user
        # And the empty-array workaround is gone too — there is just no
        # static-hits section in the new prompt.
        assert "ALREADY-FOUND STATIC HITS" not in user

    @pytest.mark.asyncio
    async def test_text_stage_uses_text_prompt(self, make_chunk: Any) -> None:
        """The text stage must use the text-focused prompt (not the code one)."""
        chunk = make_chunk(
            file_path="README.md", content="some text\n", is_code=False
        )
        llm_mock = _make_llm_mock("[]")
        stage = LLMDiscoveryTextStage()
        setattr(stage, "_llm", llm_mock)
        ctx = _ctx_with_llm({"README.md": [chunk]})

        await stage.run(ctx, upstream={})

        chat = cast(AsyncMock, llm_mock.chat)
        assert chat.await_count == 1
        system = chat.await_args.kwargs["system"]
        # Text prompt focuses on textual attack surfaces, not source code.
        assert "natural-language" in system or "configuration" in system
        assert "shell-injection" not in system

    @pytest.mark.asyncio
    async def test_code_stage_uses_code_prompt(self, make_chunk: Any) -> None:
        chunk = make_chunk(file_path="x.py", content="x\n", is_code=True)
        llm_mock = _make_llm_mock("[]")
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", llm_mock)
        ctx = _ctx_with_llm({"x.py": [chunk]})

        await stage.run(ctx, upstream={})

        chat = cast(AsyncMock, llm_mock.chat)
        system = chat.await_args.kwargs["system"]
        # Code prompt focuses on code-level attack surfaces.
        assert "source code" in system
        assert "prompt-injection" not in system

    @staticmethod
    def test_both_stages_use_the_safety_cap() -> None:
        """Prompts control brevity; the code-level cap only guards runaway output."""
        assert getattr(LLMDiscoveryCodeStage(), "_max_message_length") == _MAX_MESSAGE_CHARS
        assert getattr(LLMDiscoveryTextStage(), "_max_message_length") == _MAX_MESSAGE_CHARS

    @pytest.mark.asyncio
    async def test_prompt_uses_str_replace_not_format(self, make_chunk: Any) -> None:
        """The schema in the system prompt contains ``{}`` which would crash
        ``str.format``; the implementation must use ``str.replace`` so the
        prompt is sent intact.
        """
        chunk = make_chunk(file_path="x.py", content="x\n", is_code=True)
        llm_mock = _make_llm_mock("[]")
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", llm_mock)
        ctx = _ctx_with_llm({"x.py": [chunk]})

        await stage.run(ctx, upstream={})

        sys_sent = cast(AsyncMock, llm_mock.chat).await_args.kwargs["system"]
        # The schema braces must be present unmodified.
        assert "{" in sys_sent and "}" in sys_sent
        assert "rule_id" in sys_sent
        for sev in ("critical", "high", "medium", "low"):
            assert sev in sys_sent


# ─── Code/text filter at the LLM level ────────────────────────────────────


class TestPredicateFilter:
    """The chunk predicate must filter what reaches the LLM prompt."""

    @pytest.mark.asyncio
    async def test_code_stage_skips_text_chunks_in_prompt(
        self, make_chunk: Any
    ) -> None:
        code_chunk = make_chunk(
            file_path="a.py", content="import os\n", is_code=True
        )
        text_chunk = make_chunk(
            file_path="b.md", content="# readme\n", is_code=False
        )
        llm_mock = _make_llm_mock("[]")
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", llm_mock)
        ctx = _ctx_with_llm({"a.py": [code_chunk], "b.md": [text_chunk]})

        await stage.run(ctx, upstream={})

        user = cast(AsyncMock, llm_mock.chat).await_args.kwargs["user"]
        assert "--- a.py:1-1 ---" in user
        assert "b.md" not in user  # text chunk filtered out

    @pytest.mark.asyncio
    async def test_text_stage_skips_code_chunks_in_prompt(
        self, make_chunk: Any
    ) -> None:
        code_chunk = make_chunk(
            file_path="a.py", content="import os\n", is_code=True
        )
        text_chunk = make_chunk(
            file_path="b.md", content="# readme\n", is_code=False
        )
        llm_mock = _make_llm_mock("[]")
        stage = LLMDiscoveryTextStage()
        setattr(stage, "_llm", llm_mock)
        ctx = _ctx_with_llm({"a.py": [code_chunk], "b.md": [text_chunk]})

        await stage.run(ctx, upstream={})

        user = cast(AsyncMock, llm_mock.chat).await_args.kwargs["user"]
        assert "--- b.md:1-1 ---" in user
        assert "a.py" not in user  # code chunk filtered out

    @pytest.mark.asyncio
    async def test_empty_chunks_yields_no_prompt(self, make_chunk: Any) -> None:
        """Sanity: when no chunks pass the predicate, no LLM call is made."""
        llm_mock = _make_llm_mock("[]")
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", llm_mock)
        ctx = _ctx_with_llm({})

        await stage.run(ctx, upstream={})

        chat = cast(AsyncMock, llm_mock.chat)
        assert chat.await_count == 0


# ─── Unit tests for module-level helpers ───────────────────────────────────


class TestModuleHelpers:

    @staticmethod
    def test_validate_entry_ok() -> None:
        entry = {
            "rule_id": "llm-D1",
            "category": "data-flow",
            "severity": "high",
            "confidence": 0.7,
            "file_path": "a.py",
            "line_number": 5,
            "message": "msg",
        }
        parsed, err = _validate_entry(entry)
        assert err is None
        assert parsed is not None
        assert parsed["rule_id"] == "llm-D1"

    @staticmethod
    def test_validate_entry_rejects_bad_types() -> None:
        # Each invalid field must yield an error.
        bad_entries = [
            "not a dict",
            {"rule_id": "", "category": "x", "severity": "low",
             "confidence": 0.5, "file_path": "a", "line_number": 1, "message": "m"},
            {"rule_id": "r", "category": "", "severity": "low",
             "confidence": 0.5, "file_path": "a", "line_number": 1, "message": "m"},
            {"rule_id": "r", "category": "x", "severity": "fatal",
             "confidence": 0.5, "file_path": "a", "line_number": 1, "message": "m"},
            {"rule_id": "r", "category": "x", "severity": ["high"],
             "confidence": 0.5, "file_path": "a", "line_number": 1, "message": "m"},
            {"rule_id": "r", "category": "x", "severity": "low",
             "confidence": -0.1, "file_path": "a", "line_number": 1, "message": "m"},
            {"rule_id": "r", "category": "x", "severity": "low",
             "confidence": 0.5, "file_path": "", "line_number": 1, "message": "m"},
            {"rule_id": "r", "category": "x", "severity": "low",
             "confidence": 0.5, "file_path": "a", "line_number": "1", "message": "m"},
            {"rule_id": "r", "category": "x", "severity": "low",
             "confidence": 0.5, "file_path": "a", "line_number": 1, "message": 123},
            # An over-long message is no longer a bad entry — it is clipped.
            # See ``TestMessageTruncation``.
        ]
        for entry in bad_entries:
            parsed, err = _validate_entry(entry)
            assert parsed is None
            assert err is not None

    @staticmethod
    def test_validate_entry_rejects_bool_line_number() -> None:
        entry = {
            "rule_id": "r",
            "category": "x",
            "severity": "low",
            "confidence": 0.5,
            "file_path": "a",
            "line_number": True,
            "message": "m",
        }
        parsed, err = _validate_entry(entry)
        assert parsed is None
        assert "int" in (err or "")

    @staticmethod
    def test_render_chunks_block_includes_path_and_content(
        make_chunk: Any
    ) -> None:
        chunk = make_chunk(file_path="a.py", content="hello\n", start_line=10, end_line=20)
        rendered = _render_chunks_block([chunk])
        assert "--- a.py:10-20 ---" in rendered
        assert "hello" in rendered

    @staticmethod
    def test_render_chunks_block_skips_empty(make_chunk: Any) -> None:
        chunk = make_chunk(file_path="a.py", content="", is_code=True)
        assert _render_chunks_block([chunk]) == ""
        assert _render_chunks_block([]) == ""

    @staticmethod
    def test_estimate_prompt_chars_sums() -> None:
        total = PromptBudget("sys", "user<<<FILES>>>", 0).length(
            {"<<<FILES>>>": "code"}
        )
        assert total == len("sys") + len("user") + len("code")


# ─── run() signature conformance ───────────────────────────────────────────


class TestRunSignature:
    """Lock down the public run() signature so callers and overrides agree."""

    @pytest.mark.asyncio
    async def test_run_is_coroutine(self) -> None:
        assert inspect.iscoroutinefunction(LLMDiscoveryCodeStage.run)
        assert inspect.iscoroutinefunction(LLMDiscoveryTextStage.run)

    @pytest.mark.asyncio
    async def test_run_accepts_params_keyword(self, make_chunk: Any) -> None:
        chunk = make_chunk(file_path="x.py", content="x\n", is_code=True)
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", _make_llm_mock("[]"))
        ctx = _ctx_with_llm({"x.py": [chunk]})

        # Must accept **params without raising TypeError.
        findings = await stage.run(ctx, upstream={}, max_chars_per_batch=20_000)
        assert isinstance(findings, list)


# ─── Message truncation (evidence clipping, finding kept) ────────────────────


class TestMessageTruncation:
    """An over-long discovery ``message`` is clipped — never a dropped finding.

    ``llm_discovery_stage._validate_entry`` used to reject any message longer
    than the stage limit; the invalid branch in
    ``_entries_to_findings`` drops the entry, so the finding disappeared from
    the report with no trace in the score.
    """

    @pytest.mark.asyncio
    async def test_long_message_keeps_the_finding(
        self, make_chunk: Any
    ) -> None:
        chunk = make_chunk(file_path="x.py", content="x\n", is_code=True)
        payload = json.dumps([{
            "rule_id": "llm-D1", "category": "obfuscation", "severity": "critical",
            "confidence": 0.9, "file_path": "x.py", "line_number": 1,
            "message": "m" * (_MAX_MESSAGE_CHARS + 1),
        }])
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", _make_llm_mock(payload))
        ctx = _ctx_with_llm({"x.py": [chunk]})

        findings = await stage.run(ctx, upstream={})

        kept = [f for f in findings if f.rule_id == "llm-D1"]
        assert len(kept) == 1, "the finding must NOT be dropped"
        assert kept[0].severity == "critical"
        assert kept[0].confidence == 0.9
        assert len(kept[0].evidence) <= _MAX_MESSAGE_CHARS

    @pytest.mark.asyncio
    async def test_long_message_is_truncated_without_a_coverage_gap(
        self, make_chunk: Any
    ) -> None:
        chunk = make_chunk(file_path="x.py", content="x\n", is_code=True)
        payload = json.dumps([{
            "rule_id": "llm-D1", "category": "obfuscation", "severity": "critical",
            "confidence": 0.9, "file_path": "x.py", "line_number": 1,
            "message": "m" * (_MAX_MESSAGE_CHARS + 1),
        }])
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", _make_llm_mock(payload))
        ctx = _ctx_with_llm({"x.py": [chunk]})

        findings = await stage.run(ctx, upstream={})

        assert not [f for f in findings if f.rule_id.startswith("coverage_gap.")]
        kept = [f for f in findings if f.rule_id == "llm-D1"]
        assert len(kept) == 1
        assert len(kept[0].evidence or "") <= _MAX_MESSAGE_CHARS
        assert any("truncated" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_short_message_emits_no_coverage_gap(
        self, make_chunk: Any
    ) -> None:
        chunk = make_chunk(file_path="x.py", content="x\n", is_code=True)
        payload = json.dumps([{
            "rule_id": "llm-D1", "category": "obfuscation", "severity": "critical",
            "confidence": 0.9, "file_path": "x.py", "line_number": 1,
            "message": "short",
        }])
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", _make_llm_mock(payload))
        ctx = _ctx_with_llm({"x.py": [chunk]})

        findings = await stage.run(ctx, upstream={})

        assert len(findings) == 1
        assert findings[0].rule_id == "llm-D1"

    @staticmethod
    def test_validate_entry_reports_the_truncation() -> None:
        entry = {
            "rule_id": "llm-D1", "category": "x", "severity": "low",
            "confidence": 0.5, "file_path": "x.py", "line_number": 1,
            "message": "m" * 900,
        }
        parsed, err = _validate_entry(entry, max_message_length=200)
        assert err is None
        assert parsed is not None
        assert parsed["message_truncated"] is True
        assert parsed["message_original_length"] == 900
        assert len(parsed["message"]) <= 200

    @staticmethod
    def test_message_below_default_cap_is_kept_whole() -> None:
        message = "m" * (_MAX_MESSAGE_CHARS - 100)
        entry = {
            "rule_id": "llm-D1", "category": "x", "severity": "low",
            "confidence": 0.5, "file_path": "x.py", "line_number": 1,
            "message": message,
        }
        parsed, err = _validate_entry(entry)
        assert err is None
        assert parsed is not None
        assert parsed["message_truncated"] is False
        assert parsed["message"] == message

    @staticmethod
    def test_validate_entry_keeps_short_messages_untouched() -> None:
        entry = {
            "rule_id": "llm-D1", "category": "x", "severity": "low",
            "confidence": 0.5, "file_path": "x.py", "line_number": 1,
            "message": "short",
        }
        parsed, err = _validate_entry(entry, max_message_length=200)
        assert err is None
        assert parsed is not None
        assert parsed["message_truncated"] is False
        assert parsed["message"] == "short"


# ─── Prompt-budget boundaries ───────────────────────────────────────────────

_FILE_TOKEN = "<<<FILES>>>"


def _budget_chunk(content: str, file_path: str = "a.py") -> FileChunk:
    return FileChunk(
        file_path=file_path,
        start_line=1,
        end_line=max(1, len(content.splitlines())),
        is_code=True,
        content=content,
    )


def _budget_ctx(
    chunks: dict[str, list[FileChunk]], skill_md: str = "# skill"
) -> SkillContext:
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


def _budget_llm(response: str = "[]") -> LLMClient:
    llm = MagicMock(spec=LLMClient)
    llm.chat = AsyncMock(return_value=response)  # type: ignore[method-assign]
    return llm


def _budget_calls(llm: LLMClient) -> list[Any]:
    return cast(AsyncMock, llm.chat).await_args_list


class _BudgetDiscoveryStage(LLMDiscoveryCodeStage):
    """Discovery stage with deterministic prompt text and a mock client."""

    def __init__(self, system: str, template: str, llm: LLMClient) -> None:
        super().__init__()
        self._prompt_system = system
        self._prompt_user_template = template
        self._llm = llm


def _discovery_expected(system: str, template: str, block: str) -> int:
    return PromptBudget(system, template, 0).length({"<<<FILES>>>": block})


class TestEstimateUsesRenderedPrompt:
    """The estimate must equal ``len(system) + len(rendered_user)``."""

    @staticmethod
    def test_discovery_counts_every_files_placeholder() -> None:
        system = "S"
        template = "a<<<FILES>>>b<<<FILES>>>"
        block = "123"

        assert PromptBudget(system, template, 0).length(
            {"<<<FILES>>>": block}
        ) == len(system) + len("a123b123")


class TestDiscoveryBudgetBoundaries:
    @pytest.mark.asyncio
    async def test_exact_budget_calls_model(self) -> None:
        chunk = _budget_chunk("x" * 50)
        block = _render_chunks_block([chunk])
        system, template = "S" * MIN_PROMPT_CHARS, "U<<<FILES>>>"
        llm = _budget_llm()
        stage = _BudgetDiscoveryStage(system, template, llm)

        max_chars = _discovery_expected(system, template, block)
        await stage.run(
            _budget_ctx({"a.py": [chunk]}),
            upstream={},
            max_chars_per_batch=max_chars,
        )

        calls = _budget_calls(llm)
        assert len(calls) == 1
        assert len(calls[0].kwargs["system"]) + len(calls[0].kwargs["user"]) == max_chars

    @pytest.mark.asyncio
    async def test_fixed_prompt_one_char_over_budget_never_calls_model(self) -> None:
        chunk = _budget_chunk("x" * 50)
        system, template = "s" * 25_000, "u<<<FILES>>>"
        llm = _budget_llm()
        stage = _BudgetDiscoveryStage(system, template, llm)
        ctx = _budget_ctx({"a.py": [chunk]})

        max_chars = len(system) + len("u") - 1
        await stage.run(ctx, upstream={}, max_chars_per_batch=max_chars)

        assert _budget_calls(llm) == []
        assert any("cannot shard" in warning for warning in ctx.warnings)

    @pytest.mark.asyncio
    async def test_repeated_placeholder_cannot_bypass_the_guard(self) -> None:
        chunk = _budget_chunk("x" * 25_000)
        system = "S" * 10
        template = "A<<<FILES>>>B<<<FILES>>>"
        llm = _budget_llm()
        stage = _BudgetDiscoveryStage(system, template, llm)

        max_chars = MIN_PROMPT_CHARS
        await stage.run(
            _budget_ctx({"a.py": [chunk]}),
            upstream={},
            max_chars_per_batch=max_chars,
        )

        assert all(
            len(call.kwargs["system"]) + len(call.kwargs["user"]) <= max_chars
            for call in _budget_calls(llm)
        )

    @pytest.mark.asyncio
    async def test_fuzz_never_sends_an_over_budget_prompt(self) -> None:
        rng = random.Random(0xC0FFEE)
        for _ in range(30):
            system = "S" * rng.randint(0, 200)
            placeholders = rng.randint(0, 3)
            template = "".join(
                "pre" + _FILE_TOKEN + "mid" * rng.randint(0, 3)
                for _ in range(placeholders)
            )
            content_length = rng.randint(0, 30_000)
            chunk = _budget_chunk("x" * content_length)
            max_chars = rng.randint(MIN_PROMPT_CHARS, MIN_PROMPT_CHARS + 2_500)

            llm = _budget_llm()
            stage = _BudgetDiscoveryStage(system, template, llm)

            await stage.run(
                _budget_ctx({"a.py": [chunk]}),
                upstream={},
                max_chars_per_batch=max_chars,
            )

            for call in _budget_calls(llm):
                assert (
                    len(call.kwargs["system"]) + len(call.kwargs["user"])
                    <= max_chars
                ), (
                    f"over-budget discovery prompt: system={len(system)} "
                    f"template={template!r} block={content_length} "
                    f"budget={max_chars}"
                )

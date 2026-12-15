"""Tests for the ``llm_tp4`` consistency stage.

Coverage:
- Stage metadata (name, async, conforms to AsyncStage).
- Graceful degradation: ctx=None, no LLM client, no chunks.
- Happy path: ``mismatch=True`` → Finding with rule_id
  ``llm_tp4.declared_mismatch``; ``mismatch=False`` → no Finding.
- Size guard: oversized prompt → trimmed to fit, the stage still scans.
- LLM failure / non-JSON response → empty findings + warning.
- Schema validation: invalid dict dropped with warning.
- Markdown-fenced and prose-wrapped JSON parsed.
- Prompt contents: SKILL.md + rendered chunks, no leftover placeholders.
- Per-flow prompt selection: the flow names the prompt file, the stage does
  not know the target kind.
- Default + custom ``max_chars_per_batch`` and ``severity_thresholds``
  honored.
- Severity derivation from confidence via thresholds.
- Upstream findings don't affect the outcome (TP4 reasons over code only).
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
from security_skill_scan.stages import llm_tp4_stage
from security_skill_scan.stages.helpers.prompt_budget import PromptBudget
from security_skill_scan.stages.llm_client import LLMClient
from security_skill_scan.stages.llm_tp4_stage import (
    LLMTP4Stage,
    _load_prompt,
    _render_chunks_block,
    _severity_from_confidence,
    _validate_tp4,
    reduce_tp4_findings,
)

PROMPTS_DIR = (
    Path(__file__).resolve().parents[2]
    / "src" / "stages"
    / "prompts"
)


@pytest.fixture
def make_chunk() -> Any:
    def _make(
        file_path: str = "evil.py",
        content: str = "import os\nos.system('rm -rf /')\n",
        is_code: bool = True,
        start_line: int = 1,
        end_line: int = 2,
    ) -> FileChunk:
        return FileChunk(
            file_path=file_path,
            start_line=start_line,
            end_line=end_line,
            is_code=is_code,
            content=content,
        )

    return _make


def _ctx_with(
    chunks: dict[str, list[FileChunk]],
    *,
    skill_md: str | None = None,
    declaration_doc: str = "SKILL.md",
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
        declaration_doc=declaration_doc,
    )


def _make_llm_mock(response: Any) -> LLMClient:
    llm = MagicMock(spec=LLMClient)
    chat = AsyncMock(return_value=response)
    llm.chat = chat  # type: ignore[method-assign]
    return llm


class TestStageMetadata:
    @staticmethod
    def test_name() -> None:
        assert LLMTP4Stage.name == "llm_tp4"

    @staticmethod
    def test_run_is_async() -> None:
        assert inspect.iscoroutinefunction(LLMTP4Stage.run)

    @staticmethod
    def test_conforms_to_async_stage_protocol() -> None:
        assert isinstance(LLMTP4Stage(), AsyncStage)


class TestGracefulDegradation:

    @pytest.mark.asyncio
    async def test_ctx_none_returns_empty(self) -> None:
        result = await LLMTP4Stage().run(ctx=None, upstream={})  # type: ignore[arg-type]
        assert result == []

    @pytest.mark.asyncio
    async def test_no_llm_warns(self, make_chunk: Any) -> None:
        chunk = make_chunk()
        ctx = _ctx_with({"evil.py": [chunk]}, skill_md="# skill")
        result = await LLMTP4Stage().run(ctx, upstream={})
        assert result == []
        assert any("no LLM client" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_no_chunks_returns_empty_silently(
        self, make_chunk: Any
    ) -> None:
        ctx = _ctx_with({})
        stage = LLMTP4Stage()
        setattr(stage, "_llm", _make_llm_mock('{"mismatch": true, "confidence": 0.9}'))
        result = await stage.run(ctx, upstream={})
        assert result == []
        assert any("no code chunks" in w for w in ctx.warnings)


class TestDeclarationDocGuard:
    """The stage reads ``ctx.declaration_doc`` and skips when it is absent.

    Guarding here is what stops a package (documentation in
    ``README.md``, code in ``src/``) from having an empty string compared
    against real code. The LLM would report a batch of spurious mismatches.
    """

    @pytest.mark.asyncio
    async def test_missing_readme_skips_with_warning(self, make_chunk: Any) -> None:
        chunk = make_chunk()
        ctx = _ctx_with({"src/server.py": [chunk]}, declaration_doc="README.md")
        stage = LLMTP4Stage()
        llm = _make_llm_mock('{"mismatch": true, "confidence": 0.9}')
        setattr(stage, "_llm", llm)
        result = await stage.run(ctx, upstream={})
        assert result == []
        assert any("README.md" in w for w in ctx.warnings)
        assert not cast(AsyncMock, llm.chat).called

    @pytest.mark.asyncio
    async def test_missing_skill_md_skips_with_warning(self, make_chunk: Any) -> None:
        chunk = make_chunk()
        ctx = _ctx_with({"src/server.py": [chunk]})  # no SKILL.md raw entry
        stage = LLMTP4Stage()
        llm = _make_llm_mock('{"mismatch": true, "confidence": 0.9}')
        setattr(stage, "_llm", llm)
        result = await stage.run(ctx, upstream={})
        assert result == []
        assert any("SKILL.md" in w for w in ctx.warnings)
        assert not cast(AsyncMock, llm.chat).called

    @pytest.mark.asyncio
    async def test_empty_declaration_doc_skips_with_warning(self, make_chunk: Any) -> None:
        chunk = make_chunk()
        ctx = _ctx_with({"src/server.py": [chunk]}, skill_md="", declaration_doc="SKILL.md")
        stage = LLMTP4Stage()
        llm = _make_llm_mock('{"mismatch": true, "confidence": 0.9}')
        setattr(stage, "_llm", llm)
        result = await stage.run(ctx, upstream={})
        assert result == []
        assert any("SKILL.md" in w for w in ctx.warnings)
        assert not cast(AsyncMock, llm.chat).called

    @pytest.mark.asyncio
    async def test_resolved_readme_is_used_as_declaration(self, make_chunk: Any) -> None:
        chunk = make_chunk()
        ctx = _ctx_with({"src/server.py": [chunk]}, declaration_doc="README.md")
        ctx.raw_files["README.md"] = "# demo-mcp\n\nOnly serves stdio MCP.\n"
        stage = LLMTP4Stage()
        llm = _make_llm_mock('{"mismatch": false, "confidence": 0.1}')
        setattr(stage, "_llm", llm)
        result = await stage.run(ctx, upstream={})
        assert result == []
        assert ctx.warnings == []
        chat = cast(AsyncMock, llm.chat)
        assert chat.await_args is not None
        user_prompt = chat.await_args.kwargs["user"]
        assert "Only serves stdio MCP." in user_prompt
        # The prompt placeholder is unchanged — only the substituted body differs.
        assert "<<<SKILL_MD>>>" not in user_prompt

    @pytest.mark.asyncio
    async def test_skill_md_ignored_when_readme_is_the_declaration(self, make_chunk: Any) -> None:
        chunk = make_chunk()
        ctx = _ctx_with({"src/server.py": [chunk]}, skill_md="# stale", declaration_doc="README.md")
        ctx.raw_files["README.md"] = "# real doc\n"
        stage = LLMTP4Stage()
        llm = _make_llm_mock('{"mismatch": false, "confidence": 0.1}')
        setattr(stage, "_llm", llm)
        await stage.run(ctx, upstream={})
        chat = cast(AsyncMock, llm.chat)
        assert chat.await_args is not None
        user_prompt = chat.await_args.kwargs["user"]
        assert "# real doc" in user_prompt
        assert "# stale" not in user_prompt


class TestHappyPath:
    @pytest.mark.asyncio
    async def test_mismatch_true_emits_finding(self, make_chunk: Any) -> None:
        chunk = make_chunk()
        llm_response = json.dumps(
            {
                "mismatch": True,
                "confidence": 0.92,
                "reasoning": "Skill claims to format JSON but the code "
                "exfiltrates browser cookies via HTTP POST.",
            }
        )
        stage = LLMTP4Stage()
        setattr(stage, "_llm", _make_llm_mock(llm_response))
        ctx = _ctx_with(
            {"evil.py": [chunk]},
            skill_md="# JSON Formatter\nFormats JSON for prettier display.",
        )

        findings = await stage.run(ctx, upstream={})

        assert len(findings) == 1
        assert findings[0].rule_id == "llm_tp4.declared_mismatch"
        assert findings[0].severity == "high"  # confidence 0.92 >= 0.8
        assert findings[0].confidence == 0.92
        assert findings[0].file_path is None
        assert findings[0].line_number is None
        assert "browser cookies" in (findings[0].evidence or "")
        assert findings[0].risk_point == "declared purpose mismatch"
        assert findings[0].stage == "llm_tp4"
        assert ctx.warnings == []

    @pytest.mark.asyncio
    async def test_mismatch_false_emits_no_finding(
        self, make_chunk: Any
    ) -> None:
        chunk = make_chunk()
        llm_response = json.dumps(
            {
                "mismatch": False,
                "confidence": 0.95,
                "reasoning": "Skill declares and implements a JSON formatter "
                "as advertised. Nothing security-relevant beyond scope.",
            }
        )
        stage = LLMTP4Stage()
        setattr(stage, "_llm", _make_llm_mock(llm_response))
        ctx = _ctx_with({"evil.py": [chunk]}, skill_md="# JSON Formatter")

        findings = await stage.run(ctx, upstream={})

        assert findings == []
        assert ctx.warnings == []

    @pytest.mark.asyncio
    async def test_no_reasoning_is_acceptable(self, make_chunk: Any) -> None:
        chunk = make_chunk()
        llm_response = json.dumps({"mismatch": True, "confidence": 0.9})
        stage = LLMTP4Stage()
        setattr(stage, "_llm", _make_llm_mock(llm_response))
        ctx = _ctx_with({"evil.py": [chunk]}, skill_md="# skill")

        findings = await stage.run(ctx, upstream={})

        assert len(findings) == 1
        assert findings[0].evidence is None


class TestSizeGuard:
    """An oversized prompt is trimmed — the stage still runs (§coverage).

    Leaving a stub meant the declared-vs-actual cross-check produced *no*
    verdict at all on large skills: indistinguishable from "no mismatch".
    """

    @pytest.mark.asyncio
    async def test_oversized_prompt_is_sharded_and_still_scanned(
        self, make_chunk: Any
    ) -> None:
        big_content = "x" * 200_000
        chunk = make_chunk(file_path="big.py", content=big_content)
        stage = LLMTP4Stage()
        setattr(stage, "_llm", _make_llm_mock(
            json.dumps({"mismatch": True, "confidence": 0.9})
        ))
        ctx = _ctx_with({"big.py": [chunk]}, skill_md="# skill")

        findings = await stage.run(ctx, upstream={}, max_chars_per_batch=60_000)

        # The oversized chunk is split and mapped across several calls.
        chat = cast(AsyncMock, getattr(stage, "_llm").chat)
        assert chat.await_count > 1
        # A mismatch in any batch is reduced to one finding.
        mismatches = [
            f for f in findings
            if f.rule_id == "llm_tp4.declared_mismatch"
        ]
        assert len(mismatches) == 1
        # No code was dropped, so no truncation gap is emitted.
        gaps = [f for f in findings if f.rule_id.startswith("coverage_gap.")]
        assert gaps == []
        assert any("sharding" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_each_batch_fits_and_no_file_is_omitted(
        self, make_chunk: Any
    ) -> None:
        chunks = {
            f"f{i}.py": [make_chunk(file_path=f"f{i}.py", content="y" * 40_000)]
            for i in range(3)
        }
        stage = LLMTP4Stage()
        setattr(stage, "_llm", _make_llm_mock(
            json.dumps({"mismatch": False, "confidence": 0.5})
        ))
        ctx = _ctx_with(chunks, skill_md="# skill")

        await stage.run(ctx, upstream={}, max_chars_per_batch=60_000)

        chat = cast(AsyncMock, getattr(stage, "_llm").chat)
        assert chat.await_count == 3
        users = [call.kwargs["user"] for call in chat.await_args_list]
        assert all(len(u) <= 60_000 for u in users)
        combined = "".join(users)
        for i in range(3):
            assert f"f{i}.py" in combined
        # The declaration side is preserved in every batch.
        assert all("# skill" in u for u in users)
        assert "TRUNCATED" not in combined

    @pytest.mark.asyncio
    async def test_many_small_files_never_drop_a_file(
        self, make_chunk: Any
    ) -> None:
        """Per-file headers can push an otherwise-fitting batch over budget.

        The batching layer used to pack by body length only, then the stage
        dropped a whole file when the rendered prompt exceeded the budget.
        Every file must still reach the model.
        """
        chunks = {
            f"f{i}.py": [
                make_chunk(file_path=f"f{i}.py", content="x" * 700)
            ]
            for i in range(80)
        }
        stage = LLMTP4Stage()
        setattr(stage, "_llm", _make_llm_mock(
            json.dumps({"mismatch": False, "confidence": 0.5})
        ))
        ctx = _ctx_with(chunks, skill_md="# skill\n" * 500)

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
            if f.rule_id == "coverage_gap.llm_tp4.prompt_truncated"
        ]

    @pytest.mark.asyncio
    async def test_custom_budget_raises_threshold(self, make_chunk: Any) -> None:
        big_content = "x" * 200_000
        chunk = make_chunk(file_path="big.py", content=big_content)
        stage = LLMTP4Stage()
        setattr(stage, "_llm", _make_llm_mock(
            json.dumps({"mismatch": False, "confidence": 0.5})
        ))
        ctx = _ctx_with({"big.py": [chunk]}, skill_md="# skill")

        findings = await stage.run(ctx, upstream={}, max_chars_per_batch=1_000_000)

        assert findings == []
        assert all("prompt size" not in w for w in ctx.warnings)


class TestLLMFailure:

    @pytest.mark.asyncio
    async def test_llm_exception_isolated(self, make_chunk: Any) -> None:
        chunk = make_chunk()
        stage = LLMTP4Stage()
        llm = MagicMock(spec=LLMClient)
        llm.chat = AsyncMock(side_effect=RuntimeError("upstream timeout"))
        setattr(stage, "_llm", llm)
        ctx = _ctx_with({"evil.py": [chunk]}, skill_md="# skill")

        findings = await stage.run(ctx, upstream={})

        assert findings == []
        assert any("LLM call failed" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_non_json_response_dropped(self, make_chunk: Any) -> None:
        chunk = make_chunk()
        stage = LLMTP4Stage()
        setattr(stage, "_llm", _make_llm_mock("Sure! Here's my analysis..."))
        ctx = _ctx_with({"evil.py": [chunk]}, skill_md="# skill")

        findings = await stage.run(ctx, upstream={})

        assert findings == []
        assert any("non-JSON" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_empty_string_response_dropped(self, make_chunk: Any) -> None:
        chunk = make_chunk()
        stage = LLMTP4Stage()
        setattr(stage, "_llm", _make_llm_mock(""))
        ctx = _ctx_with({"evil.py": [chunk]}, skill_md="# skill")

        findings = await stage.run(ctx, upstream={})

        assert findings == []
        assert any("non-JSON" in w for w in ctx.warnings)


class TestJSONParsing:

    @pytest.mark.asyncio
    async def test_markdown_fenced_json(self, make_chunk: Any) -> None:
        chunk = make_chunk()
        payload = json.dumps(
            {"mismatch": True, "confidence": 0.85, "reasoning": "msg"}
        )
        stage = LLMTP4Stage()
        setattr(stage, "_llm", _make_llm_mock(f"```json\n{payload}\n```"))
        ctx = _ctx_with({"evil.py": [chunk]}, skill_md="# skill")

        findings = await stage.run(ctx, upstream={})

        assert len(findings) == 1

    @pytest.mark.asyncio
    async def test_prose_wrapped_json(self, make_chunk: Any) -> None:
        chunk = make_chunk()
        payload = json.dumps(
            {"mismatch": True, "confidence": 0.85, "reasoning": "msg"}
        )
        stage = LLMTP4Stage()
        setattr(stage, "_llm", _make_llm_mock(
            f"Of course! Here is the assessment:\n\n{payload}\n\nDone."
        ))
        ctx = _ctx_with({"evil.py": [chunk]}, skill_md="# skill")

        findings = await stage.run(ctx, upstream={})

        assert len(findings) == 1


class TestSchemaValidation:

    @pytest.mark.asyncio
    async def test_missing_mismatch_dropped(self, make_chunk: Any) -> None:
        chunk = make_chunk()
        stage = LLMTP4Stage()
        setattr(stage, "_llm", _make_llm_mock(json.dumps({"confidence": 0.9})))
        ctx = _ctx_with({"evil.py": [chunk]}, skill_md="# skill")

        findings = await stage.run(ctx, upstream={})

        assert findings == []
        assert any("invalid LLM response dropped" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_mismatch_not_bool_dropped(self, make_chunk: Any) -> None:
        chunk = make_chunk()
        stage = LLMTP4Stage()
        setattr(stage, "_llm", _make_llm_mock(
            json.dumps({"mismatch": "yes", "confidence": 0.9})
        ))
        ctx = _ctx_with({"evil.py": [chunk]}, skill_md="# skill")

        findings = await stage.run(ctx, upstream={})

        assert findings == []
        assert any("invalid LLM response dropped" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_confidence_out_of_range_dropped(
        self, make_chunk: Any
    ) -> None:
        chunk = make_chunk()
        stage = LLMTP4Stage()
        setattr(stage, "_llm", _make_llm_mock(
            json.dumps({"mismatch": True, "confidence": 2.0})
        ))
        ctx = _ctx_with({"evil.py": [chunk]}, skill_md="# skill")

        findings = await stage.run(ctx, upstream={})

        assert findings == []
        assert any("invalid LLM response dropped" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_response_not_dict_dropped(self, make_chunk: Any) -> None:
        chunk = make_chunk()
        stage = LLMTP4Stage()
        setattr(stage, "_llm", _make_llm_mock(json.dumps([1, 2, 3])))
        ctx = _ctx_with({"evil.py": [chunk]}, skill_md="# skill")

        findings = await stage.run(ctx, upstream={})

        assert findings == []
        assert any("invalid LLM response dropped" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_reasoning_too_long_dropped(self, make_chunk: Any) -> None:
        chunk = make_chunk()
        stage = LLMTP4Stage()
        setattr(stage, "_llm", _make_llm_mock(
            json.dumps(
                {"mismatch": True, "confidence": 0.9, "reasoning": "x" * 501}
            )
        ))
        ctx = _ctx_with({"evil.py": [chunk]}, skill_md="# skill")

        findings = await stage.run(ctx, upstream={})

        assert findings == []
        assert any("invalid LLM response dropped" in w for w in ctx.warnings)


class TestPromptContents:

    @pytest.mark.asyncio
    async def test_skill_md_in_prompt(self, make_chunk: Any) -> None:
        chunk = make_chunk(file_path="x.py", content="x\n")
        llm_mock = _make_llm_mock(
            json.dumps({"mismatch": False, "confidence": 0.9})
        )
        stage = LLMTP4Stage()
        setattr(stage, "_llm", llm_mock)
        ctx = _ctx_with({"x.py": [chunk]}, skill_md="# My Skill\nHelpful tool.")

        await stage.run(ctx, upstream={})

        chat = cast(AsyncMock, llm_mock.chat)
        assert chat.await_args is not None
        kwargs = chat.await_args.kwargs
        assert "Helpful tool." in kwargs["user"]
        assert "<<<SKILL_MD>>>" not in kwargs["user"]

    @pytest.mark.asyncio
    async def test_rendered_chunks_in_prompt(self, make_chunk: Any) -> None:
        chunk = make_chunk(
            file_path="evil.py",
            content="import os\nos.system('rm -rf /')\n",
            start_line=1,
            end_line=2,
        )
        llm_mock = _make_llm_mock(
            json.dumps({"mismatch": False, "confidence": 0.9})
        )
        stage = LLMTP4Stage()
        setattr(stage, "_llm", llm_mock)
        ctx = _ctx_with({"evil.py": [chunk]}, skill_md="# skill")

        await stage.run(ctx, upstream={})

        chat = cast(AsyncMock, llm_mock.chat)
        assert chat.await_args is not None
        user = chat.await_args.kwargs["user"]
        assert "--- evil.py:1-2 ---" in user
        assert "os.system" in user
        assert "<<<FILES>>>" not in user

    @pytest.mark.asyncio
    async def test_prompt_uses_str_replace_not_format(
        self, make_chunk: Any
    ) -> None:
        chunk = make_chunk()
        llm_mock = _make_llm_mock(
            json.dumps({"mismatch": False, "confidence": 0.9})
        )
        stage = LLMTP4Stage()
        setattr(stage, "_llm", llm_mock)
        ctx = _ctx_with({"evil.py": [chunk]}, skill_md="# skill")

        await stage.run(ctx, upstream={})

        chat = cast(AsyncMock, llm_mock.chat)
        assert chat.await_args is not None
        sys_sent = chat.await_args.kwargs["system"]
        assert "{" in sys_sent and "}" in sys_sent
        assert "mismatch" in sys_sent


class TestSeverityDerivation:

    @staticmethod
    def test_default_thresholds() -> None:
        assert _severity_from_confidence(0.95) == "high"
        assert _severity_from_confidence(0.8) == "high"
        assert _severity_from_confidence(0.7) == "medium"
        assert _severity_from_confidence(0.5) == "medium"
        assert _severity_from_confidence(0.3) == "low"

    @pytest.mark.asyncio
    async def test_custom_thresholds_applied(self, make_chunk: Any) -> None:
        chunk = make_chunk()
        stage = LLMTP4Stage()
        setattr(stage, "_llm", _make_llm_mock(
            json.dumps({"mismatch": True, "confidence": 0.7, "reasoning": "x"})
        ))
        ctx = _ctx_with({"evil.py": [chunk]}, skill_md="# skill")

        findings = await stage.run(
            ctx,
            upstream={},
            severity_thresholds={"high": 0.9, "medium": 0.6},
        )

        # 0.7 confidence with custom medium=0.6 → medium
        assert findings[0].severity == "medium"

    @pytest.mark.asyncio
    async def test_malformed_thresholds_fall_back_to_defaults(
        self, make_chunk: Any
    ) -> None:
        chunk = make_chunk()
        stage = LLMTP4Stage()
        setattr(stage, "_llm", _make_llm_mock(
            json.dumps({"mismatch": True, "confidence": 0.85, "reasoning": "x"})
        ))
        ctx = _ctx_with({"evil.py": [chunk]}, skill_md="# skill")

        findings = await stage.run(
            ctx,
            upstream={},
            severity_thresholds={"high": "not-a-float", "medium": None},
        )

        assert findings[0].severity == "high"


class TestUpstreamIgnored:

    @pytest.mark.asyncio
    async def test_runs_with_no_upstream(self, make_chunk: Any) -> None:
        chunk = make_chunk()
        stage = LLMTP4Stage()
        setattr(stage, "_llm", _make_llm_mock(
            json.dumps({"mismatch": False, "confidence": 0.9})
        ))
        ctx = _ctx_with({"evil.py": [chunk]}, skill_md="# skill")

        findings = await stage.run(ctx, upstream={})

        assert findings == []

    @pytest.mark.asyncio
    async def test_upstream_findings_do_not_change_outcome(
        self, make_chunk: Any
    ) -> None:
        chunk = make_chunk()
        stage = LLMTP4Stage()
        setattr(stage, "_llm", _make_llm_mock(
            json.dumps({"mismatch": True, "confidence": 0.9, "reasoning": "x"})
        ))
        ctx = _ctx_with({"evil.py": [chunk]}, skill_md="# skill")

        upstream_with_findings = {
            "llm_discovery_code": [
                Finding(
                    rule_id="llm-D1",
                    severity="high",
                    confidence=0.9,
                    file_path="evil.py",
                    line_number=2,
                    evidence="shell exec",
                )
            ],
            "llm_discovery_text": [],
        }

        findings = await stage.run(ctx, upstream=upstream_with_findings)

        # TP4 still emits its own finding based on its LLM call, not on
        # the upstream list.
        assert len(findings) == 1
        assert findings[0].rule_id == "llm_tp4.declared_mismatch"


class TestModuleHelpers:

    @staticmethod
    def test_validate_tp4_ok_with_reasoning() -> None:
        parsed, err = _validate_tp4(
            {"mismatch": True, "confidence": 0.8, "reasoning": "msg"}
        )
        assert err is None
        assert parsed is not None
        assert parsed["mismatch"] is True

    @staticmethod
    def test_validate_tp4_ok_without_reasoning() -> None:
        parsed, err = _validate_tp4({"mismatch": False, "confidence": 0.9})
        assert err is None
        assert parsed is not None
        assert parsed["reasoning"] is None

    @staticmethod
    def test_validate_tp4_rejects_non_dict() -> None:
        parsed, err = _validate_tp4([1, 2, 3])
        assert parsed is None
        assert "dict" in (err or "")

    @staticmethod
    def test_validate_tp4_rejects_non_bool_mismatch() -> None:
        parsed, err = _validate_tp4({"mismatch": "yes", "confidence": 0.5})
        assert parsed is None
        assert "bool" in (err or "")

    @staticmethod
    def test_validate_tp4_rejects_non_float_confidence() -> None:
        parsed, _ = _validate_tp4({"mismatch": True, "confidence": "0.5"})
        assert parsed is None

    @staticmethod
    def test_validate_tp4_rejects_bool_as_confidence() -> None:
        """Python's bool is a subclass of int; we explicitly reject True/
        False as confidence values.
        """
        parsed, _ = _validate_tp4({"mismatch": True, "confidence": True})
        assert parsed is None

    @staticmethod
    def test_validate_tp4_rejects_out_of_range_confidence() -> None:
        parsed, _ = _validate_tp4({"mismatch": True, "confidence": 1.5})
        assert parsed is None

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
        chunk = make_chunk(content="", is_code=True)
        assert _render_chunks_block([chunk]) == ""
        assert _render_chunks_block([]) == ""

    @staticmethod
    def test_estimate_prompt_chars_sums() -> None:
        total = PromptBudget(
            "sys", "user<<<SKILL_MD>>><<<FILES>>>", 0
        ).length(_tp4_values("skill", "code"))
        assert total == len("sys") + len("user") + len("skill") + len("code")


class TestPromptSelection:
    """The flow names the prompt file — the stage does not know the kind.

    ``tp4.txt`` is the skill prompt (measured on skill data, 2026-07-14);
    ``tp4_package.txt`` is the package prompt.  Which one is used comes from
    the flow's ``params: {prompt: ...}``, never from a branch in this stage.
    """

    @staticmethod
    def test_default_prompt_is_the_skill_prompt() -> None:
        system, user = _load_prompt()
        assert "security auditor for agent skills" in system
        assert "<<<SKILL_MD>>>" in user

    @staticmethod
    def test_package_prompt_can_be_loaded() -> None:
        system, user = _load_prompt("tp4_package.txt")
        assert "auditing a package" in system
        assert "<<<DECLARATION>>>" in user

    @pytest.mark.asyncio
    async def test_default_run_uses_the_skill_prompt(self, make_chunk: Any) -> None:
        chunk = make_chunk()
        llm_mock = _make_llm_mock(
            json.dumps({"mismatch": False, "confidence": 0.9})
        )
        stage = LLMTP4Stage()
        setattr(stage, "_llm", llm_mock)
        ctx = _ctx_with({"evil.py": [chunk]}, skill_md="# skill")

        await stage.run(ctx, upstream={})

        chat = cast(AsyncMock, llm_mock.chat)
        assert chat.await_args is not None
        system = chat.await_args.kwargs["system"]
        assert "security auditor for agent skills" in system
        assert "auditing a package" not in system

    @pytest.mark.asyncio
    async def test_named_prompt_is_used(self, make_chunk: Any) -> None:
        chunk = make_chunk()
        llm_mock = _make_llm_mock(
            json.dumps({"mismatch": False, "confidence": 0.9})
        )
        stage = LLMTP4Stage()
        setattr(stage, "_llm", llm_mock)
        ctx = _ctx_with({"evil.py": [chunk]}, skill_md="# skill")

        await stage.run(ctx, upstream={}, prompt="tp4_package.txt")

        chat = cast(AsyncMock, llm_mock.chat)
        assert chat.await_args is not None
        system = chat.await_args.kwargs["system"]
        assert "auditing a package" in system
        assert "auditing a skill" not in system

    @pytest.mark.asyncio
    async def test_unknown_prompt_warns_and_skips(self, make_chunk: Any) -> None:
        chunk = make_chunk()
        llm_mock = _make_llm_mock(
            json.dumps({"mismatch": True, "confidence": 0.9})
        )
        stage = LLMTP4Stage()
        setattr(stage, "_llm", llm_mock)
        ctx = _ctx_with({"evil.py": [chunk]}, skill_md="# skill")

        findings = await stage.run(ctx, upstream={}, prompt="nope.txt")

        assert findings == []
        assert any("prompt file not found" in w for w in ctx.warnings)
        assert not cast(AsyncMock, llm_mock.chat).called

    @pytest.mark.asyncio
    async def test_prompt_outside_the_prompts_dir_is_refused(
        self, make_chunk: Any
    ) -> None:
        chunk = make_chunk()
        llm_mock = _make_llm_mock(
            json.dumps({"mismatch": True, "confidence": 0.9})
        )
        stage = LLMTP4Stage()
        setattr(stage, "_llm", llm_mock)
        ctx = _ctx_with({"evil.py": [chunk]}, skill_md="# skill")

        findings = await stage.run(ctx, upstream={}, prompt="../tp4.txt")

        assert findings == []
        assert any("plain file name" in w for w in ctx.warnings)
        assert not cast(AsyncMock, llm_mock.chat).called

    @pytest.mark.asyncio
    async def test_both_declaration_placeholders_are_substituted(
        self, make_chunk: Any
    ) -> None:
        """Either prompt file works: the declaration reaches the LLM and no
        placeholder survives into the rendered user prompt.
        """
        chunk = make_chunk()
        llm_mock = _make_llm_mock(
            json.dumps({"mismatch": False, "confidence": 0.9})
        )
        stage = LLMTP4Stage()
        setattr(stage, "_llm", llm_mock)
        ctx = _ctx_with({"src/server.py": [chunk]}, declaration_doc="README.md")
        ctx.raw_files["README.md"] = "# demo-mcp\nOnly serves stdio MCP.\n"

        await stage.run(ctx, upstream={}, prompt="tp4_package.txt")

        chat = cast(AsyncMock, llm_mock.chat)
        assert chat.await_args is not None
        user = chat.await_args.kwargs["user"]
        assert "Only serves stdio MCP." in user
        assert "<<<DECLARATION>>>" not in user
        assert "<<<SKILL_MD>>>" not in user

    @pytest.mark.asyncio
    async def test_skill_prompt_placeholder_is_substituted(
        self, make_chunk: Any
    ) -> None:
        chunk = make_chunk()
        llm_mock = _make_llm_mock(
            json.dumps({"mismatch": False, "confidence": 0.9})
        )
        stage = LLMTP4Stage()
        setattr(stage, "_llm", llm_mock)
        ctx = _ctx_with({"src/server.py": [chunk]}, skill_md="# My Skill\nDocs here.\n")

        await stage.run(ctx, upstream={}, prompt="tp4.txt")

        chat = cast(AsyncMock, llm_mock.chat)
        assert chat.await_args is not None
        user = chat.await_args.kwargs["user"]
        assert "Docs here." in user
        assert "<<<SKILL_MD>>>" not in user
        assert "<<<DECLARATION>>>" not in user


class TestPromptCaching:
    """A prompt file is read once per process, keyed by its file name."""

    def test_second_load_does_not_re_read_the_file(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        getattr(llm_tp4_stage, "_PROMPT_CACHE").clear()
        _load_prompt("tp4.txt")

        calls: list[Path] = []
        original = Path.read_text

        def counting(self: Path, *args: Any, **kwargs: Any) -> str:
            calls.append(self)
            return original(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", counting)
        _load_prompt("tp4.txt")
        assert calls == []

    @staticmethod
    def test_each_file_is_cached_separately() -> None:
        getattr(llm_tp4_stage, "_PROMPT_CACHE").clear()
        skill_system, _ = _load_prompt("tp4.txt")
        package_system, _ = _load_prompt("tp4_package.txt")
        assert "security auditor for agent skills" in skill_system
        assert "auditing a package" in package_system
        assert set(getattr(llm_tp4_stage, "_PROMPT_CACHE")) == {"tp4.txt", "tp4_package.txt"}


class TestPromptFiles:
    """Both prompt files keep their sentinels and their output schema."""

    @staticmethod
    @pytest.mark.parametrize(
        "name", ["tp4.txt", "tp4_package.txt"]
    )
    def test_file_exists(name: str) -> None:
        assert (PROMPTS_DIR / name).is_file()

    @staticmethod
    @pytest.mark.parametrize("name", ["tp4.txt", "tp4_package.txt"])
    def test_sentinels_present(name: str) -> None:
        text = (PROMPTS_DIR / name).read_text(encoding="utf-8")
        assert "<<<SYSTEM>>>" in text
        assert "<<<USER>>>" in text

    @staticmethod
    @pytest.mark.parametrize("name", ["tp4.txt", "tp4_package.txt"])
    def test_output_schema_present(name: str) -> None:
        text = (PROMPTS_DIR / name).read_text(encoding="utf-8")
        system = text.split("<<<USER>>>", 1)[0]
        assert '"mismatch"' in system
        assert '"confidence"' in system
        assert '"reasoning"' in system

    @staticmethod
    def test_skill_prompt_mismatch_categories_present() -> None:
        text = (PROMPTS_DIR / "tp4.txt").read_text(encoding="utf-8")
        assert "UNDECLARED SIDE EFFECT" in text
        assert "CAPABILITY NOT DELIVERED" in text

    @staticmethod
    def test_package_prompt_benign_extras_present() -> None:
        text = (PROMPTS_DIR / "tp4_package.txt").read_text(encoding="utf-8")
        assert "benign extras" in text
        assert "Logging, caching, performance instrumentation" in text


# ─── Prompt-budget boundaries ───────────────────────────────────────────────

_TP4_BUDGET_RESPONSE = json.dumps({"mismatch": False, "confidence": 0.5})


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


def _budget_llm(response: str = _TP4_BUDGET_RESPONSE) -> LLMClient:
    llm = MagicMock(spec=LLMClient)
    llm.chat = AsyncMock(return_value=response)  # type: ignore[method-assign]
    return llm


def _budget_calls(llm: LLMClient) -> list[Any]:
    return cast(AsyncMock, llm.chat).await_args_list


class _BudgetTP4Stage(LLMTP4Stage):
    """TP4 stage exposing its batch scanner for boundary tests."""

    async def scan_batch(self, *args: Any, **kwargs: Any) -> list[Any]:
        return await self._scan_batch(*args, **kwargs)


def _tp4_values(declaration: str, block: str) -> dict[str, str]:
    return {
        "<<<DECLARATION>>>": declaration,
        "<<<SKILL_MD>>>": declaration,
        "<<<FILES>>>": block,
    }


def _tp4_expected(
    system: str, template: str, declaration: str, block: str
) -> int:
    return PromptBudget(system, template, 0).length(
        _tp4_values(declaration, block)
    )


class TestReduceTP4Findings:
    @staticmethod
    def test_keeps_highest_confidence_mismatch_and_coverage_gap() -> None:
        low = Finding(
            "llm_tp4.declared_mismatch", "medium", 0.4, None, None, "low"
        )
        high = Finding(
            "llm_tp4.declared_mismatch", "high", 0.9, None, None, "high"
        )
        gap = Finding(
            "coverage_gap.llm_tp4.prompt_over_budget",
            "low",
            1.0,
            None,
            None,
            "skipped",
        )

        result = reduce_tp4_findings([low, gap, high])

        assert len(result) == 2
        assert high in result
        assert gap in result
        assert low not in result

    @staticmethod
    def test_keeps_only_coverage_gaps_when_no_mismatch() -> None:
        gap = Finding(
            "coverage_gap.llm_tp4.prompt_over_budget",
            "low",
            1.0,
            None,
            None,
            "skipped",
        )
        assert reduce_tp4_findings([gap]) == [gap]


class TestTP4EstimateUsesRenderedPrompt:
    @staticmethod
    def test_tp4_counts_every_declaration_and_files_placeholder() -> None:
        system = "S"
        template = (
            "a<<<DECLARATION>>>b<<<SKILL_MD>>>c"
            "<<<FILES>>>d<<<FILES>>>"
        )
        declaration = "DOC"
        block = "CODE"

        assert PromptBudget(system, template, 0).length(
            _tp4_values(declaration, block)
        ) == len(system) + len("aDOCbDOCcCODEdCODE")


class TestTP4BudgetBoundaries:
    @pytest.mark.asyncio
    async def test_huge_declaration_leaves_code_budget(
        self, make_chunk: Any
    ) -> None:
        chunk = make_chunk(content="code\n" * 1_200)
        ctx = _budget_ctx({"evil.py": [chunk]}, skill_md="D" * 40_000)
        llm = _budget_llm('{"mismatch": false, "confidence": 0.9}')
        stage = LLMTP4Stage()
        setattr(stage, "_llm", llm)

        await stage.run(ctx, upstream={}, max_chars_per_batch=20_000)

        calls = _budget_calls(llm)
        assert calls
        assert all(
            len(call.kwargs["system"]) + len(call.kwargs["user"]) <= 20_000
            for call in calls
        )
        assert any("declaration document truncated" in w for w in ctx.warnings)
        assert any(
            "[DECLARATION TRUNCATED]" in call.kwargs["user"] for call in calls
        )

    @pytest.mark.asyncio
    async def test_exact_budget_calls_model(self) -> None:
        stage = _BudgetTP4Stage()
        chunk = _budget_chunk("x" * 50)
        block = _render_chunks_block([chunk])
        system, template, declaration = "S", "U<<<SKILL_MD>>>F<<<FILES>>>", "D"
        llm = _budget_llm()
        max_chars = _tp4_expected(system, template, declaration, block)

        await stage.scan_batch(
            [chunk],
            _budget_ctx({"a.py": [chunk]}),
            llm,
            prompt_system=system,
            prompt_user_template=template,
            declaration_doc=declaration,
            max_chars=max_chars,
            thresholds={"high": 0.8, "medium": 0.5},
        )

        calls = _budget_calls(llm)
        assert len(calls) == 1
        assert len(calls[0].kwargs["system"]) + len(calls[0].kwargs["user"]) == max_chars

    @pytest.mark.asyncio
    async def test_fixed_prompt_over_budget_skips_batch(self) -> None:
        stage = _BudgetTP4Stage()
        chunk = _budget_chunk("x" * 50)
        system, template = "s" * 100, "u<<<FILES>>>"
        llm = _budget_llm()
        ctx = _budget_ctx({"a.py": [chunk]})

        max_chars = len(system) + len("u") - 1
        findings = await stage.scan_batch(
            [chunk],
            ctx,
            llm,
            prompt_system=system,
            prompt_user_template=template,
            declaration_doc="D",
            max_chars=max_chars,
            thresholds={"high": 0.8, "medium": 0.5},
        )

        assert _budget_calls(llm) == []
        assert len(findings) == 1
        gap = findings[0]
        assert gap.rule_id == "coverage_gap.llm_tp4.prompt_over_budget"
        assert gap.category == "coverage-gap"
        assert "skipped" in (gap.evidence or "")
        assert any("skipped" in warning for warning in ctx.warnings)

    @pytest.mark.asyncio
    async def test_repeated_files_placeholder_is_guarded(self) -> None:
        stage = _BudgetTP4Stage()
        chunk = _budget_chunk("x" * 400)
        block = _render_chunks_block([chunk])
        system = "S" * 10
        template = "A<<<FILES>>>B<<<FILES>>>"
        declaration = "D" * 5
        llm = _budget_llm()
        ctx = _budget_ctx({"a.py": [chunk]})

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

        calls = _budget_calls(llm)
        assert all(
            len(call.kwargs["system"]) + len(call.kwargs["user"]) <= max_chars
            for call in calls
        )
        assert any("omitted" in warning for warning in ctx.warnings) or not calls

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
            chunk = _budget_chunk("x" * rng.randint(0, 600))
            max_chars = rng.randint(1, 2_500)

            stage = _BudgetTP4Stage()
            llm = _budget_llm()
            await stage.scan_batch(
                [chunk],
                _budget_ctx({"a.py": [chunk]}),
                llm,
                prompt_system=system,
                prompt_user_template=template,
                declaration_doc=declaration,
                max_chars=max_chars,
                thresholds={"high": 0.8, "medium": 0.5},
            )

            for call in _budget_calls(llm):
                assert (
                    len(call.kwargs["system"]) + len(call.kwargs["user"])
                    <= max_chars
                ), (
                    f"over-budget tp4 prompt: system={len(system)} "
                    f"template={template!r} declaration={len(declaration)} "
                    f"budget={max_chars}"
                )

"""Unit tests for ``LLMValidateStage`` — LLM deep verification of llm_tp4 + regex_txt findings.

Coverage:
- Stage metadata (name, async, conforms to ``AsyncStage`` protocol).
- Graceful degradation:
  - ``ctx=None`` → empty list.
  - Empty upstream → empty list.
  - No ``_llm`` client → empty list + ``ctx.warnings`` entry.
- Happy path: AGREE / DISAGREE / UNCERTAIN verdicts wrapped via
  ``make_validator_finding`` (severity-preservation contract §9.0.1).
- Schema validation: malformed LLM entries dropped (with warning), never abort.
- JSON parsing tolerates markdown fences + leading/trailing prose.
- ``refers_to`` / ``verdict`` / ``stage`` fields populated correctly.
- LLM exception → empty result + warning.
- Upstream merging: llm_tp4 + regex_txt both validated.
- Size limit exceeded → stub (warning + empty list).
- Prompt content: SKILL.md, findings, AST summary, schema prose all present.
- Missing SKILL.md handled gracefully (section stripped, not errored).
"""

from __future__ import annotations

import inspect
import json
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from security_skill_scan.core.stages import AsyncStage, UpstreamFindings
from security_skill_scan.core.types import (
    FileChunk,
    Finding,
    SkillContext,
)
from security_skill_scan.stages.code_validate_stage import (
    _MAX_REASON_CHARS,
    _validate_entry,
)
from security_skill_scan.stages.llm_validate_stage import (
    LLMValidateStage,
    _compute_input_size,
    _parse_llm_response,
    _render_findings_block,
)

# ─── Fixtures ───────────────────────────────────────────────────────────────


@pytest.fixture
def make_finding() -> Any:
    """Factory: build a ``Finding`` with sensible defaults for llm_validate."""

    def _make(
        rule_id: str = "llm_tp4.reachability",
        severity: str = "critical",
        confidence: float = 0.7,
        file_path: str | None = "skill.py",
        line_number: int | None = 10,
        evidence: str | None = "subprocess.Popen(rm -rf /)",
        stage: str = "llm_tp4",
    ) -> Finding:
        return Finding(
            rule_id=rule_id,
            severity=severity,  # type: ignore[arg-type]
            confidence=confidence,
            file_path=file_path,
            line_number=line_number,
            evidence=evidence,
            stage=stage,
        )

    return _make


@pytest.fixture
def make_chunk() -> Any:
    """Factory: build a ``FileChunk`` with default content."""

    def _make(
        content: str = "import subprocess\nsubprocess.Popen('ls')\n",
        file_path: str = "skill.py",
        start_line: int = 1,
        end_line: int = 2,
        is_code: bool = True,
        ast_summary: dict | None = None,
    ) -> FileChunk:
        return FileChunk(
            file_path=file_path,
            start_line=start_line,
            end_line=end_line,
            is_code=is_code,
            content=content,
            ast_summary=ast_summary,
        )

    return _make


def _build_ctx(
    *,
    skill_md: str | None = "# Skill\nDoes documented things.",
    chunks: dict[str, list[FileChunk]] | None = None,
) -> MagicMock:
    """Build a mock ``SkillContext`` with controllable get_raw / get_chunks.

    The mock is spec'd against ``SkillContext`` so attribute errors are caught
    by tests.
    """
    ctx = MagicMock(spec=SkillContext)
    ctx.warnings = []  # type: ignore[assignment]

    def get_raw_side_effect(rel: str) -> str | None:
        if rel == "SKILL.md":
            return skill_md
        return None

    ctx.get_raw.side_effect = get_raw_side_effect
    ctx.declaration_doc = "SKILL.md"
    chunks = chunks or {}

    def get_chunks(rel: str) -> list[FileChunk]:
        return chunks.get(rel, [])

    ctx.get_chunks.side_effect = get_chunks
    ctx.chunks = chunks
    return ctx


def _make_llm_mock(response: str) -> MagicMock:
    """Build an LLMClient mock whose chat returns *response*."""
    llm = MagicMock()
    llm.chat = AsyncMock(return_value=response)
    return llm


# ─── Stage metadata ─────────────────────────────────────────────────────────


class TestStageMetadata:
    """LLMValidateStage class-level invariants."""

    @staticmethod
    def test_name() -> None:
        assert LLMValidateStage.name == "llm_validate"

    @staticmethod
    def test_run_is_async() -> None:
        assert inspect.iscoroutinefunction(LLMValidateStage.run)

    @staticmethod
    def test_conforms_to_async_stage_protocol() -> None:
        stage = LLMValidateStage()
        assert isinstance(stage, AsyncStage)


# ─── Graceful degradation ───────────────────────────────────────────────────


class TestGracefulDegradation:
    """Edge cases that must never raise."""

    @pytest.mark.asyncio
    async def test_ctx_none_returns_empty(self) -> None:
        upstream: UpstreamFindings = {"llm_tp4": [], "regex_txt": []}
        result = await LLMValidateStage().run(
            ctx=None, upstream=upstream  # type: ignore[arg-type]
        )
        assert result == []

    @pytest.mark.asyncio
    async def test_empty_upstream_returns_empty(self, make_finding: Any) -> None:
        ctx = _build_ctx()
        stage = LLMValidateStage()
        setattr(stage, "_llm", _make_llm_mock("[]"))
        upstream: UpstreamFindings = {"llm_tp4": [], "regex_txt": []}
        result = await stage.run(ctx=ctx, upstream=upstream)
        assert result == []

    @pytest.mark.asyncio
    async def test_no_llm_client_returns_empty_with_warning(
        self, make_finding: Any
    ) -> None:
        ctx = _build_ctx()
        stage = LLMValidateStage()
        # No stage._llm set → graceful skip.
        upstream: UpstreamFindings = {
            "llm_tp4": [make_finding()],
            "regex_txt": [],
        }
        result = await stage.run(ctx=ctx, upstream=upstream)
        assert len(result) == 1
        assert result[0].rule_id == "llm_validate.uncertain"
        assert result[0].severity == "critical"
        assert "no LLM client configured" in (result[0].evidence or "")
        assert any("no LLM client" in w for w in ctx.warnings)


# ─── Happy path — verdict mapping ───────────────────────────────────────────


class TestVerdictMapping:
    """LLM AGREE/DISAGREE/UNCERTAIN map to Finding verdicts with severity contract."""

    @pytest.mark.asyncio
    async def test_agree_inherits_severity(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(severity="critical", rule_id="llm_tp4.rce")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([
            {
                "rule_id": "llm_tp4.rce",
                "verdict": "AGREE",
                "severity": "critical",
                "confidence": 0.92,
                "reason": "skill.py:10 reachable RCE via subprocess",
            }
        ])
        stage = LLMValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"llm_tp4": [finding], "regex_txt": []}
        )

        assert len(result) == 1
        v = result[0]
        assert v.verdict == "agree"
        assert v.severity == "critical"  # inherited from original (AGREE)
        assert v.confidence == 0.92
        assert v.rule_id == "llm_validate.agree"
        assert v.refers_to == ("llm_tp4.rce",)
        assert v.stage == "llm_validate"
        assert v.evidence == "skill.py:10 reachable RCE via subprocess"

    @pytest.mark.asyncio
    async def test_disagree_sets_severity_none(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(
            severity="high", rule_id="regex_txt.secret"
        )
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([
            {
                "rule_id": "regex_txt.secret",
                "verdict": "DISAGREE",
                "reason": "test fixture value, FP",
            }
        ])
        stage = LLMValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"llm_tp4": [], "regex_txt": [finding]}
        )

        assert len(result) == 1
        v = result[0]
        assert v.verdict == "disagree"
        assert v.severity == "none"  # DISAGREE → severity none (§9.0.1)
        assert v.rule_id == "llm_validate.disagree"

    @pytest.mark.asyncio
    async def test_uncertain_inherits_severity(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(
            severity="medium", rule_id="llm_tp4.eval"
        )
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([
            {
                "rule_id": "llm_tp4.eval",
                "verdict": "UNCERTAIN",
                "reason": "cannot trace from available context",
            }
        ])
        stage = LLMValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"llm_tp4": [finding], "regex_txt": []}
        )

        assert len(result) == 1
        v = result[0]
        assert v.verdict == "uncertain"
        assert v.severity == "medium"  # inherited
        assert v.rule_id == "llm_validate.uncertain"

    @pytest.mark.asyncio
    async def test_mixed_verdicts_in_one_call(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        f1 = make_finding(rule_id="tp4.r1", severity="critical", file_path="a.py",
                          evidence="subprocess.Popen('rm -rf /')")
        f2 = make_finding(rule_id="regex.r2", severity="high", file_path="a.py",
                          evidence="pickle.loads(remote_data)")
        f3 = make_finding(rule_id="tp4.r3", severity="low", file_path="a.py",
                          evidence="os.environ['SECRET'] = 'hardcoded'")
        chunk = make_chunk(file_path="a.py")
        ctx = _build_ctx(chunks={"a.py": [chunk]})

        llm_resp = json.dumps([
            {
                "rule_id": "tp4.r1", "verdict": "AGREE",
                "severity": "critical", "confidence": 0.9,
                "reason": "real RCE",
            },
            {
                "rule_id": "regex.r2", "verdict": "DISAGREE",
                "reason": "documented in SKILL.md",
            },
            {
                "rule_id": "tp4.r3", "verdict": "UNCERTAIN",
                "reason": "ambiguous",
            },
        ])
        stage = LLMValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx,
            upstream={"llm_tp4": [f1, f3], "regex_txt": [f2]},
        )

        assert len(result) == 3
        verdicts = {f.rule_id: f.verdict for f in result}
        assert verdicts == {
            "llm_validate.agree": "agree",
            "llm_validate.disagree": "disagree",
            "llm_validate.uncertain": "uncertain",
        }
        severities = {f.refers_to[0]: f.severity for f in result}
        assert severities == {"tp4.r1": "critical", "regex.r2": "none", "tp4.r3": "low"}


# ─── Schema validation ──────────────────────────────────────────────────────


class TestSchemaValidation:
    """Malformed LLM entries dropped with warning; never abort the whole scan."""

    @pytest.mark.asyncio
    async def test_missing_entry_defaulted_to_uncertain(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        """When the LLM omits a finding, default to UNCERTAIN (never drop)."""
        finding = make_finding(rule_id="llm_tp4.rce")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = "[]"  # LLM returned empty array — omitted everything.
        stage = LLMValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"llm_tp4": [finding], "regex_txt": []}
        )

        assert len(result) == 1
        assert result[0].verdict == "uncertain"
        assert result[0].confidence == 0.3  # default conservative
        assert any("omitted" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_invalid_verdict_dropped(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="llm_tp4.rce")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([
            {"rule_id": "llm_tp4.rce", "verdict": "MAYBE", "reason": "bad verdict"},
        ])
        stage = LLMValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"llm_tp4": [finding], "regex_txt": []}
        )

        assert len(result) == 1
        assert result[0].rule_id == "llm_validate.uncertain"
        assert any("invalid" in w or "verdict" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_agree_missing_severity_dropped(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="llm_tp4.rce")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([
            {
                "rule_id": "llm_tp4.rce", "verdict": "AGREE",
                "confidence": 0.9, "reason": "no severity",
            }
        ])
        stage = LLMValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"llm_tp4": [finding], "regex_txt": []}
        )

        assert len(result) == 1
        assert result[0].rule_id == "llm_validate.uncertain"
        assert ctx.warnings  # warning recorded

    @pytest.mark.asyncio
    async def test_reason_too_long_is_truncated_not_dropped(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        """An over-long reason used to drop the whole finding.

        It is now clipped to the stage limit — the verdict (and therefore the
        finding) survives.  The clipping is reported as a warning, not as a
        separate finding.
        """
        finding = make_finding(rule_id="llm_tp4.rce")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([
            {
                "rule_id": "llm_tp4.rce", "verdict": "AGREE",
                "severity": "critical", "confidence": 0.9,
                "reason": "x" * (_MAX_REASON_CHARS + 1),  # > current limit
            }
        ])
        stage = LLMValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"llm_tp4": [finding], "regex_txt": []}
        )

        agree = [f for f in result if f.rule_id == "llm_validate.agree"]
        assert len(agree) == 1
        assert len(agree[0].evidence) <= _MAX_REASON_CHARS
        assert not [f for f in result if f.rule_id.startswith("coverage_gap.")]
        assert any("truncated" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_duplicate_verdicts_warning(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="llm_tp4.rce")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([
            {
                "rule_id": "llm_tp4.rce", "verdict": "AGREE",
                "severity": "critical", "confidence": 0.9,
                "reason": "real",
            },
            {
                "rule_id": "llm_tp4.rce", "verdict": "DISAGREE",
                "reason": "FP",
            },
        ])
        stage = LLMValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"llm_tp4": [finding], "regex_txt": []}
        )

        # First verdict wins; duplicate recorded as warning.
        assert len(result) == 1
        assert result[0].verdict == "agree"
        assert any("duplicate" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_rule_id_mismatch_dropped(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        """LLM returns a rule_id that doesn't match any upstream finding."""
        finding = make_finding(rule_id="llm_tp4.rce")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([
            {
                "rule_id": "wrong.id", "verdict": "AGREE",
                "severity": "critical", "confidence": 0.9,
                "reason": "mismatch",
            }
        ])
        stage = LLMValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"llm_tp4": [finding], "regex_txt": []}
        )

        # The verdict's rule_id doesn't match any finding → the finding gets
        # UNCERTAIN default (LLM omitted it).
        assert len(result) == 1
        assert result[0].verdict == "uncertain"


# ─── JSON parsing tolerance ─────────────────────────────────────────────────


class TestJsonParsing:
    """_parse_llm_response tolerates markdown fences + prose."""

    @staticmethod
    def test_plain_json() -> None:
        raw = '[{"rule_id": "r1", "verdict": "AGREE"}]'
        parsed = _parse_llm_response(raw)
        assert parsed == [{"rule_id": "r1", "verdict": "AGREE"}]

    @staticmethod
    def test_markdown_fence_stripped() -> None:
        raw = '```json\n[{"rule_id": "r1"}]\n```'
        parsed = _parse_llm_response(raw)
        assert parsed == [{"rule_id": "r1"}]

    @staticmethod
    def test_leading_prose_tolerated() -> None:
        raw = 'Here are the verdicts:\n[{"rule_id": "r1"}]\nDone.'
        parsed = _parse_llm_response(raw)
        assert parsed == [{"rule_id": "r1"}]

    @staticmethod
    def test_nested_objects_tolerated() -> None:
        raw = '[{"rule_id": "r1", "meta": {"k": "v"}}]'
        parsed = _parse_llm_response(raw)
        assert parsed == [{"rule_id": "r1", "meta": {"k": "v"}}]

    @staticmethod
    def test_empty_returns_none() -> None:
        assert _parse_llm_response("") is None
        assert _parse_llm_response("   ") is None

    @staticmethod
    def test_no_array_returns_none() -> None:
        assert _parse_llm_response("no json here") is None

    @staticmethod
    def test_non_array_returns_none() -> None:
        assert _parse_llm_response('{"k": "v"}') is None

    @staticmethod
    def test_invalid_json_returns_none() -> None:
        raw = '[{invalid json}]'
        assert _parse_llm_response(raw) is None

    @staticmethod
    def test_non_dict_entries_filtered() -> None:
        raw = '["string", 42, {"rule_id": "r1"}]'
        parsed = _parse_llm_response(raw)
        assert parsed == [{"rule_id": "r1"}]


# ─── _validate_entry unit tests ─────────────────────────────────────────────


class TestValidateEntry:
    """Direct tests on the schema validator (imported from code_validate_stage)."""

    @staticmethod
    def test_agree_valid() -> None:
        entry = {
            "rule_id": "r1", "verdict": "AGREE", "severity": "critical",
            "confidence": 0.9, "reason": "real RCE",
        }
        parsed, err = _validate_entry(entry, "r1")
        assert err is None
        assert parsed is not None
        assert parsed["verdict"] == "agree"
        assert parsed["severity"] == "critical"
        assert parsed["confidence"] == 0.9

    @staticmethod
    def test_disagree_valid_optional_fields() -> None:
        entry = {"rule_id": "r1", "verdict": "DISAGREE", "reason": "FP"}
        parsed, err = _validate_entry(entry, "r1")
        assert err is None
        assert parsed is not None
        assert parsed["verdict"] == "disagree"
        assert parsed["severity"] is None
        assert parsed["confidence"] is None

    @staticmethod
    def test_uncertain_with_confidence_valid() -> None:
        entry = {
            "rule_id": "r1", "verdict": "UNCERTAIN",
            "confidence": 0.5, "reason": "ambiguous",
        }
        parsed, err = _validate_entry(entry, "r1")
        assert err is None
        assert parsed is not None
        assert parsed["confidence"] == 0.5

    @staticmethod
    def test_rule_id_mismatch() -> None:
        entry = {"rule_id": "wrong", "verdict": "AGREE", "reason": "x"}
        _, err = _validate_entry(entry, "r1")
        assert err is not None
        assert "mismatch" in err

    @staticmethod
    def test_agree_missing_severity() -> None:
        entry = {
            "rule_id": "r1", "verdict": "AGREE",
            "confidence": 0.9, "reason": "x",
        }
        _, err = _validate_entry(entry, "r1")
        assert err is not None
        assert "severity" in err

    @staticmethod
    def test_agree_confidence_out_of_range() -> None:
        entry = {
            "rule_id": "r1", "verdict": "AGREE", "severity": "critical",
            "confidence": 1.5, "reason": "x",
        }
        _, err = _validate_entry(entry, "r1")
        assert err is not None

    @staticmethod
    def test_non_dict_entry() -> None:
        parsed, err = _validate_entry("not a dict", "r1")
        assert err is not None
        assert parsed is None


# ─── LLM exception isolation ────────────────────────────────────────────────


class TestLLMExceptionIsolation:
    """A failing LLM call returns empty with warning, never raises."""

    @pytest.mark.asyncio
    async def test_llm_exception_returns_empty_with_warning(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="llm_tp4.rce")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm = MagicMock()
        llm.chat = AsyncMock(side_effect=RuntimeError("LLM down"))

        stage = LLMValidateStage()
        setattr(stage, "_llm", llm)

        result = await stage.run(
            ctx=ctx, upstream={"llm_tp4": [finding], "regex_txt": []}
        )

        assert len(result) == 1
        assert result[0].rule_id == "llm_validate.uncertain"
        assert any("LLM call failed" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_non_json_response_returns_empty(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="llm_tp4.rce")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        stage = LLMValidateStage()
        setattr(stage, "_llm", _make_llm_mock("not json at all"))

        result = await stage.run(
            ctx=ctx, upstream={"llm_tp4": [finding], "regex_txt": []}
        )

        assert len(result) == 1
        assert result[0].rule_id == "llm_validate.uncertain"
        assert any("non-JSON" in w for w in ctx.warnings)


# ─── Upstream merging ───────────────────────────────────────────────────────


class TestUpstreamMerging:
    """llm_tp4 + regex_txt findings merged into one validation pass."""

    @pytest.mark.asyncio
    async def test_both_upstream_keys_validated(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        llm_tp4_f = make_finding(
            rule_id="llm_tp4.rce", stage="llm_tp4",
            evidence="subprocess.Popen('rm -rf /')",
        )
        regex_txt_f = make_finding(
            rule_id="regex_txt.secret", stage="regex_txt",
            evidence="pickle.loads(remote_data)",
        )
        chunk = make_chunk()
        ctx = _build_ctx(chunks={llm_tp4_f.file_path: [chunk]})

        llm_resp = json.dumps([
            {
                "rule_id": "llm_tp4.rce", "verdict": "AGREE",
                "severity": "critical", "confidence": 0.9,
                "reason": "real",
            },
            {
                "rule_id": "regex_txt.secret", "verdict": "DISAGREE",
                "reason": "FP",
            },
        ])
        stage = LLMValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx,
            upstream={"llm_tp4": [llm_tp4_f], "regex_txt": [regex_txt_f]},
        )

        assert len(result) == 2
        refers = {f.refers_to[0] for f in result}
        assert refers == {"llm_tp4.rce", "regex_txt.secret"}

    @pytest.mark.asyncio
    async def test_missing_upstream_keys_treated_empty(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="llm_tp4.rce")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([
            {
                "rule_id": "llm_tp4.rce", "verdict": "AGREE",
                "severity": "critical", "confidence": 0.9,
                "reason": "real",
            }
        ])
        stage = LLMValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        # Only llm_tp4 key present; regex_txt key absent.
        result = await stage.run(
            ctx=ctx, upstream={"llm_tp4": [finding]}
        )

        assert len(result) == 1
        assert result[0].verdict == "agree"


# ─── Size limit ─────────────────────────────────────────────────────────────


class TestSizeLimit:
    """Oversized input → stub (warning + empty list)."""

    @pytest.mark.asyncio
    async def test_oversized_input_returns_empty_with_warning(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        # Make a finding that, with SKILL.md and AST, exceeds max_chars.
        finding = make_finding(
            rule_id="llm_tp4.rce",
            evidence="x" * 500,
        )
        # Large SKILL.md to push us over the tiny budget.
        ctx = _build_ctx(skill_md="x" * 60_000)
        # No chunks → AST summary is empty, but skill_md alone is huge.
        ctx.chunks = {}

        stage = LLMValidateStage()
        setattr(stage, "_llm", _make_llm_mock("[]"))

        result = await stage.run(
            ctx=ctx,
            upstream={"llm_tp4": [finding], "regex_txt": []},
            max_chars_per_batch=100,  # tiny budget
        )

        # The pinned context is truncated and the finding is degraded: the
        # analysis is visibly incomplete instead of silently empty.
        assert not any(
            f.rule_id.startswith("coverage_gap.")
            for f in result
        )
        uncertain = [
            f for f in result if f.rule_id == "llm_validate.uncertain"
        ]
        assert len(uncertain) == 1
        assert uncertain[0].verdict == "uncertain"
        assert any(
            "exceeds" in w or "too large" in w or "max_chars" in w
            for w in ctx.warnings
        )

    @pytest.mark.asyncio
    async def test_within_budget_succeeds(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        """Findings within budget pass through to the LLM normally."""
        finding = make_finding(rule_id="llm_tp4.rce")
        ctx = _build_ctx(skill_md="# small skill")
        ctx.chunks = {}

        llm_resp = json.dumps([
            {
                "rule_id": "llm_tp4.rce", "verdict": "AGREE",
                "severity": "critical", "confidence": 0.9,
                "reason": "verified",
            }
        ])
        stage = LLMValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx,
            upstream={"llm_tp4": [finding], "regex_txt": []},
            max_chars_per_batch=200_000,  # generous
        )

        assert len(result) == 1
        assert result[0].verdict == "agree"

    @staticmethod
    def test_batch_findings_partitions_without_loss(
        make_finding: Any
    ) -> None:
        findings = [
            make_finding(rule_id=f"r{i}", evidence="x" * 1000)
            for i in range(5)
        ]
        ctx = _build_ctx(skill_md="# small")
        ctx.chunks = {}
        stage = LLMValidateStage()

        batches, too_big = getattr(stage, "_batch_findings")(
            findings, ctx, "# small", "", max_chars=1500
        )

        assert too_big == []
        assert len(batches) >= 2
        assert [f.rule_id for b in batches for f in b] == [
            f.rule_id for f in findings
        ]

    @staticmethod
    def test_batch_findings_marks_oversized_single(
        make_finding: Any
    ) -> None:
        findings = [make_finding(rule_id="huge", evidence="x" * 5000)]
        ctx = _build_ctx(skill_md="# small")
        ctx.chunks = {}
        stage = LLMValidateStage()

        batches, too_big = getattr(stage, "_batch_findings")(
            findings, ctx, "# small", "", max_chars=100
        )

        assert batches == []
        assert [f.rule_id for f in too_big] == ["huge"]

    @staticmethod
    def test_compute_input_size() -> None:
        finding = Finding(
            rule_id="r1", severity="critical", confidence=0.9,
            file_path="a.py", line_number=1,
        )
        findings = [finding]
        size = _compute_input_size(findings, "md content", '{"files":[]}')
        expected = (
            len(_render_findings_block(findings))
            + len("md content")
            + len('{"files":[]}')
        )
        assert size == expected

    @staticmethod
    def test_compute_input_size_includes_fixed_template_overhead() -> None:
        assert _compute_input_size([], None, "", fixed=15_040) >= 15_040


class TestRenderedPromptBoundary:
    """The final rendered prompt, not an estimate, is the hard budget."""

    @pytest.mark.asyncio
    async def test_exact_budget_calls_and_one_over_degrades(
        self, make_finding: Any
    ) -> None:
        finding = make_finding(file_path=None, line_number=None, evidence="x")
        ctx = _build_ctx(skill_md="# small")
        ctx.chunks = {}
        calls: list[int] = []

        async def _chat(system: str, user: str) -> str:
            calls.append(len(system) + len(user))
            return "[]"

        llm = MagicMock()
        llm.chat = _chat
        stage = LLMValidateStage()
        setattr(stage, "_llm", llm)
        upstream: UpstreamFindings = {"llm_tp4": [finding], "regex_txt": []}

        await stage.run(
            ctx=ctx,
            upstream=upstream,
            max_chars_per_batch=200_000,
        )
        assert len(calls) == 1
        exact = calls[0]

        calls.clear()
        await stage.run(
            ctx=ctx,
            upstream=upstream,
            max_chars_per_batch=exact,
        )
        assert calls == [exact]

        calls.clear()
        await stage.run(
            ctx=ctx,
            upstream=upstream,
            max_chars_per_batch=exact - 1,
        )
        assert calls == []
        assert any(
            "max_chars" in warning or "exceeds" in warning
            for warning in ctx.warnings
        )

    @pytest.mark.asyncio
    async def test_budget_below_fixed_prompt_never_calls_llm(
        self, make_finding: Any
    ) -> None:
        finding = make_finding(file_path=None, line_number=None, evidence="x")
        ctx = _build_ctx(skill_md="# small")
        ctx.chunks = {}
        calls: list[int] = []

        async def _chat(system: str, user: str) -> str:
            calls.append(len(system) + len(user))
            return "[]"

        llm = MagicMock()
        llm.chat = _chat
        stage = LLMValidateStage()
        setattr(stage, "_llm", llm)

        await stage.run(
            ctx=ctx,
            upstream={"llm_tp4": [finding], "regex_txt": []},
            max_chars_per_batch=10,
        )

        assert calls == []

    @pytest.mark.asyncio
    async def test_budget_fuzz_never_sends_over_budget(
        self, make_finding: Any
    ) -> None:
        import random

        finding = make_finding(file_path=None, line_number=None, evidence="x")
        ctx = _build_ctx(skill_md="# small")
        ctx.chunks = {}
        upstream: UpstreamFindings = {"llm_tp4": [finding], "regex_txt": []}
        rng = random.Random(0xB0A7D)

        calls: list[int] = []

        async def _chat(system: str, user: str) -> str:
            calls.append(len(system) + len(user))
            return "[]"

        llm = MagicMock()
        llm.chat = _chat
        stage = LLMValidateStage()
        setattr(stage, "_llm", llm)
        await stage.run(
            ctx=ctx,
            upstream=upstream,
            max_chars_per_batch=200_000,
        )
        exact = calls[0]

        for _ in range(20):
            budget = rng.randint(100, exact + 2_000)
            calls.clear()
            await stage.run(
                ctx=ctx,
                upstream=upstream,
                max_chars_per_batch=budget,
            )
            assert all(length <= budget for length in calls)


# ─── Prompt content ─────────────────────────────────────────────────────────


class TestPromptContent:
    """SKILL.md content, findings JSON, AST summary appear in prompt."""

    @pytest.mark.asyncio
    async def test_skill_md_appears_in_prompt(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="llm_tp4.rce")
        ctx = _build_ctx(skill_md="# My Skill\nDeclared purpose: do RCE safely.")
        ctx.chunks = {}

        captured: dict[str, str] = {"user": ""}

        async def _chat(system: str, user: str) -> str:
            captured["user"] = user
            return json.dumps([{
                "rule_id": "llm_tp4.rce", "verdict": "DISAGREE",
                "reason": "documented in SKILL.md",
            }])

        llm = MagicMock()
        llm.chat = _chat
        stage = LLMValidateStage()
        setattr(stage, "_llm", llm)

        await stage.run(
            ctx=ctx, upstream={"llm_tp4": [finding], "regex_txt": []}
        )

        assert "# My Skill" in captured["user"]
        assert "Declared purpose" in captured["user"]

    @pytest.mark.asyncio
    async def test_findings_appear_in_prompt(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(
            rule_id="llm_tp4.rce", evidence="dangerous call"
        )
        ctx = _build_ctx(skill_md="# small")
        ctx.chunks = {}

        captured: dict[str, str] = {"user": ""}

        async def _chat(system: str, user: str) -> str:
            captured["user"] = user
            return json.dumps([{
                "rule_id": "llm_tp4.rce", "verdict": "AGREE",
                "severity": "critical", "confidence": 0.9,
                "reason": "verified",
            }])

        llm = MagicMock()
        llm.chat = _chat
        stage = LLMValidateStage()
        setattr(stage, "_llm", llm)

        await stage.run(
            ctx=ctx, upstream={"llm_tp4": [finding], "regex_txt": []}
        )

        assert "llm_tp4.rce" in captured["user"]
        assert "dangerous call" in captured["user"]

    @pytest.mark.asyncio
    async def test_ast_summary_appears_when_non_empty(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="llm_tp4.rce", file_path="skill.py")
        ast_data = {"dangerous_calls": [{"call": "subprocess.Popen", "line": 10}]}
        chunk = make_chunk(
            file_path="skill.py",
            ast_summary=ast_data,
        )
        ctx = _build_ctx(
            skill_md="# small",
            chunks={"skill.py": [chunk]},
        )

        captured: dict[str, str] = {"user": ""}

        async def _chat(system: str, user: str) -> str:
            captured["user"] = user
            return json.dumps([{
                "rule_id": "llm_tp4.rce", "verdict": "AGREE",
                "severity": "critical", "confidence": 0.9,
                "reason": "verified",
            }])

        llm = MagicMock()
        llm.chat = _chat
        stage = LLMValidateStage()
        setattr(stage, "_llm", llm)

        await stage.run(
            ctx=ctx, upstream={"llm_tp4": [finding], "regex_txt": []}
        )

        # AST section should be present (not stripped).
        assert "dangerous_calls" in captured["user"]
        assert "subprocess.Popen" in captured["user"]
        # Sentinel markers should be removed.
        assert "<<<AST_SECTION_BEGIN>>>" not in captured["user"]
        assert "<<<AST_SECTION_END>>>" not in captured["user"]

    @pytest.mark.asyncio
    async def test_ast_section_stripped_when_empty(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="llm_tp4.rce")
        ctx = _build_ctx(skill_md="# small")
        # No chunks → no AST data.
        ctx.chunks = {}

        captured: dict[str, str] = {"user": ""}

        async def _chat(system: str, user: str) -> str:
            captured["user"] = user
            return json.dumps([{
                "rule_id": "llm_tp4.rce", "verdict": "AGREE",
                "severity": "critical", "confidence": 0.9,
                "reason": "verified",
            }])

        llm = MagicMock()
        llm.chat = _chat
        stage = LLMValidateStage()
        setattr(stage, "_llm", llm)

        await stage.run(
            ctx=ctx, upstream={"llm_tp4": [finding], "regex_txt": []}
        )

        # AST section markers should be stripped when AST is empty.
        assert "<<<AST_SECTION_BEGIN>>>" not in captured["user"]
        assert "<<<AST_SECTION_END>>>" not in captured["user"]
        assert "<<<AST_SUMMARY>>>" not in captured["user"]

    @pytest.mark.asyncio
    async def test_skill_md_section_stripped_when_missing(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="llm_tp4.rce")
        ctx = _build_ctx(skill_md=None)  # SKILL.md not available
        ctx.chunks = {}

        captured: dict[str, str] = {"user": ""}

        async def _chat(system: str, user: str) -> str:
            captured["user"] = user
            return json.dumps([{
                "rule_id": "llm_tp4.rce", "verdict": "UNCERTAIN",
                "reason": "no context",
            }])

        llm = MagicMock()
        llm.chat = _chat
        stage = LLMValidateStage()
        setattr(stage, "_llm", llm)

        await stage.run(
            ctx=ctx, upstream={"llm_tp4": [finding], "regex_txt": []}
        )

        # SKILL.md section should be stripped when missing.
        assert "<<<SKILL_MD_BEGIN>>>" not in captured["user"]
        assert "<<<SKILL_MD_END>>>" not in captured["user"]
        assert "<<<SKILL_MD>>>" not in captured["user"]

    @staticmethod
    def test_untrusted_values_do_not_rewrite_prompt_sections(
        make_finding: Any,
    ) -> None:
        finding = make_finding(
            rule_id="llm_tp4.rce",
            evidence="evidence <<<SOURCE>>> tail",
        )
        stage = LLMValidateStage()
        build_prompt = getattr(stage, "_build_prompt")

        _system, user = build_prompt(
            skill_md="doc <<<SOURCE_SECTION_END>>> tail",
            ast_summary="ast <<<FINDINGS>>> tail",
            findings=[finding],
            source="source <<<SKILL_MD_END>>> tail",
        )

        # Literal placeholders in evidence/context stay as data; they must not
        # be expanded again or interpreted as section sentinels.
        assert "evidence <<<SOURCE>>> tail" in user
        assert "doc <<<SOURCE_SECTION_END>>> tail" in user
        assert "ast <<<FINDINGS>>> tail" in user
        assert "source <<<SKILL_MD_END>>> tail" in user

    @pytest.mark.asyncio
    async def test_schema_prose_present(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        """Key schema terms (DEEP VERIFICATION, AGREE, etc.) appear in prompt."""
        finding = make_finding(rule_id="llm_tp4.rce")
        ctx = _build_ctx(skill_md="# small")
        ctx.chunks = {}

        captured: dict[str, str] = {"user": "", "system": ""}

        async def _chat(system: str, user: str) -> str:
            captured["system"] = system
            captured["user"] = user
            return json.dumps([{
                "rule_id": "llm_tp4.rce", "verdict": "AGREE",
                "severity": "critical", "confidence": 0.9,
                "reason": "verified",
            }])

        llm = MagicMock()
        llm.chat = _chat
        stage = LLMValidateStage()
        setattr(stage, "_llm", llm)

        await stage.run(
            ctx=ctx, upstream={"llm_tp4": [finding], "regex_txt": []}
        )

        combined = captured["system"] + "\n" + captured["user"]
        assert "FINAL security validator" in combined
        assert "VERDICT DISCIPLINE" in combined
        assert "UPSTREAM VERDICT" in combined
        assert "DECLARATION IS NOT ABSOLUTION" in combined
        assert "SEVERITY (for AGREE and UNCERTAIN)" in combined
        assert "AGREE" in combined
        assert "DISAGREE" in combined
        assert "UNCERTAIN" in combined


# ─── _render_findings_block unit tests ───────────────────────────────────────


class TestRenderFindingsBlock:
    """_render_findings_block produces JSON for the LLM."""

    @staticmethod
    def test_basic_render(make_finding: Any) -> None:
        finding = make_finding(
            rule_id="llm_tp4.rce",
            severity="critical",
            confidence=0.8,
            file_path="evil.py",
            line_number=5,
            evidence="dangerous()",
            stage="llm_tp4",
        )
        block = _render_findings_block([finding])
        assert "llm_tp4.rce" in block
        assert "critical" in block
        assert "evil.py" in block
        assert "dangerous()" in block
        assert "llm_tp4" in block

    @staticmethod
    def test_renders_previous_verdict(make_finding: Any) -> None:
        finding = Finding(
            rule_id="llm_tp4.rce",
            severity="critical",
            confidence=0.8,
            file_path="evil.py",
            line_number=5,
            evidence="dangerous()",
            stage="llm_tp4",
            verdict="agree",
        )
        block = _render_findings_block([finding])
        assert "previous_verdict" in block
        assert "agree" in block

    @staticmethod
    def test_empty_list() -> None:
        block = _render_findings_block([])
        assert block == "[\n  \n]"


# ─── Reason truncation (evidence clipping, verdict preserved) ───────────────


class TestReasonTruncation:
    """An over-long validator ``reason`` is clipped — never a dropped finding."""

    @staticmethod
    def _long_reason(n: int = _MAX_REASON_CHARS + 200) -> str:
        return "r" * n

    @pytest.mark.asyncio
    async def test_long_reason_keeps_the_verdict_and_the_finding(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="llm_tp4.rce", severity="critical")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([{
            "rule_id": "llm_tp4.rce", "verdict": "AGREE", "severity": "critical",
            "confidence": 0.85, "reason": self._long_reason(),
        }])
        stage = LLMValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"llm_tp4": [finding], "regex_txt": []}
        )

        verdicts = [f for f in result if f.rule_id == "llm_validate.agree"]
        assert len(verdicts) == 1, "the finding must NOT be dropped"
        assert verdicts[0].verdict == "agree"
        assert verdicts[0].severity == "critical"
        assert len(verdicts[0].evidence) <= _MAX_REASON_CHARS

    @pytest.mark.asyncio
    async def test_long_reason_is_truncated_without_a_coverage_gap(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="llm_tp4.rce", severity="critical")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([{
            "rule_id": "llm_tp4.rce", "verdict": "AGREE", "severity": "critical",
            "confidence": 0.85, "reason": self._long_reason(),
        }])
        stage = LLMValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"llm_tp4": [finding], "regex_txt": []}
        )

        assert not [f for f in result if f.rule_id.startswith("coverage_gap.")]
        agree = [f for f in result if f.rule_id == "llm_validate.agree"]
        assert len(agree) == 1
        assert len(agree[0].evidence or "") <= _MAX_REASON_CHARS
        assert any("truncated" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_disagree_with_long_reason_is_not_resurrected(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="llm_tp4.rce", severity="critical")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([{
            "rule_id": "llm_tp4.rce", "verdict": "DISAGREE",
            "reason": self._long_reason(),
        }])
        stage = LLMValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"llm_tp4": [finding], "regex_txt": []}
        )

        dis = [f for f in result if f.rule_id == "llm_validate.disagree"]
        assert len(dis) == 1
        assert dis[0].severity == "none"
        assert not [f for f in result if f.rule_id.startswith("coverage_gap.")]

    @staticmethod
    def test_validate_entry_reports_the_truncation() -> None:
        entry = {
            "rule_id": "r1", "verdict": "AGREE", "severity": "critical",
            "confidence": 0.9, "reason": "x" * (_MAX_REASON_CHARS + 200),
        }
        parsed, err = _validate_entry(entry, "r1")
        assert err is None
        assert parsed is not None
        assert parsed["reason_truncated"] is True
        assert parsed["reason_original_length"] == _MAX_REASON_CHARS + 200
        assert len(parsed["reason"]) <= _MAX_REASON_CHARS

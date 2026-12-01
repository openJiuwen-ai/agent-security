"""Deep branch tests for map-reduce helpers and prompt/parser fallbacks.

``test_mapreduce_branches.py`` covers the main sharding paths.  This module
covers the branches that only fire on malformed model output, unusual prompt
layouts, multi-span source excerpts, and per-batch size fallbacks.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock

import pytest

import security_skill_scan.stages.helpers.coverage_gap as coverage_gap_mod
from security_skill_scan.core.types import (
    CompressionStatus,
    FileChunk,
    Finding,
    SkillContext,
)
from security_skill_scan.stages import llm_tp4_stage as tp4_mod
from security_skill_scan.stages.llm_client import LLMClient
from security_skill_scan.stages.llm_discovery_stage import (
    LLMDiscoveryCodeStage,
    _resolve_prompt_config,
)
from security_skill_scan.stages.llm_discovery_stage import (
    _load_prompt as _load_discovery_prompt,
)
from security_skill_scan.stages.llm_tp4_stage import LLMTP4Stage
from security_skill_scan.stages.llm_validate_stage import (
    LLMValidateStage,
    _compute_input_size,
    _parse_llm_response,
    _read_schema_entry,
    _source_slices,
)

# ─── Helpers ───────────────────────────────────────────────────────────────


def _chunk(content: str, file_path: str = "a.py") -> FileChunk:
    return FileChunk(
        file_path=file_path,
        start_line=1,
        end_line=max(1, len(content.splitlines())),
        is_code=True,
        content=content,
        compressed_content=None,
        compression_status=CompressionStatus.RAW,
        line_map={},
    )


def _ctx(
    *,
    skill_md: str = "# small",
    chunks: dict[str, list[FileChunk]] | None = None,
) -> MagicMock:
    ctx = MagicMock(spec=SkillContext)
    ctx.warnings = []
    ctx.declaration_doc = "SKILL.md"
    chunks = chunks or {}

    def get_raw(rel: str) -> str | None:
        return skill_md if rel == "SKILL.md" else None

    def get_chunks(rel: str) -> list[FileChunk]:
        return chunks.get(rel, [])

    ctx.get_raw.side_effect = get_raw
    ctx.get_chunks.side_effect = get_chunks
    ctx.chunks = chunks
    return ctx


def _llm(response: Any) -> LLMClient:
    llm = MagicMock(spec=LLMClient)
    llm.chat = AsyncMock(return_value=response)  # type: ignore[method-assign]
    return llm


def _finding(
    rule_id: str = "llm_tp4.rce",
    *,
    file_path: str = "a.py",
    line_number: int = 1,
    severity: str = "critical",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,  # type: ignore[arg-type]
        confidence=0.8,
        file_path=file_path,
        line_number=line_number,
        evidence="evidence",
        stage="llm_tp4",
    )


def _validate_entry(rule_id: str, verdict: str = "AGREE") -> dict[str, Any]:
    entry: dict[str, Any] = {
        "rule_id": rule_id,
        "verdict": verdict,
        "reason": "ok",
    }
    if verdict == "AGREE":
        entry["severity"] = "critical"
        entry["confidence"] = 0.9
    return entry


# ─── source excerpts ───────────────────────────────────────────────────────


class TestSourceSlicesBranches:
    @staticmethod
    def test_merges_nearby_hits_and_splits_far_apart_hits() -> None:
        content = "\n".join(f"L{i}" for i in range(1, 101))
        ctx = _ctx(chunks={"a.py": [_chunk(content)]})
        findings = [
            _finding("r1", line_number=10),
            _finding("r2", line_number=15),
            _finding("r3", line_number=60),
        ]

        out = _source_slices(ctx, findings, window=12)

        assert out.count("--- a.py:") == 2
        assert "L10" in out
        assert "L60" in out

    @staticmethod
    def test_skips_out_of_range_and_missing_files() -> None:
        ctx = _ctx(chunks={"a.py": [_chunk("1\n2\n3\n4\n5")]})
        findings = [
            _finding("r1", line_number=90),
            _finding("r2", file_path="missing.py", line_number=1),
        ]

        assert _source_slices(ctx, findings, window=12) == ""

    @staticmethod
    def test_window_zero_returns_empty() -> None:
        ctx = _ctx(chunks={"a.py": [_chunk("1\n2\n3")]})

        assert _source_slices(ctx, [_finding(line_number=1)], window=0) == ""


# ─── JSON parsing / salvage ────────────────────────────────────────────────


class TestValidateResponseParsingBranches:
    @staticmethod
    def test_salvages_entry_with_unescaped_quote_in_reason() -> None:
        raw = (
            '[{"rule_id": "r1", "verdict": "AGREE", "severity": "high", '
            '"confidence": 0.9, "reason": "he said "delete now" to me"}]'
        )

        parsed = _parse_llm_response(raw)

        assert parsed is not None
        assert len(parsed) == 1
        assert parsed[0]["rule_id"] == "r1"
        assert parsed[0]["verdict"] == "AGREE"
        assert "delete now" in parsed[0]["reason"]

    @staticmethod
    def test_fence_without_closing_fence_is_still_parsed() -> None:
        raw = '```json\n[{"rule_id": "r1", "verdict": "AGREE"}]'

        assert _parse_llm_response(raw) == [
            {"rule_id": "r1", "verdict": "AGREE"}
        ]

    @staticmethod
    def test_unbalanced_array_returns_none() -> None:
        assert _parse_llm_response('[{"rule_id": "r1"') is None

    @staticmethod
    def test_salvage_without_verdict_returns_none() -> None:
        raw = '[{"rule_id": "r1", "reason": "unterminated "quote"}]'

        assert _parse_llm_response(raw) is None

    @staticmethod
    def test_read_schema_entry_defaults_optional_fields() -> None:
        entry = _read_schema_entry('{"rule_id": "r1", "verdict": "AGREE"}')

        assert entry is not None
        assert entry["confidence"] is None
        assert entry["reason"] == ""

    @staticmethod
    def test_read_schema_entry_requires_rule_id_and_verdict() -> None:
        assert _read_schema_entry('{"verdict": "AGREE"}') is None
        assert _read_schema_entry('{"rule_id": "r1"}') is None

    @staticmethod
    def test_read_schema_entry_unescapes_reason() -> None:
        entry = _read_schema_entry(
            '{"rule_id": "r1", "verdict": "AGREE", '
            '"reason": "a \\"b\\" \\n c"}'
        )

        assert entry is not None
        assert entry["reason"] == 'a "b" \n c'


# ─── validate prompt splitting / per-batch fallback ────────────────────────


class TestValidatePromptAndBatchBranches:
    @staticmethod
    def test_split_template_without_user_marker_uses_default_system() -> None:
        stage = LLMValidateStage()
        setattr(stage, "_prompt_template", "plain prompt without markers")

        system, user = getattr(cast(Any, stage), "_split_template")()

        assert "strict security auditor" in system
        assert user == "plain prompt without markers"

    @staticmethod
    def test_split_template_strips_system_marker() -> None:
        stage = LLMValidateStage()
        setattr(stage, "_prompt_template", "<<<SYSTEM>>>\nSYS\n<<<USER>>>\nUSER")

        system, user = getattr(cast(Any, stage), "_split_template")()

        assert system == "SYS"
        assert user == "USER"

    @pytest.mark.asyncio
    async def test_empty_batch_does_not_call_llm(self) -> None:
        stage = LLMValidateStage()
        llm = _llm("[]")

        result = await getattr(cast(Any, stage), "_scan_batch")(
            [], _ctx(), llm, None, "", max_chars=1000
        )

        assert result == []
        cast(AsyncMock, llm.chat).assert_not_awaited()

    @pytest.mark.asyncio
    async def test_source_window_shrinks_until_prompt_fits(self) -> None:
        content = "\n".join(f"L{i}" for i in range(1, 501))
        ctx = _ctx(chunks={"a.py": [_chunk(content)]})
        finding = _finding(line_number=10)

        full = _source_slices(ctx, [finding], window=12)
        half = _source_slices(ctx, [finding], window=6)
        full_size = _compute_input_size([finding], None, "", full)
        half_size = _compute_input_size([finding], None, "", half)
        assert full_size > half_size

        stage = LLMValidateStage()
        llm = _llm(json.dumps([_validate_entry("llm_tp4.rce")]))
        result = await getattr(cast(Any, stage), "_scan_batch")(
            [finding],
            ctx,
            llm,
            None,
            "",
            max_chars=(full_size + half_size) // 2,
        )

        assert [f.verdict for f in result] == ["agree"]
        assert not any("degrading this batch" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_per_batch_degrade_when_even_minimal_prompt_is_too_big(self) -> None:
        stage = LLMValidateStage()
        llm = _llm("[]")
        ctx = _ctx()

        result = await getattr(cast(Any, stage), "_scan_batch")(
            [_finding()], ctx, llm, None, "", max_chars=10
        )

        assert len(result) == 1
        assert result[0].rule_id == "llm_validate.uncertain"
        cast(AsyncMock, llm.chat).assert_not_awaited()
        assert any("degrading this batch" in w for w in ctx.warnings)


# ─── verdict pairing ───────────────────────────────────────────────────────


class TestValidatePairingBranches:
    @staticmethod
    def test_non_positional_uses_per_rule_queue() -> None:
        findings = [
            _finding("r1", file_path="a.py"),
            _finding("r2", file_path="b.py"),
        ]
        parsed = [
            _validate_entry("r2", "AGREE"),
            _validate_entry("r1", "DISAGREE"),
        ]

        result = getattr(cast(Any, LLMValidateStage), "_pair_verdicts_to_findings")(
            parsed, findings, _ctx()
        )

        by_rule = {f.refers_to[0]: f.verdict for f in result}
        assert by_rule == {"r1": "disagree", "r2": "agree"}

    @staticmethod
    def test_duplicate_rule_ids_consume_queue_and_warn() -> None:
        findings = [
            _finding("r1", file_path="a.py"),
            _finding("r1", file_path="b.py"),
        ]
        parsed = [
            _validate_entry("r1", "AGREE"),
            _validate_entry("r1", "DISAGREE"),
            _validate_entry("r1", "UNCERTAIN"),
        ]
        ctx = _ctx()

        result = getattr(cast(Any, LLMValidateStage), "_pair_verdicts_to_findings")(
            parsed, findings, ctx
        )

        assert [f.verdict for f in result] == ["agree", "disagree"]
        assert any("duplicate" in w for w in ctx.warnings)

    @staticmethod
    def test_entry_without_rule_id_is_ignored() -> None:
        parsed = [{"verdict": "AGREE", "reason": "no id"}]
        ctx = _ctx()

        result = getattr(cast(Any, LLMValidateStage), "_pair_verdicts_to_findings")(
            parsed, [_finding("r1")], ctx
        )

        assert len(result) == 1
        assert result[0].verdict == "uncertain"
        assert any("omitted" in w for w in ctx.warnings)

    @staticmethod
    def test_non_agree_without_confidence_defaults_to_half() -> None:
        parsed = [{"rule_id": "r1", "verdict": "UNCERTAIN", "reason": "maybe"}]

        result = getattr(cast(Any, LLMValidateStage), "_pair_verdicts_to_findings")(
            parsed, [_finding("r1")], _ctx()
        )

        assert result[0].confidence == 0.5

    @staticmethod
    def test_agree_upgrades_severity_but_never_lowers_it() -> None:
        upgraded = getattr(cast(Any, LLMValidateStage), "_pair_verdicts_to_findings")(
            [_validate_entry("r1", "AGREE")],
            [_finding("r1", severity="low")],
            _ctx(),
        )
        assert upgraded[0].severity == "critical"

        lowered = getattr(cast(Any, LLMValidateStage), "_pair_verdicts_to_findings")(
            [
                {
                    "rule_id": "r1",
                    "verdict": "AGREE",
                    "severity": "low",
                    "confidence": 0.9,
                    "reason": "ok",
                }
            ],
            [_finding("r1", severity="critical")],
            _ctx(),
        )
        assert lowered[0].severity == "critical"


# ─── discovery helpers / custom prompt ─────────────────────────────────────


class TestDiscoveryHelperBranches:
    @staticmethod
    def test_unknown_stage_name_raises() -> None:
        with pytest.raises(ValueError, match="Unknown llm_discovery stage"):
            _resolve_prompt_config("not-a-stage")

    @staticmethod
    def test_load_prompt_requires_user_sentinel(tmp_path: Path) -> None:
        prompt = tmp_path / "no-sentinel.txt"
        prompt.write_text("plain text", encoding="utf-8")

        with pytest.raises(ValueError, match="missing"):
            _load_discovery_prompt(prompt)

    @staticmethod
    def test_fence_without_closing_fence_is_parsed() -> None:
        raw = '```json\n[{"rule_id": "d1"}]'

        assert getattr(LLMDiscoveryCodeStage, "_parse_llm_response")(raw) == [
            {"rule_id": "d1"}
        ]

    @staticmethod
    def test_unbalanced_and_invalid_json_return_none() -> None:
        parse = getattr(LLMDiscoveryCodeStage, "_parse_llm_response")

        assert parse('[{"rule_id": "d1"') is None
        assert parse("[{bad}]") is None
        assert parse('{"rule_id": "d1"}') is None

    @pytest.mark.asyncio
    async def test_explicit_prompt_param_is_loaded(self) -> None:
        ctx = _ctx(chunks={"a.py": [_chunk("print(1)")]})
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", _llm(
            json.dumps(
                [
                    {
                        "rule_id": "D1",
                        "category": "exec",
                        "severity": "high",
                        "confidence": 0.8,
                        "file_path": "a.py",
                        "line_number": 1,
                        "message": "exec",
                    }
                ]
            )
        ))

        result = await stage.run(ctx, {}, prompt="code_discovery.txt")

        assert len(result) == 1
        assert result[0].rule_id == "D1"


# ─── tp4 helpers ───────────────────────────────────────────────────────────


class TestTP4HelperBranches:
    @staticmethod
    def test_prompt_without_sentinel_raises(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / "no-sentinel.txt").write_text("plain", encoding="utf-8")
        monkeypatch.setattr(tp4_mod, "_PROMPT_DIR", tmp_path)
        getattr(tp4_mod, "_PROMPT_CACHE").clear()

        try:
            with pytest.raises(ValueError, match="missing"):
                getattr(tp4_mod, "_load_prompt")("no-sentinel.txt")
        finally:
            getattr(tp4_mod, "_PROMPT_CACHE").clear()

    @staticmethod
    def test_parse_strips_incomplete_think_block() -> None:
        data, err = getattr(LLMTP4Stage, "_parse_llm_response")(
            '{"mismatch": false, "confidence": 0.2} <think>unclosed'
        )

        assert err is None
        assert data == {"mismatch": False, "confidence": 0.2}

    @staticmethod
    def test_parse_fence_without_closing_fence() -> None:
        data, err = getattr(LLMTP4Stage, "_parse_llm_response")(
            '```json\n{"mismatch": true, "confidence": 0.9}'
        )

        assert err is None
        assert data == {"mismatch": True, "confidence": 0.9}

    @staticmethod
    def test_parse_array_before_object() -> None:
        data, err = getattr(LLMTP4Stage, "_parse_llm_response")(
            '[{"mismatch": true, "confidence": 0.9}]'
        )

        assert err is None
        assert data == {"mismatch": True, "confidence": 0.9}

    @staticmethod
    def test_parse_unbalanced_and_bad_json() -> None:
        parse = getattr(LLMTP4Stage, "_parse_llm_response")

        assert parse('{"mismatch": true') == (None, "JSON decode failed")
        assert parse('{"mismatch": tru}') == (None, "JSON decode failed")
        assert parse("hello") == (None, "no JSON found")

    @staticmethod
    def test_validate_tp4_rejects_non_string_reasoning() -> None:
        parsed, err = getattr(tp4_mod, "_validate_tp4")(
            {"mismatch": False, "confidence": 0.5, "reasoning": 123}
        )

        assert parsed is None
        assert err is not None

    @staticmethod
    def test_derive_severity_low_and_bad_thresholds() -> None:
        assert getattr(LLMTP4Stage, "_derive_severity")(0.4, {"high": 0.8, "medium": 0.5}) == "low"
        assert getattr(LLMTP4Stage, "_derive_severity")(0.6, cast(Any, {"high": "bad"})) == "medium"


# ─── coverage-gap confidence floor with zero weight ────────────────────────


class TestCoverageGapZeroWeightBranch:
    @staticmethod
    def test_zero_weight_uses_plain_confidence_floor(
        monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def zero_weight(_severity: str) -> float:
            return 0.0

        monkeypatch.setattr(coverage_gap_mod, "severity_weight", zero_weight)

        finding = coverage_gap_mod.make_coverage_gap_finding(
            rule_id="coverage_gap.test.zero",
            risk_point="gap",
            evidence="gap",
            severity="medium",
            confidence=0.1,
            min_risk=0.3,
        )

        assert finding.confidence == 0.3


# ─── remaining defensive/parser branches ───────────────────────────────────


class TestRemainingParserBranches:
    @staticmethod
    def test_nested_array_in_validate_response() -> None:
        raw = '[[{"rule_id": "r1", "verdict": "AGREE"}]]'

        parsed = _parse_llm_response(raw)

        assert parsed == []

    @staticmethod
    def test_salvage_reason_with_trailing_comma_and_no_quote() -> None:
        with_comma = _read_schema_entry(
            '{"rule_id": "r1", "verdict": "AGREE", "reason": "x",}'
        )
        assert with_comma is not None
        assert with_comma["reason"] == "x"

        no_quote = _read_schema_entry(
            '{"rule_id": "r1", "verdict": "AGREE", "reason": "open'
        )
        assert no_quote is not None
        assert no_quote["reason"] == "open"

    @staticmethod
    def test_nested_array_in_discovery_response() -> None:
        raw = '[[{"rule_id": "d1"}]]'

        assert getattr(LLMDiscoveryCodeStage, "_parse_llm_response")(raw) == []

    @staticmethod
    def test_tp4_object_before_array() -> None:
        data, err = getattr(LLMTP4Stage, "_parse_llm_response")('{"mismatch": true} [1, 2]')

        assert err is None
        assert data == {"mismatch": True}

    @staticmethod
    def test_tp4_nested_object() -> None:
        data, err = getattr(LLMTP4Stage, "_parse_llm_response")('{"a": {"b": 1}}')

        assert err is None
        assert data == {"a": {"b": 1}}


class TestCoverageGapMarkerDropsAllParts:
    @staticmethod
    def test_marker_larger_than_budget_drops_kept_parts() -> None:
        parts = [("first", "abc")] + [(f"file{i}", "x" * 200) for i in range(100)]

        rendered, omitted = coverage_gap_mod.fit_parts_to_budget(parts, 520)

        assert len(rendered) <= 520
        assert len(omitted) == len(parts)

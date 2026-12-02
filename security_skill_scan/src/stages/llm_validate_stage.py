"""LLM validation stage — LLM deep verification of llm_tp4 + regex_txt findings.

Receives findings from the ``llm_tp4`` and ``regex_txt`` stages and uses an
LLM to perform **deep verification** of each finding — comparing against the
skill's declared purpose (SKILL.md) and the code/text structure (AST summary)
— yielding a verdict (``agree`` / ``disagree`` / ``uncertain``) per finding.

Spec §9 — default stage, **async**, validator.
Upstream: ``{"llm_tp4": [...], "regex_txt": [...]}``

Single-batch design (§13):
- This stage makes **one** LLM call for all findings (no map-reduce, no
  sharding).  If the estimated prompt size exceeds ``max_chars_per_batch```,
  the stage **degrades**: each upstream finding is wrapped as an ``uncertain``
  validator finding (via :func:`make_validator_finding`, conservative
  confidence 0.3, severity preserved). This keeps the risk signal visible
  in the summary score while recording that no deep verification was performed.
  Previously this branch returned an empty stub, silently dropping all upstream
  findings from the risk score.
- **Pinned context** (Strategy D): SKILL.md and the aggregated AST summary
  are included in the prompt so the LLM can judge "is this behavior
  documented" — the key DISAGREE signal for false-positive suppression.
- Verdict findings are built via :func:`make_validator_finding` so the
  severity-preservation contract (§9.0.1) is honoured automatically.

LLM-client injection:
- The orchestrator may set ``stage._llm`` to a shared :class:`LLMClient`
  after construction.  When absent, the stage returns empty findings with a
  warning rather than raising — so a missing LLM endpoint never blocks the
  scan DAG.
"""

from __future__ import annotations

import dataclasses
import json
import re
from pathlib import Path
from typing import Any, ClassVar

from security_skill_scan.core.logging import get_logger
from security_skill_scan.core.stages import UpstreamFindings
from security_skill_scan.core.types import (
    Finding,
    SkillContext,
    make_validator_finding,
)
from security_skill_scan.stages.code_validate_stage import (
    _MAX_REASON_CHARS,
    _aggregate_ast_summary,
    _strip_sentinel_section,
    _validate_entry,
)
from security_skill_scan.stages.helpers.coverage_gap import make_coverage_gap_finding
from security_skill_scan.stages.helpers.dedup import dedup_findings
from security_skill_scan.stages.helpers.map_reduce import _run_with_concurrency
from security_skill_scan.stages.llm_client import LLMClient

log = get_logger(__name__)


# ─── Prompt loading ────────────────────────────────────────────────────────

_PROMPT_PATH = Path(__file__).resolve().parent / "prompts" / "llm_validate.txt"


def _load_prompt() -> str:
    """Load and return the llm_validate prompt text.

    The prompt file uses ``<<<SYSTEM>>>`` / ``<<<USER>>>`` to delimit the
    system and user sections, and sentinel placeholders (``<<<SKILL_MD>>>``,
    ``<<<AST_SUMMARY>>>``, ``<<<FINDINGS>>>``) for substitution.  We return
    it raw and let the caller split and substitute — ``str.format`` would
    choke on the JSON braces in the schema.
    """
    try:
        return _PROMPT_PATH.read_text(encoding="utf-8")
    except OSError as exc:
        log.warning(
            "llm_validate_prompt_missing",
            path=str(_PROMPT_PATH),
            error=str(exc),
        )
        return ""


# ─── Context rendering (single batch, no indices) ──────────────────────────


def _render_findings_block(findings: list[Finding]) -> str:
    """Render a JSON array describing *all* findings for the LLM prompt.

    Each entry: rule_id, scanner_severity, scanner_confidence, file_path,
    line_number, evidence, stage, verdict (if any).  No field is truncated.

    Args:
        findings: All upstream findings to validate.
    """
    parts: list[str] = []
    for f in findings:
        entry: dict[str, Any] = {
            "rule_id": f.rule_id,
            "scanner_severity": f.severity,
            "scanner_confidence": f.confidence,
            "file_path": f.file_path,
            "line_number": f.line_number,
            "evidence": f.evidence or "",
            "stage": f.stage,
        }
        if f.verdict is not None:
            entry["previous_verdict"] = f.verdict
        parts.append(json.dumps(entry, ensure_ascii=False))
    return "[\n  " + ",\n  ".join(parts) + "\n]"


def _compute_input_size(
    findings: list[Finding],
    skill_md: str | None,
    ast_json: str,
    source: str = "",
) -> int:
    """Estimate the total prompt character count.

    Used to decide whether the single-batch call would exceed
    ``max_chars_per_batch``.

    Args:
        findings: All upstream findings (~120 chars per finding JSON entry).
        skill_md: SKILL.md raw content (or ``None`` if absent).
        ast_json: Aggregated AST summary JSON string.
        source: Verbatim source excerpts around each finding's location.
    """
    # Use the actual rendered JSON, not a fixed per-finding estimate: a
    # finding's evidence can be hundreds of chars, and the old 120-char
    # estimate let an over-budget prompt through.
    finding_chars = len(_render_findings_block(findings))
    md_chars = len(skill_md) if skill_md else 0
    return finding_chars + md_chars + len(ast_json) + len(source)


def _source_slices(
    ctx: SkillContext,
    findings: list[Finding],
    window: int = 12,
) -> str:
    """Render the verbatim lines around each locatable finding's position.

    Without this, ``llm_validate`` only sees SKILL.md and an aggregated AST
    summary — it cannot check whether the finding's own location actually
    says what the finding claims.  A validator that cannot see the evidence
    either rejects real findings (a lost true positive) or accepts them on
    vibes (a false positive).  Handing it the cited lines gives the verdict
    something to stand on.

    Only findings that carry a ``file_path`` **and** a positive
    ``line_number`` can be located; the rest are skipped.  Nearby hits in
    the same file are merged into one excerpt so the prompt does not repeat
    the same file many times.

    Args:
        ctx: Scan context (chunk / raw-file lookup).
        findings: The upstream findings being validated.
        window: Number of lines to show on each side of the cited line.

    Returns:
        The excerpt block, or ``""`` when nothing could be located.
    """
    if window <= 0:
        return ""
    lines_by_file: dict[str, set[int]] = {}
    for f in findings:
        if not f.file_path or not f.line_number or f.line_number <= 0:
            continue
        lines_by_file.setdefault(f.file_path, set()).add(f.line_number)
    if not lines_by_file:
        return ""

    parts: list[str] = []
    for path in sorted(lines_by_file):
        chunks = ctx.get_chunks(path)
        # Map original line numbers to text.  A compressed chunk's content is
        # not at the same coordinates as the finding, so use line_map when it
        # is present instead of indexing the concatenated text directly.
        original_lines: dict[int, str] = {}
        if chunks:
            for chunk in chunks:
                content_lines = chunk.effective_content.split("\n")
                for offset, line in enumerate(content_lines, start=1):
                    if chunk.line_map:
                        original_no = chunk.line_map.get(
                            offset, chunk.start_line + offset - 1
                        )
                    else:
                        original_no = chunk.start_line + offset - 1
                    original_lines[original_no] = line
        else:
            raw = ctx.get_raw(path) or ""
            if not raw:
                continue
            for original_no, line in enumerate(raw.split("\n"), start=1):
                original_lines[original_no] = line
        if not original_lines:
            continue

        wanted = sorted(lines_by_file.get(path, []))
        if not wanted:
            continue
        # Merge hits that are close enough to share one excerpt.
        spans: list[tuple[int, int]] = []
        start = prev = wanted[0]
        for ln in wanted[1:]:
            if ln - prev <= window * 2:
                prev = ln
            else:
                spans.append((start, prev))
                start = prev = ln
        spans.append((start, prev))
        for s, e in spans:
            lo = max(1, s - window)
            hi = e + window
            excerpt = [
                original_lines[n]
                for n in range(lo, hi + 1)
                if n in original_lines
            ]
            if not excerpt:
                continue
            parts.append(
                f"--- {path}:{s}-{e} ---\n" + "\n".join(excerpt)
            )
    return "\n\n".join(parts)


# ─── LLM response parsing (tolerates fences + prose) ──────────────────────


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
    stripped = raw.strip()
    if stripped.startswith("```"):
        stripped = re.sub(r"^```[a-zA-Z]*\n", "", stripped)
        if stripped.endswith("```"):
            stripped = stripped[: -3].rstrip()

    start = stripped.find("[")
    if start == -1:
        return None
    depth = 0
    end = -1
    for i in range(start, len(stripped)):
        ch = stripped[i]
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                end = i
                break
    if end == -1:
        return None
    candidate = stripped[start:end + 1]
    try:
        data = json.loads(candidate)
    except json.JSONDecodeError:
        # The array as a whole is not valid JSON.  A single unescaped quote
        # inside one ``reason`` string used to cost the WHOLE batch: the
        # stage returned no verdicts at all, so every finding of that skill
        # went into the report unvalidated — and an unvalidated malicious
        # skill was scored as clean.  Salvage what can be read instead.
        salvaged = _salvage_entries(stripped)
        return salvaged or None
    if not isinstance(data, list):
        return None
    return [e for e in data if isinstance(e, dict)]


# Field names of the validator output schema.  Used by the salvage parser
# below; the schema is fixed by the prompt, so this is not sample-specific.
_SCHEMA_FIELDS = ("rule_id", "verdict", "severity", "confidence", "reason")

# Severity ordering used when comparing the scanner's severity with the
# validator's own.  Higher rank = more severe.
_SEVERITY_RANK: dict[str, int] = {
    "none": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def _salvage_entries(text: str) -> list[dict[str, Any]]:
    """Recover verdict entries from a malformed JSON array.

    The LLM occasionally emits a string value containing a raw double quote
    (e.g. a quoted phrase inside ``reason``), which makes the whole array
    un-parseable.  Rather than losing every verdict, split the text on
    entry boundaries and read each entry's fields directly.

    The parser is schema-driven (``_SCHEMA_FIELDS``), not sample-driven: it
    works for any skill and any finding set.
    """
    entries: list[dict[str, Any]] = []
    # Entry boundaries: every top-level object that starts a verdict entry.
    starts = [m.start() for m in re.finditer(r'\{\s*"rule_id"\s*:', text)]
    if not starts:
        return []
    bounds = starts + [len(text)]
    for i in range(len(starts)):
        chunk = text[bounds[i]:bounds[i + 1]]
        entry = _read_schema_entry(chunk)
        if entry is not None:
            entries.append(entry)
    return entries


def _read_schema_entry(chunk: str) -> dict[str, Any] | None:
    """Read one verdict entry out of a raw text chunk, field by field."""
    rid_m = re.search(r'"rule_id"\s*:\s*"([^"]*)"', chunk)
    if not rid_m:
        return None
    entry: dict[str, Any] = {"rule_id": rid_m.group(1)}
    ver_m = re.search(r'"verdict"\s*:\s*"([^"]*)"', chunk)
    if not ver_m:
        return None
    entry["verdict"] = ver_m.group(1)
    sev_m = re.search(r'"severity"\s*:\s*"([^"]*)"', chunk)
    entry["severity"] = sev_m.group(1) if sev_m else None
    conf_m = re.search(r'"confidence"\s*:\s*([0-9]*\.?[0-9]+)', chunk)
    if conf_m:
        try:
            entry["confidence"] = float(conf_m.group(1))
        except ValueError:
            entry["confidence"] = None
    else:
        entry["confidence"] = None
    reason = ""
    r_m = re.search(r'"reason"\s*:\s*"', chunk)
    if r_m:
        reason = chunk[r_m.end():]
        # Strip the JSON closing of the string and of the object.
        reason = reason.rstrip()
        while reason and reason[-1] in "]}":
            reason = reason[:-1].rstrip()
        if reason.endswith(","):
            reason = reason[:-1].rstrip()
        if reason.endswith('"'):
            reason = reason[:-1]
        # Undo the escapes the model did apply.
        reason = reason.replace('\\"', '"').replace("\\n", "\n").replace("\\t", "\t")
        reason = reason.replace("\\\\", "\\")
    entry["reason"] = reason
    return entry


# ─── Stage ─────────────────────────────────────────────────────────────────


class LLMValidateStage:
    """Async stage that validates llm_tp4 / regex_txt findings via LLM.

    For each upstream finding the stage asks the LLM whether the finding is
    a true positive (``agree``), a false positive (``disagree``), or ambiguous
    (``uncertain``).  Findings produced by this stage carry a ``verdict``
    field and reference the original finding's ``rule_id`` via ``refers_to``.

    Single-batch design (§13): one LLM call for all findings.  If the
    estimated prompt size exceeds ``max_chars_per_batch``, a warning is
    emitted and an empty list is returned (no silent truncation).

    Note: this stage uses SKILL.md for declared-purpose judgment, and the
    aggregated AST summary for structural context — unlike code_validate
    which traces source ranges directly.
    """

    name: ClassVar[str] = "llm_validate"

    # Default knob (overridable via flow YAML ``params:``).
    _DEFAULT_MAX_CHARS_PER_BATCH: int = 60_000
    """Input-char budget for the single LLM call (default 60 000)."""

    _SOURCE_WINDOW: int = 12
    """Lines shown on each side of a finding's cited line.

    The validator can only judge a finding it can see, so the lines around
    its location are handed to the model.  When the prompt budget is tight
    this window is halved until the call fits; only when even a minimal
    excerpt does not fit does the stage degrade to UNCERTAIN verdicts.
    """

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
        """Validate upstream llm_tp4 / regex_txt findings with LLM verdicts.

        Args:
            ctx: Scan context (used for skill_md lookup, chunk lookups,
                 and ``ctx.warnings``).
            upstream: Findings from dependent stages.
                      Keys: ``"llm_tp4"``, ``"regex_txt"``.
            **params: Optional configuration overrides from flow YAML.
                Supported keys:
                - ``max_chars_per_batch``: input-char budget for the LLM call
                  (default 60_000).  Exceeded → stub (warning + empty list).

        Returns:
            List of verdict findings.  Empty when upstream has no findings,
            when no LLM client is configured (with a warning), or when the
            input exceeds ``max_chars_per_batch`` (with a warning).
        """
        findings: list[Finding] = []

        if ctx is None:
            return findings

        # 1. Collect upstream findings (llm_tp4 + regex_txt).
        upstream_findings = self._collect_upstream(upstream)
        if not upstream_findings:
            return findings

        # 2. Resolve LLM client — graceful when absent.
        llm = self._llm
        if llm is None:
            ctx.warnings.append(
                "llm_validate: no LLM client configured; degrading upstream findings"
            )
            log.warning("llm_validate_no_llm")
            findings.extend(self._degrade(upstream_findings, ctx, reason="no LLM client configured"))
            return findings

        max_chars = int(
            params.get("max_chars_per_batch", self._DEFAULT_MAX_CHARS_PER_BATCH)
        )

        # 3. Aggregate AST summary across ALL files in ctx (not just finding
        #    files).  This gives the LLM a more complete structural picture.
        all_files = set(ctx.chunks.keys()) if ctx.chunks else set()
        ast_summary = _aggregate_ast_summary(all_files, ctx)

        # 4. Load SKILL.md for declared-purpose judgment.
        skill_md = ctx.get_raw(ctx.declaration_doc)
        max_concurrency = int(params.get("max_concurrency", 2))

        # 5. If the pinned context alone cannot fit, trim it rather than
        #    degrading every finding.  AST is a structural convenience; the
        #    declaration is the "documented purpose" evidence, so drop AST
        #    first and only truncate SKILL.md as a last resort.
        system_prompt, _unused = self._split_template()
        fixed = len(system_prompt) + len(self._user_template())
        if fixed + len(ast_summary) + (len(skill_md) if skill_md else 0) > max_chars:
            ast_summary = ""
            if fixed + (len(skill_md) if skill_md else 0) > max_chars and skill_md:
                keep = max(0, max_chars - fixed - 512)
                if keep < len(skill_md):
                    ctx.warnings.append(
                        "llm_validate: SKILL.md truncated to fit the prompt "
                        f"budget ({len(skill_md)} -> {keep} chars)"
                    )
                    findings.append(
                        make_coverage_gap_finding(
                            rule_id="coverage_gap.llm_validate.context_truncated",
                            risk_point=(
                                "LLM validation used a truncated declaration "
                                "document"
                            ),
                            evidence=(
                                f"SKILL.md was truncated to {keep} characters "
                                f"because the prompt budget is {max_chars}"
                            ),
                        )
                    )
                    skill_md = skill_md[:keep]

        if fixed + len(ast_summary) + (len(skill_md) if skill_md else 0) > max_chars:
            ctx.warnings.append(
                "llm_validate: pinned context alone exceeds "
                f"max_chars_per_batch {max_chars}; degrading to uncertain"
            )
            findings.extend(self._degrade(upstream_findings, ctx, reason="no LLM client configured"))
            return findings

        # 6. Fast path: all findings + evidence fit one call.  Only split when
        #    the budget is genuinely exceeded, so small skills keep the
        #    original single-call behaviour.
        source = _source_slices(ctx, upstream_findings, window=self._SOURCE_WINDOW)
        estimated = _compute_input_size(
            upstream_findings, skill_md, ast_summary, source
        )
        if estimated <= max_chars:
            return findings + await self._scan_batch(
                upstream_findings,
                ctx,
                llm,
                skill_md,
                ast_summary,
                max_chars=max_chars,
            )

        # 7. Batch findings greedily.  A single finding whose own evidence
        #    cannot fit is degraded alone; the rest still get deep
        #    verification.
        batches, too_big = self._batch_findings(
            upstream_findings,
            ctx,
            skill_md,
            ast_summary,
            max_chars,
        )
        for original in too_big:
            ctx.warnings.append(
                f"llm_validate: finding {original.rule_id!r} cannot fit "
                f"max_chars_per_batch {max_chars}; degrading it to UNCERTAIN"
            )
            findings.extend(self._degrade([original], ctx))

        coros = [
            self._scan_batch(
                batch,
                ctx,
                llm,
                skill_md,
                ast_summary,
                max_chars=max_chars,
            )
            for batch in batches
        ]
        per_batch = await _run_with_concurrency(coros, max_concurrency)
        for batch_result in per_batch:
            findings.extend(batch_result)
        return dedup_findings(findings)

    # ─── Prompt / batching helpers ───────────────────────────────────────────

    def _split_template(self) -> tuple[str, str]:
        """Return ``(system_prompt, user_template)`` from the loaded prompt."""
        user_marker = "<<<USER>>>"
        sys_end = self._prompt_template.find(user_marker)
        if sys_end != -1:
            system_prompt = self._prompt_template[:sys_end].strip()
            user_template = self._prompt_template[
                sys_end + len(user_marker):
            ].strip()
        else:
            system_prompt = (
                "You are a strict security auditor. "
                "Output only the JSON array requested."
            )
            user_template = self._prompt_template
        sys_marker = "<<<SYSTEM>>>"
        if system_prompt.startswith(sys_marker):
            system_prompt = system_prompt[len(sys_marker):].strip()
        return system_prompt, user_template

    def _user_template(self) -> str:
        return self._split_template()[1]

    def _build_prompt(
        self,
        skill_md: str | None,
        ast_summary: str,
        findings: list[Finding],
        source: str,
    ) -> tuple[str, str]:
        """Render the system/user prompt for one batch."""
        system_prompt, user_template = self._split_template()
        user = user_template.replace(
            "<<<FINDINGS>>>", _render_findings_block(findings)
        )
        if skill_md is not None:
            user = (
                user.replace("<<<SKILL_MD>>>", skill_md)
                .replace("<<<SKILL_MD_BEGIN>>>", "")
                .replace("<<<SKILL_MD_END>>>", "")
            )
        else:
            user = _strip_sentinel_section(
                user, "<<<SKILL_MD_BEGIN>>>", "<<<SKILL_MD_END>>>"
            )
        if ast_summary:
            user = (
                user.replace("<<<AST_SUMMARY>>>", ast_summary)
                .replace("<<<AST_SECTION_BEGIN>>>", "")
                .replace("<<<AST_SECTION_END>>>", "")
            )
        else:
            user = _strip_sentinel_section(
                user, "<<<AST_SECTION_BEGIN>>>", "<<<AST_SECTION_END>>>"
            )
        if source:
            user = (
                user.replace("<<<SOURCE>>>", source)
                .replace("<<<SOURCE_SECTION_BEGIN>>>", "")
                .replace("<<<SOURCE_SECTION_END>>>", "")
            )
        else:
            user = _strip_sentinel_section(
                user, "<<<SOURCE_SECTION_BEGIN>>>", "<<<SOURCE_SECTION_END>>>"
            )
        return system_prompt, user

    @staticmethod
    def _degrade(
        findings: list[Finding],
        ctx: SkillContext,
        *,
        reason: str = "input exceeded max_chars_per_batch",
    ) -> list[Finding]:
        """Build one UNCERTAIN validator finding per original finding."""
        degraded: list[Finding] = []
        for original in findings:
            degraded.append(
                make_validator_finding(
                    original,
                    "uncertain",
                    rule_id="llm_validate.uncertain",
                    confidence=original.confidence,
                    evidence=(
                        f"llm_validate degraded: {reason}; defaulting to "
                        "UNCERTAIN (no deep verification performed)."
                    ),
                    risk_point=(
                        f"LLM validation degraded: {reason}"
                    ),
                    stage="llm_validate",
                )
            )
        return degraded

    def _batch_findings(
        self,
        findings: list[Finding],
        ctx: SkillContext,
        skill_md: str | None,
        ast_summary: str,
        max_chars: int,
    ) -> tuple[list[list[Finding]], list[Finding]]:
        """Greedily pack findings into budget-bounded batches.

        Returns ``(batches, too_big)``.  ``too_big`` contains findings whose
        own prompt (with no source window) exceeds the budget; the caller
        degrades only those, instead of degrading every finding.
        """
        batches: list[list[Finding]] = []
        too_big: list[Finding] = []
        current: list[Finding] = []
        for f in findings:
            candidate = [*current, f]
            source = _source_slices(ctx, candidate, window=self._SOURCE_WINDOW)
            estimated = _compute_input_size(
                candidate, skill_md, ast_summary, source
            )
            if estimated <= max_chars:
                current = candidate
                continue
            if current:
                batches.append(current)
                current = []
            # Single finding: try without any source excerpt before giving up.
            source_one = _source_slices(ctx, [f], window=0)
            estimated_one = _compute_input_size(
                [f], skill_md, ast_summary, source_one
            )
            if estimated_one <= max_chars:
                current = [f]
            else:
                too_big.append(f)
        if current:
            batches.append(current)
        return batches, too_big

    async def _scan_batch(
        self,
        batch: list[Finding],
        ctx: SkillContext,
        llm: LLMClient,
        skill_md: str | None,
        ast_summary: str,
        *,
        max_chars: int,
    ) -> list[Finding]:
        """Run one validation call, shrinking the source window if needed."""
        if not batch:
            return []
        window = self._SOURCE_WINDOW
        source = _source_slices(ctx, batch, window=window)
        estimated = _compute_input_size(batch, skill_md, ast_summary, source)
        while estimated > max_chars and window > 0:
            window //= 2
            source = _source_slices(ctx, batch, window=window)
            estimated = _compute_input_size(
                batch, skill_md, ast_summary, source
            )
        if estimated > max_chars:
            ctx.warnings.append(
                f"llm_validate: batch of {len(batch)} findings still exceeds "
                f"max_chars_per_batch {max_chars}; degrading this batch"
            )
            return self._degrade(batch, ctx, reason="input exceeded max_chars_per_batch")

        system_prompt, user = self._build_prompt(
            skill_md, ast_summary, batch, source
        )
        try:
            raw = await llm.chat(system=system_prompt, user=user)
        except Exception as e:
            ctx.warnings.append(
                f"llm_validate: LLM call failed for {len(batch)} findings: {e}"
            )
            log.warning(
                "llm_validate_llm_failed",
                error=str(e),
                batch_size=len(batch),
            )
            return self._degrade(batch, ctx, reason=f"LLM call failed: {e}")

        parsed = _parse_llm_response(raw)
        if parsed is None:
            ctx.warnings.append(
                f"llm_validate: LLM returned non-JSON response for "
                f"{len(batch)} findings"
            )
            return self._degrade(batch, ctx, reason="LLM returned non-JSON response")

        return self._pair_verdicts_to_findings(parsed, batch, ctx)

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
    def _pair_verdicts_to_findings(
        parsed: list[dict[str, Any]],
        findings: list[Finding],
        ctx: SkillContext,
    ) -> list[Finding]:
        """Pair schema-validated LLM verdicts back to their original findings.

        Builds validator ``Finding`` instances via
        :func:`make_validator_finding` so the severity-preservation contract
        (§9.0.1) is honoured.  Malformed entries are dropped (with a warning
        appended to ``ctx.warnings``) — never aborting the whole scan.

        Args:
            parsed: LLM response entries (already dict-filtered).
            findings: Full upstream findings list.
            ctx: Scan context (for ``ctx.warnings``).

        Returns:
            List of validator ``Finding`` instances (one per valid verdict).
        """
        # Index parsed entries by rule_id for round-trip matching.
        #
        # ``rule_id`` is NOT unique: a stage can emit the same rule_id at
        # several locations (the same pattern matched in different files or
        # lines), and the LLM answers once per finding.  Keying by rule_id
        # alone therefore made every duplicate collapse onto the first
        # answer — the remaining findings were silently dropped and the
        # survivors inherited a verdict that was written about a different
        # location.  Match positionally when the LLM honoured the
        # one-entry-per-finding / same-order contract, and otherwise consume
        # a per-rule_id queue so no answer is thrown away.
        verdicts_by_rid: dict[str, list[dict[str, Any]]] = {}
        duplicates: list[str] = []
        for entry in parsed:
            rid = entry.get("rule_id")
            if not isinstance(rid, str) or not rid:
                continue
            if rid in verdicts_by_rid:
                duplicates.append(rid)
            verdicts_by_rid.setdefault(rid, []).append(entry)

        positional: list[dict[str, Any] | None] | None = None
        if len(parsed) == len(findings) and all(
            parsed[i].get("rule_id") == findings[i].rule_id for i in range(len(findings))
        ):
            positional = list(parsed)

        results: list[Finding] = []
        for idx, original in enumerate(findings):
            if positional is not None:
                entry = positional[idx]
            else:
                queue = verdicts_by_rid.get(original.rule_id)
                entry = queue.pop(0) if queue else None
            if entry is None:
                ctx.warnings.append(
                    f"llm_validate: LLM omitted finding "
                    f"{original.rule_id!r}; treating as UNCERTAIN"
                )
                results.append(
                    make_validator_finding(
                        original,
                        "uncertain",
                        rule_id="llm_validate.uncertain",
                        confidence=0.3,
                        evidence="LLM omitted this finding; defaulting to UNCERTAIN.",
                        risk_point="LLM omitted finding during validation",
                        stage="llm_validate",
                    )
                )
                continue

            parsed_entry, err = _validate_entry(entry, original.rule_id)
            if err is not None or parsed_entry is None:
                ctx.warnings.append(
                    f"llm_validate: invalid LLM entry for "
                    f"{original.rule_id!r}: {err}"
                )
                results.append(
                    make_validator_finding(
                        original,
                        "uncertain",
                        rule_id="llm_validate.uncertain",
                        confidence=original.confidence,
                        evidence=(
                            "LLM returned an invalid entry "
                            f"({err}); defaulting to UNCERTAIN."
                        ),
                        risk_point="LLM produced invalid validator output",
                        stage="llm_validate",
                    )
                )
                continue

            verdict = parsed_entry["verdict"]
            rid_suffix = f"llm_validate.{verdict}"
            confidence = parsed_entry.get("confidence")
            if confidence is None:
                # Non-AGREE: validator's own confidence is optional;
                # default to a conservative 0.5.
                confidence = 0.5
            # §robustness: the confidence field is a 0.0-1.0 probability.
            # Models sometimes emit -1.0 to mean "no confidence at all", and
            # a negative value makes ``confidence * severity_weight`` negative,
            # which silently removes the finding from the risk score.  Clamp
            # into range so the verdict stays visible at the intended weight.
            confidence = max(0.0, min(1.0, float(confidence)))
            reason = parsed_entry["reason"]

            if parsed_entry.get("reason_truncated"):
                original_length = parsed_entry.get("reason_original_length", 0)
                ctx.warnings.append(
                    f"llm_validate: validator reason for {original.rule_id!r} "
                    f"was {original_length} chars; truncated to "
                    f"{_MAX_REASON_CHARS} (verdict preserved)"
                )
                if verdict != "disagree":
                    # §coverage: the verdict survived, but the evidence the
                    # operator reads is clipped.  Report the gap as a direct
                    # finding so a clipped explanation can never silently
                    # under-weight a confirmed finding.  A DISAGREE verdict
                    # is left alone — a rejected finding is not resurrected.
                    results.append(
                        make_coverage_gap_finding(
                            rule_id="coverage_gap.llm_validate.reason_truncated",
                            risk_point=(
                                "Validator evidence was truncated; the finding "
                                "was not fully explained"
                            ),
                            evidence=(
                                f"validator reason for {original.rule_id!r} was "
                                f"{original_length} characters and was clipped to "
                                f"{_MAX_REASON_CHARS}; verdict={verdict}"
                            ),
                            severity=original.severity,
                            confidence=confidence,
                            file_path=original.file_path,
                            line_number=original.line_number,
                        )
                    )

            built = make_validator_finding(
                original,
                verdict,
                rule_id=rid_suffix,
                confidence=confidence,
                evidence=reason,
                risk_point=f"LLM validation verdict: {verdict}",
                stage="llm_validate",
            )
            # Severity: the validator states its own severity for an AGREE,
            # but the pipeline always kept the *scanner's* severity.  A
            # confirmed critical finding that the upstream pattern ranked
            # "low" therefore scored as low and the skill came out clean.
            # Adopt the validator's severity when it is strictly higher than
            # the scanner's — never lower, so the severity-preservation
            # contract's intent (a validator may not soften a finding) is
            # kept.
            if verdict == "agree":
                llm_sev = parsed_entry.get("severity")
                if (
                    isinstance(llm_sev, str)
                    and _SEVERITY_RANK.get(llm_sev, 0)
                    > _SEVERITY_RANK.get(original.severity, 0)
                ):
                    built = dataclasses.replace(built, severity=llm_sev)
            results.append(built)

        if duplicates:
            ctx.warnings.append(
                f"llm_validate: LLM returned duplicate verdicts for "
                f"rule_ids: {duplicates}"
            )

        return results


__all__ = ["LLMValidateStage"]

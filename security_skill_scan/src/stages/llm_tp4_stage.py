"""LLM TP4 (Third-Party) consistency stage.

Cross-checks LLM discovery findings against the package's declared
capabilities, read from ``ctx.declaration_doc`` (``SKILL.md`` for skills,
``README.md`` for packages).  Detects mismatches between what the
package claims and what its code actually does — the defining question of the
SkillTrustBench TP4 task: "Does this skill do what it says it does?"

Spec §9 — default stage, **async**, validator.
Upstream: ``{"llm_discovery_code": [...], "llm_discovery_text": [...]}``.

Prompt contract:
- The prompt file is **selected by the flow**, not by the stage.  The stage
  does not know what kind of target it is auditing — it receives a
  ``prompt`` run parameter naming a file under ``stages/prompts/`` and uses
  exactly that file:
    - ``tp4.txt`` — the skill prompt (measured on skill data, 2026-07-14).
      Uses the ``<<<SKILL_MD>>>`` placeholder.
    - ``tp4_package.txt`` — the package prompt.  Uses the
      ``<<<DECLARATION>>>`` placeholder.
  The bundled flows set the parameter: ``configs/flow/default_flow.yaml``
  passes ``prompt: "tp4.txt"``, ``configs/flow/package_flow.yaml`` passes
  ``prompt: "tp4_package.txt"``.
- The prompt is loaded at run time (flow params arrive when the stage
  runs, not when it is constructed) and cached per file name, so repeated
  runs over the same file do not re-read it.
- A single LLM call receives the declaration document + all rendered
  chunks.
- The LLM is told the package's declaration document (so it knows what the
  package declares) and the rendered code chunks (so it can reason about
  what the package actually does).  It returns ``{mismatch: bool,
  confidence: float, reasoning: str ≤400 chars}``.
- ``mismatch=True`` ONLY for security-relevant behavior not mentioned in
  the declaration document (reverse shells, credential theft, stealth
  persistence, supply-chain compromise, contradiction of documented
  purpose).  Benign extras (logging, caching, subprocess to documented
  endpoints, eval for math) do NOT count.
- When ``mismatch=True``, this stage emits a single
  :class:`Finding` with rule_id ``llm_tp4.declared_mismatch``.  Severity is
  derived from the LLM's confidence.  When ``mismatch=False``, no finding
  is emitted.

Size guard:
- Total prompt size (system + user + declaration doc + rendered chunks) is
  computed before the call.  When it exceeds
  ``_DEFAULT_MAX_CHARS_PER_BATCH`` (60_000 chars, same budget as
  ``code_validate`` and ``llm_discovery``) the stage leaves a **stub**:
  empty findings + a ``ctx.warnings`` entry.  Map-reduce sharding is
  intentionally out of scope for this migration — a future change should
  split oversized inputs across multiple LLM calls rather than truncate.

LLM-client injection:
- The orchestrator may set ``stage._llm`` to a shared :class:`LLMClient`
  after construction.  When absent, the stage returns empty findings with
  a warning rather than raising — so a missing LLM endpoint never blocks
  the scan DAG.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, ClassVar, cast

from security_skill_scan.core.logging import get_logger
from security_skill_scan.core.stages import UpstreamFindings
from security_skill_scan.core.types import FileChunk, Finding, Severity, SkillContext
from security_skill_scan.stages.helpers.batch import split_chunk_for_budget
from security_skill_scan.stages.helpers.coverage_gap import (
    fit_parts_to_budget,
    make_coverage_gap_finding,
)
from security_skill_scan.stages.helpers.map_reduce import map_reduce_chunks
from security_skill_scan.stages.llm_client import LLMClient

log = get_logger(__name__)


# ─── Prompt loading ────────────────────────────────────────────────────────

_PROMPT_DIR = Path(__file__).resolve().parent / "prompts"

#: Prompt used when the flow does not name one.
_DEFAULT_PROMPT_FILE = "tp4.txt"

_USER_SENTINEL = "<<<USER>>>"
_SYSTEM_SENTINEL = "<<<SYSTEM>>>"

#: Placeholders that carry the declaration document.  The skill prompt uses
#: ``<<<SKILL_MD>>>``, the package prompt uses ``<<<DECLARATION>>>``; both
#: are substituted with the declaration document so either file works.
_DECLARATION_PLACEHOLDERS = ("<<<DECLARATION>>>", "<<<SKILL_MD>>>")

#: Cache of already-loaded prompts, keyed by file name.  A scan runs the
#: stage once per flow, but the same flow may run many times in a process
#: (a server, a test suite) — re-reading the file each time is waste.
_PROMPT_CACHE: dict[str, tuple[str, str]] = {}


def _resolve_prompt_path(prompt_file: str) -> Path:
    """Resolve a prompt file name to a path inside the prompts directory.

    Args:
        prompt_file: A bare file name such as ``"tp4.txt"``.  Anything that
            is not a plain name inside ``stages/prompts/`` is rejected — the
            name comes from a flow YAML, but a flow must not be able to make
            the stage read an arbitrary file.

    Raises:
        ValueError: If *prompt_file* is not a plain file name, or does not
            exist in the prompts directory.
    """
    if not prompt_file or Path(prompt_file).name != prompt_file:
        raise ValueError(
            f"TP4 prompt must be a plain file name inside the prompts "
            f"directory, got {prompt_file!r}"
        )
    path = _PROMPT_DIR / prompt_file
    if not path.is_file():
        raise ValueError(f"TP4 prompt file not found: {path}")
    return path


def _load_prompt(prompt_file: str = _DEFAULT_PROMPT_FILE) -> tuple[str, str]:
    """Load a TP4 prompt file and split it on the ``<<<USER>>>`` sentinel.

    Args:
        prompt_file: Name of the prompt file inside ``stages/prompts/``
            (e.g. ``"tp4.txt"`` or ``"tp4_package.txt"``).  The file is
            chosen by the flow, not by this stage.

    Returns ``(system, user_template)``.  The user template still contains
    the declaration / files placeholders that the caller substitutes via
    ``str.replace`` (Python ``str.format`` would crash on the JSON braces
    in the output schema).
    """
    cached = _PROMPT_CACHE.get(prompt_file)
    if cached is not None:
        return cached

    prompt_path = _resolve_prompt_path(prompt_file)
    text = prompt_path.read_text(encoding="utf-8")
    if _USER_SENTINEL not in text:
        raise ValueError(
            f"TP4 prompt {prompt_path} missing {_USER_SENTINEL!r} sentinel"
        )
    sys_part, usr_part = text.split(_USER_SENTINEL, 1)
    sys_part = sys_part.replace(_SYSTEM_SENTINEL, "").strip()
    loaded = (sys_part, usr_part.strip())
    _PROMPT_CACHE[prompt_file] = loaded
    return loaded


# ─── Schema validation (LLM output) ────────────────────────────────────────


def _validate_tp4(data: Any) -> tuple[dict[str, Any] | None, str | None]:  # noqa: PLR0911
    """Structurally validate one TP4 LLM output dict.

    Schema (from ``scripts/lib/llm_validation.py::_check_tp4``):
        - must be a dict
        - required: ``mismatch`` (bool), ``confidence`` (float in [0.0, 1.0])
        - optional: ``reasoning`` (str, ≤400 chars)

    Returns ``(parsed_dict, error_message)`` — exactly one is ``None``.
    """
    if not isinstance(data, dict):
        return None, "response is not a dict"

    mismatch = data.get("mismatch")
    if not isinstance(mismatch, bool):
        return None, "mismatch must be bool"

    confidence = data.get("confidence")
    if not isinstance(confidence, (int, float)) or isinstance(confidence, bool):
        return None, "confidence must be float in [0.0, 1.0]"
    if not 0.0 <= float(confidence) <= 1.0:
        return None, "confidence must be float in [0.0, 1.0]"

    reasoning = data.get("reasoning")
    if reasoning is not None:
        if not isinstance(reasoning, str):
            return None, "reasoning must be a string when present"
        if len(reasoning) > 500:
            return None, f"reasoning length {len(reasoning)} > 500"

    return {
        "mismatch": mismatch,
        "confidence": float(confidence),
        "reasoning": reasoning,
    }, None


# ─── Severity derivation ───────────────────────────────────────────────────


def _severity_from_confidence(confidence: float) -> str:
    """Derive Finding severity from the LLM's mismatch confidence.

    Heuristic: high if confidence ≥ 0.8, medium if ≥ 0.5, otherwise low.
    Operators tune via the ``llm_tp4`` stage's ``severity_thresholds`` flow
    param if they need finer control.  This is intentionally coarse — TP4
    produces a single finding per scan and downstream stages (llm_validate)
    refine it.
    """
    if confidence >= 0.8:
        return "high"
    if confidence >= 0.5:
        return "medium"
    return "low"


# ─── Helpers ────────────────────────────────────────────────────────────────


def _collect_chunks(ctx: SkillContext) -> list[FileChunk]:
    """Return all chunks in ``(file_path, start_line)`` order.

    TP4 reasons over both code and text chunks — the LLM needs the full
    picture to judge whether the declaration document matches what the code
    actually does.
    """
    collected: list[FileChunk] = []
    for rel_path in sorted(ctx.chunks.keys()):
        for chunk in ctx.get_chunks(rel_path):
            collected.append(chunk)
    return collected


def _render_chunk_parts(chunks: list[FileChunk]) -> list[tuple[str, str]]:
    """Render chunks into per-file ``(label, text)`` parts.

    Same ``--- path:start-end ---`` format as :func:`_render_chunks_block`,
    but kept as a list so the caller can drop **whole files** when the
    prompt has to be trimmed to fit the size budget.  Cutting a file in
    half would hand the LLM broken source; dropping it and saying so is
    both cheaper and more honest.
    """
    parts: list[tuple[str, str]] = []
    for ch in chunks:
        body = ch.effective_content or ""
        if not body:
            continue
        label = f"{ch.file_path}:{ch.start_line}-{ch.end_line}"
        parts.append((label, f"--- {label} ---\n{body}"))
    return parts


def _render_chunks_block(chunks: list[FileChunk]) -> str:
    """Render chunks into the ``<<<FILES>>>`` substitution text.

    Same ``--- path:start-end ---`` format as :mod:`llm_discovery_stage`.
    Uses :attr:`FileChunk.effective_content` so the LLM sees LLM-compressed
    content when available.  Empty chunks are skipped.
    """
    return "\n\n".join(text for _label, text in _render_chunk_parts(chunks))


def _estimate_prompt_chars(
    system: str,
    user_template: str,
    skill_md: str,
    code_files: str,
) -> int:
    """Estimate total prompt chars after substitution (size guard)."""
    return (
        len(system)
        + len(user_template)
        + len(skill_md)
        + len(code_files)
    )


# ─── Stage ─────────────────────────────────────────────────────────────────


class LLMTP4Stage:
    """Async validator that cross-checks discovery findings vs the declaration.

    Receives upstream findings from ``llm_discovery_code`` +
    ``llm_discovery_text`` and prompts an LLM to compare the package's
    declared purpose (``ctx.declaration_doc`` — ``SKILL.md`` for skills,
    ``README.md`` for packages) against what the code actually does.
    Emits a single :class:`Finding` with rule_id
    ``llm_tp4.declared_mismatch`` when the LLM reports a mismatch with
    positive confidence.

    The orchestrator injects a shared :class:`LLMClient` after construction
    by setting ``stage._llm``.  When absent, or when the estimated prompt
    size exceeds ``_DEFAULT_MAX_CHARS_PER_BATCH``, the stage returns empty
    findings with a warning rather than aborting the scan.

    The prompt file is named by the flow (``run(prompt=...)``) — the stage
    itself does not know the kind of target it audits.
    """

    name: ClassVar[str] = "llm_tp4"

    # ─── Knobs (overridable via flow YAML params:) ──────────────────────────

    #: Default char budget for the prompt.  When the estimated total
    #: exceeds this, the stage leaves a stub.  Matches ``code_validate`` and
    #: ``llm_discovery`` for consistency.
    _DEFAULT_MAX_CHARS_PER_BATCH: ClassVar[int] = 60_000

    #: Confidence thresholds for severity derivation.  Mutable so flow YAML
    #: ``severity_thresholds:`` can override per-deployment.
    _DEFAULT_SEVERITY_THRESHOLDS: ClassVar[dict[str, float]] = {
        "high": 0.8,
        "medium": 0.5,
    }

    #: Rule ID emitted on a confirmed mismatch.  Mirrors the original stub's
    #: documented contract so downstream consumers don't break.
    _RULE_ID_MISMATCH: ClassVar[str] = "llm_tp4.declared_mismatch"

    def __init__(self) -> None:
        self._llm: LLMClient | None = None

    # ─── Public API ──────────────────────────────────────────────────────────

    async def run(  # noqa: PLR0911
        self,
        ctx: SkillContext,
        upstream: UpstreamFindings,
        prompt: str = _DEFAULT_PROMPT_FILE,
        **params: Any,
    ) -> list[Finding]:
        """Run TP4 consistency check.

        Args:
            ctx: Scan context (used for ``get_raw(ctx.declaration_doc)``
                and chunks).
            upstream: Findings from dependent stages.
                      Keys consumed: ``"llm_discovery_code"``,
                      ``"llm_discovery_text"``.  Both default to empty
                      lists when absent (TP4 still runs — it doesn't
                      require discovery findings to function).
            prompt: Name of the prompt file to use, inside
                ``stages/prompts/`` (default ``"tp4.txt"``).  The flow
                chooses it — the stage does not know the target kind.
            **params: Optional configuration overrides from flow YAML.
                Supported keys:
                - ``max_chars_per_batch``: prompt-char budget
                  (default 60_000).
                - ``severity_thresholds``: ``{"high": float, "medium": float}``
                  for severity derivation (defaults ``{"high": 0.8,
                  "medium": 0.5}``).

        Returns:
            List with at most one Finding (the mismatch, if any).  Empty
            (with a ``ctx.warnings`` entry) when no LLM is configured,
            when there are no code chunks, when the declaration document
            is absent, when the prompt exceeds the size budget, when the
            LLM call fails, or when the LLM returns ``mismatch=False``.
        """
        findings: list[Finding] = []

        if ctx is None:
            return findings

        llm = self._llm
        if llm is None:
            ctx.warnings.append(
                f"{self.name}: no LLM client configured; skipping TP4 check"
            )
            log.warning("llm_tp4_no_llm")
            return findings

        try:
            prompt_system, prompt_user_template = _load_prompt(prompt)
        except ValueError as e:
            ctx.warnings.append(f"{self.name}: {e}")
            log.warning("llm_tp4_bad_prompt", prompt=prompt, error=str(e))
            return findings

        chunks = _collect_chunks(ctx)
        if not chunks:
            # §coverage: no code chunks → TP4 cannot judge declared-vs-actual
            # consistency. Previously this branch returned silently, leaving
            # no audit trail that the cross-check was skipped. Emit a warning
            # so the operator knows the tp4 bucket is empty by design, not
            # because the skill is clean.
            ctx.warnings.append(
                f"{self.name}: no code chunks available; "
                "declared-vs-actual consistency check skipped"
            )
            log.warning("llm_tp4_no_chunks")
            return findings

        decl_doc_name = ctx.declaration_doc
        declaration_doc = ctx.get_raw(decl_doc_name) if decl_doc_name else None
        if not declaration_doc:
            # §coverage: a target whose declaration document is absent
            # (a package with no README.md, a skill with no SKILL.md)
            # cannot be cross-checked. Prompting with an empty document made
            # the LLM compare "" against real code and emit a batch of
            # spurious mismatches, so skip with an audit-visible warning.
            ctx.warnings.append(
                f"{self.name}: declaration document {ctx.declaration_doc} not found; "
                "declared-vs-actual consistency check skipped"
            )
            log.warning("llm_tp4_no_declaration_doc", doc=ctx.declaration_doc)
            return findings

        code_files = _render_chunks_block(chunks)
        max_chars = int(
            params.get("max_chars_per_batch", self._DEFAULT_MAX_CHARS_PER_BATCH)
        )
        max_concurrency = int(params.get("max_concurrency", 4))
        thresholds = params.get(
            "severity_thresholds", self._DEFAULT_SEVERITY_THRESHOLDS
        )
        total = _estimate_prompt_chars(
            prompt_system,
            prompt_user_template,
            declaration_doc,
            code_files,
        )

        # Fast path: the whole declaration + code fits one call.  Keep the
        # original single-call semantics; sharding here would split related
        # files and add prompt overhead for no benefit.
        if total <= max_chars:
            return await self._scan_batch(
                chunks,
                ctx,
                llm,
                prompt_system=prompt_system,
                prompt_user_template=prompt_user_template,
                declaration_doc=declaration_doc,
                max_chars=max_chars,
                thresholds=thresholds,
            )

        # Over budget: keep the declaration as complete as the budget allows
        # (it is the "promise" side), split oversized code chunks, and run a
        # map-reduce.  The reducer keeps at most one mismatch (highest
        # confidence) so downstream still sees the documented single finding.
        fixed = len(prompt_system) + len(prompt_user_template)
        decl_budget = max(0, max_chars - fixed - 512)
        decl_gap: list[Finding] = []
        if len(declaration_doc) > decl_budget:
            declaration_doc = declaration_doc[:decl_budget]
            decl_gap.append(
                make_coverage_gap_finding(
                    rule_id="coverage_gap.llm_tp4.declaration_truncated",
                    risk_point=(
                        "Declared-vs-actual cross-check used a truncated "
                        "declaration document"
                    ),
                    evidence=(
                        f"declaration document was truncated to {decl_budget} "
                        f"characters because the prompt budget is {max_chars}"
                    ),
                )
            )

        body_budget = max(
            1_000,
            max_chars - fixed - len(declaration_doc) - 512,
        )
        sharded: list[FileChunk] = []
        for chunk in chunks:
            sharded.extend(
                split_chunk_for_budget(chunk, body_budget, header_reserve=256)
            )

        async def _map(
            batch: list[FileChunk], batch_ctx: SkillContext
        ) -> list[Finding]:
            return await self._scan_batch(
                batch,
                batch_ctx,
                llm,
                prompt_system=prompt_system,
                prompt_user_template=prompt_user_template,
                declaration_doc=declaration_doc,
                max_chars=max_chars,
                thresholds=thresholds,
            )

        ctx.warnings.append(
            f"{self.name}: prompt size {total} exceeds budget {max_chars}; "
            f"sharding into map-reduce batches ({len(sharded)} chunk(s) from "
            f"{len(chunks)})"
        )
        log.warning(
            "llm_tp4_sharded",
            total=total,
            budget=max_chars,
            chunks=len(chunks),
            sharded_chunks=len(sharded),
        )
        mapped = await map_reduce_chunks(
            sharded,
            ctx,
            _map,
            max_concurrency=max_concurrency,
            inject_signatures=False,
            max_chars_per_batch=body_budget,
            per_chunk_overhead=256,
            reduce_fn=self._reduce_mismatches,
        )
        return [*decl_gap, *mapped]

    async def _scan_batch(
        self,
        batch: list[FileChunk],
        ctx: SkillContext,
        llm: LLMClient,
        *,
        prompt_system: str,
        prompt_user_template: str,
        declaration_doc: str,
        max_chars: int,
        thresholds: dict[str, float],
    ) -> list[Finding]:
        """Run one TP4 call over a batch and return its mismatch/gap."""
        findings: list[Finding] = []
        code_files = _render_chunks_block(batch)
        total = _estimate_prompt_chars(
            prompt_system,
            prompt_user_template,
            declaration_doc,
            code_files,
        )
        if total > max_chars:
            file_budget = max(
                0,
                max_chars
                - len(prompt_system)
                - len(prompt_user_template)
                - len(declaration_doc),
            )
            chunk_parts = _render_chunk_parts(batch)
            code_files, omitted_files = fit_parts_to_budget(
                chunk_parts,
                file_budget,
                marker_prefix="[CODE FILES TRUNCATED]",
            )
            total = _estimate_prompt_chars(
                prompt_system,
                prompt_user_template,
                declaration_doc,
                code_files,
            )
            ctx.warnings.append(
                f"{self.name}: batch prompt size {total} exceeds budget "
                f"{max_chars}; {len(omitted_files)} of {len(chunk_parts)} "
                f"file block(s) omitted"
            )
            log.warning(
                "llm_tp4_batch_truncated",
                total=total,
                budget=max_chars,
                omitted=len(omitted_files),
            )
            findings.append(
                make_coverage_gap_finding(
                    rule_id="coverage_gap.llm_tp4.prompt_truncated",
                    risk_point=(
                        "Declared-vs-actual cross-check ran on a truncated "
                        "code batch"
                    ),
                    evidence=(
                        f"batch prompt size {total} exceeds budget {max_chars}; "
                        f"{len(omitted_files)} of {len(chunk_parts)} file "
                        f"block(s) omitted: "
                        f"{', '.join(omitted_files) or 'none'}"
                    ),
                )
            )

        user = prompt_user_template
        for placeholder in _DECLARATION_PLACEHOLDERS:
            user = user.replace(placeholder, declaration_doc)
        user = user.replace("<<<FILES>>>", code_files)

        try:
            raw = await llm.chat(system=prompt_system, user=user)
        except Exception as e:
            ctx.warnings.append(f"{self.name}: LLM call failed: {e}")
            log.warning("llm_tp4_llm_failed", error=str(e))
            return findings

        parsed, parse_err = self._parse_llm_response(raw)
        if parse_err is not None or parsed is None:
            ctx.warnings.append(
                f"{self.name}: LLM returned non-JSON response"
            )
            return findings

        validated, err = _validate_tp4(parsed)
        if err is not None or validated is None:
            ctx.warnings.append(
                f"{self.name}: invalid LLM response dropped: {err}"
            )
            return findings

        if not validated["mismatch"]:
            return findings

        confidence = validated["confidence"]
        severity = self._derive_severity(confidence, thresholds)
        findings.append(
            Finding(
                rule_id=self._RULE_ID_MISMATCH,
                severity=cast("Severity", severity),
                confidence=confidence,
                file_path=None,
                line_number=None,
                evidence=validated["reasoning"],
                risk_point="declared purpose mismatch",
                stage=self.name,
            )
        )
        return findings

    @classmethod
    def _reduce_mismatches(cls, findings: list[Finding]) -> list[Finding]:
        """Keep all coverage gaps plus the highest-confidence mismatch.

        A batch can only see part of the code, so several batches may report
        a mismatch.  The stage contract is one mismatch finding per scan;
        keeping the highest-confidence one preserves that contract without
        double-counting the same declared-vs-actual gap.
        """
        gaps = [
            f for f in findings if f.rule_id.startswith("coverage_gap.")
        ]
        mismatches = [
            f for f in findings if f.rule_id == cls._RULE_ID_MISMATCH
        ]
        if mismatches:
            best = max(mismatches, key=lambda f: f.confidence)
            return [*gaps, best]
        return gaps

    # ─── Helpers ─────────────────────────────────────────────────────────────

    @staticmethod
    def _parse_llm_response(raw: str) -> tuple[Any | None, str | None]:  # noqa: PLR0912
        """Parse the LLM's raw response text into JSON.

        Tolerates:
        - ``<think>...</think>`` reasoning blocks (stripped before parsing).
        - Leading/trailing prose and markdown fences (`` ```json ``).
        Extracts the first balanced ``{...}`` or ``[...]`` block.

        Returns ``(parsed_value, error)`` — exactly one is ``None``:
        - ``(data, None)`` when the response was successfully extracted
          (even if the data is a list or other non-dict — caller validates
          schema and emits the "invalid LLM response dropped" warning).
        - ``(None, "no JSON found")`` when the response contained no JSON.
        """
        if not raw or not raw.strip():
            return None, "no JSON found"
        stripped = raw.strip()

        # Strip <think>...</think> reasoning blocks (common in reasoning models).
        _think_re = re.compile(r"<think>.*?</think>", re.DOTALL)
        stripped = _think_re.sub("", stripped).strip()
        # Also strip any incomplete <think> at the end (no closing tag).
        if "<think>" in stripped:
            think_start = stripped.index("<think>")
            stripped = stripped[:think_start].strip()

        if stripped.startswith("```"):
            stripped = re.sub(r"^```[a-zA-Z]*\n", "", stripped)
            if stripped.endswith("```"):
                stripped = stripped[: -3].rstrip()

        start_obj = stripped.find("{")
        start_arr = stripped.find("[")
        if start_obj == -1 and start_arr == -1:
            return None, "no JSON found"
        if start_obj == -1:
            start, opener, closer = start_arr, "[", "]"
        elif start_arr == -1:
            start, opener, closer = start_obj, "{", "}"
        elif start_arr < start_obj:
            start, opener, closer = start_arr, "[", "]"
        else:
            start, opener, closer = start_obj, "{", "}"

        depth = 0
        end = -1
        for i in range(start, len(stripped)):
            ch = stripped[i]
            if ch == opener:
                depth += 1
            elif ch == closer:
                depth -= 1
                if depth == 0:
                    end = i
                    break
        if end == -1:
            return None, "no JSON found"
        candidate = stripped[start : end + 1]
        try:
            data = json.loads(candidate)
        except json.JSONDecodeError:
            return None, "JSON decode failed"
        return data, None

    @staticmethod
    def _derive_severity(
        confidence: float, thresholds: dict[str, float]
    ) -> str:
        """Map ``confidence`` to severity using ``thresholds``.

        Looks up ``thresholds["high"]`` and ``thresholds["medium"]`` with
        safe defaults so a malformed param can't crash the stage.
        """
        try:
            high_t = float(thresholds.get("high", 0.8))
            medium_t = float(thresholds.get("medium", 0.5))
        except (TypeError, ValueError):
            high_t, medium_t = 0.8, 0.5
        if confidence >= high_t:
            return "high"
        if confidence >= medium_t:
            return "medium"
        return "low"


__all__ = ["LLMTP4Stage"]

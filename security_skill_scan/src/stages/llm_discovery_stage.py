"""LLM discovery stage — split into code and text variants.

Discovers security-relevant patterns in already-compressed content
that static analysis (regex / semgrep) may miss.

Compression is performed by ``SkillContextBuilder`` during context
construction — this stage only runs discovery on ``effective_content``.

Spec §9 — default stage, **async**, source (no upstream).
Spec §9.1 — shares ``LLMClient`` with other LLM stages.

Two split stages use **different prompts** because the attack surfaces differ:

- :class:`LLMDiscoveryCodeStage` (``name == "llm_discovery_code"``) → code
  chunks.  Prompt focuses on shell injection, obfuscated payloads,
  credential access, exfiltration, privilege escalation, persistence,
  supply-chain compromise, anti-analysis, cross-function data-flow,
  novel exec paths.  Findings flow to ``code_validate``.

- :class:`LLMDiscoveryTextStage` (``name == "llm_discovery_text"``) → text /
  markdown / config chunks.  Prompt focuses on prompt injection, hidden
  instructions, suspicious URLs, secret leakage, supply-chain typosquat
  in docs, indirect injection vectors, misleading docs, hidden config,
  unicode tricks.  Findings flow to ``llm_validate``.

The shared implementation lives in :class:`_DiscoveryRunMixin`.

Per-stage prompt resolution:
- ``name == "llm_discovery_code"`` → ``prompts/code_discovery.txt``
- ``name == "llm_discovery_text"`` → ``prompts/text_discovery.txt``
- message safety cap: 1000 chars for both code and text stages

No upstream dependencies: this stage runs in Level 0 alongside regex /
semgrep, before any validator.  It does NOT consume static findings —
deduplication against static hits is the validator's job.  Likewise,
it does NOT feed ``llm_tp4`` — TP4 cross-checks SKILL.md vs code
independently and needs no LLM-discovered findings.

Why SKILL.md is NOT passed to discovery:
Discovery is a raw pattern finder.  If it saw SKILL.md, it could
mistakenly down-grade suspicious patterns that happen to be partially
documented (e.g., a skill that vaguely mentions "networking" while the
code exfiltrates data).  The downstream ``llm_tp4`` stage owns the
consistency check and consumes SKILL.md with the full code+text view,
so it can dedup discovery findings against the declared purpose.  As a
mitigation, the prompts ask the LLM to "be conservative" when a pattern
could plausibly be benign — flagging low severity / confidence rather
than ignoring it.

Size guard:
- Total prompt size (system + user + rendered chunks) is computed before
  the call.  When it exceeds ``_DEFAULT_MAX_CHARS_PER_BATCH`` (60_000
  chars, same budget as ``code_validate``) the stage leaves a **stub**:
  empty findings + a ``ctx.warnings`` entry.  Map-reduce sharding is
  intentionally out of scope for this migration.

LLM-client injection:
- The orchestrator may set ``stage._llm`` to a shared :class:`LLMClient`
  after construction.  When absent, the stage returns empty findings with
  a warning rather than raising — so a missing LLM endpoint never blocks
  the scan DAG.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any, ClassVar

from security_skill_scan.core.logging import get_logger
from security_skill_scan.core.stages import UpstreamFindings
from security_skill_scan.core.types import FileChunk, Finding, SkillContext
from security_skill_scan.stages.helpers.batch import split_chunk_for_budget
from security_skill_scan.stages.helpers.coverage_gap import (
    fit_parts_to_budget,
    make_coverage_gap_finding,
)
from security_skill_scan.stages.helpers.dedup import dedup_findings
from security_skill_scan.stages.helpers.map_reduce import map_reduce_chunks
from security_skill_scan.stages.llm_client import LLMClient

log = get_logger(__name__)


# ─── Per-stage prompt + limit resolution ──────────────────────────────────

_PROMPTS_DIR = Path(__file__).resolve().parent / "prompts"

#: Mapping of stage name → (prompt path, max message length).
#: Safety cap on an emitted ``message``.  The prompts already ask for concise
#: evidence; this only prevents a runaway response from bloating the report.
_MAX_MESSAGE_CHARS = 1000
_STAGE_PROMPT_CONFIG: dict[str, tuple[str, int]] = {
    "llm_discovery_code": ("code_discovery.txt", _MAX_MESSAGE_CHARS),
    "llm_discovery_text": ("text_discovery.txt", _MAX_MESSAGE_CHARS),
}

_USER_SENTINEL = "<<<USER>>>"
_SYSTEM_SENTINEL = "<<<SYSTEM>>>"


def _resolve_prompt_config(stage_name: str) -> tuple[Path, int]:
    """Return ``(prompt_path, max_message_length)`` for *stage_name*.

    Raises ``ValueError`` for unknown names — this is a programmer error
    (subclass with wrong ``name``), not a runtime input problem.
    """
    try:
        filename, max_msg = _STAGE_PROMPT_CONFIG[stage_name]
    except KeyError:
        raise ValueError(
            f"Unknown llm_discovery stage name: {stage_name!r}. "
            f"Expected one of: {sorted(_STAGE_PROMPT_CONFIG)}"
        ) from None
    return _PROMPTS_DIR / filename, max_msg


def _load_prompt(path: Path) -> tuple[str, str]:
    """Load a prompt file and split on ``<<<USER>>>`` sentinel.

    Returns ``(system, user_template)``.  The system prompt is what gets sent
    as the LLM ``system`` role; the user template still contains
    ``<<<FILES>>>`` placeholders that the caller substitutes via
    ``str.replace`` (Python ``str.format`` would crash on the JSON braces
    in the output schema).
    """
    text = path.read_text(encoding="utf-8")
    if _USER_SENTINEL not in text:
        raise ValueError(
            f"Prompt {path} missing {_USER_SENTINEL!r} sentinel"
        )
    sys_part, usr_part = text.split(_USER_SENTINEL, 1)
    sys_part = sys_part.replace(_SYSTEM_SENTINEL, "").strip()
    return sys_part, usr_part.strip()


# ─── Schema validation (LLM output entries) ────────────────────────────────

_SEVERITY_VALUES = {"critical", "high", "medium", "low"}


def _validate_entry(  # noqa: PLR0911
    entry: Any, max_message_length: int = _MAX_MESSAGE_CHARS
) -> tuple[dict[str, Any] | None, str | None]:
    """Structurally validate one discovery LLM output entry.

    Schema:
        - ``rule_id`` (non-empty str)
        - ``category`` (str, any value — kept open so new categories land
          without a code change; subclasses use a closed vocabulary
          enforced by the prompt)
        - ``severity`` (one of critical / high / medium / low)
        - ``confidence`` (float in [0.0, 1.0])
        - ``file_path`` (str)
        - ``line_number`` (int)
        - ``message`` (str, ≤ ``max_message_length`` chars)

    Returns ``(parsed_dict, error_message)`` — exactly one is ``None``.
    """
    if not isinstance(entry, dict):
        return None, "entry is not a dict"

    rid = entry.get("rule_id")
    if not isinstance(rid, str) or not rid.strip():
        return None, "rule_id missing or empty"

    category = entry.get("category")
    if not isinstance(category, str) or not category.strip():
        return None, "category missing or empty"

    severity = entry.get("severity")
    if severity not in _SEVERITY_VALUES:
        return None, (
            f"severity {severity!r} not in {sorted(_SEVERITY_VALUES)}"
        )

    confidence = entry.get("confidence")
    if not isinstance(confidence, (int, float)) or not (
        0.0 <= float(confidence) <= 1.0
    ):
        return None, "confidence must be float in [0.0, 1.0]"
    confidence = float(confidence)

    file_path = entry.get("file_path")
    if not isinstance(file_path, str) or not file_path.strip():
        return None, "file_path missing or empty"

    line_number = entry.get("line_number")
    if not isinstance(line_number, int) or isinstance(line_number, bool):
        return None, "line_number must be int"

    message = entry.get("message")
    if not isinstance(message, str):
        return None, "message missing or not a string"
    # Clip, don't reject: an over-long message must not cost us the finding.
    # Rejecting it used to make the entry invalid, and the invalid branch in
    # ``_entries_to_findings`` drops the finding outright.
    message_original_length = len(message)
    message_truncated = message_original_length > max_message_length
    if message_truncated:
        message = message[: max_message_length - 1].rstrip() + "…"

    return {
        "rule_id": rid,
        "category": category,
        "severity": severity,
        "confidence": confidence,
        "file_path": file_path,
        "line_number": line_number,
        "message": message,
        "message_truncated": message_truncated,
        "message_original_length": message_original_length,
    }, None


# ─── Helpers ────────────────────────────────────────────────────────────────


def _collect_chunks(
    ctx: SkillContext, predicate: Callable[[FileChunk], bool]
) -> list[FileChunk]:
    """Return all chunks for which ``predicate(chunk)`` is truthy, in order.

    Order is ``(file_path, start_line)`` so the rendered prompt preserves the
    on-disk ordering — important for the LLM to reason about cross-file
    data flow without re-sorting.
    """
    collected: list[FileChunk] = []
    for rel_path in sorted(ctx.chunks.keys()):
        for chunk in ctx.get_chunks(rel_path):
            if predicate(chunk):
                collected.append(chunk)
    return collected


def _render_chunk_parts(chunks: list[FileChunk]) -> list[tuple[str, str]]:
    """Render chunks into per-file ``(label, text)`` parts.

    Same format as :func:`_render_chunks_block`, but kept as a list so the
    caller can drop **whole files** when the prompt has to be trimmed to
    fit the size budget.  Cutting a file in half would hand the LLM broken
    source; dropping it and saying so is both cheaper and more honest.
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

    Each chunk is prefixed with a ``--- path:start-end ---`` header so the
    LLM can map findings back to source coordinates.  ``effective_content``
    is preferred (LLM-compressed when available; falls back to raw /
    AST-compressed via :attr:`FileChunk.effective_content`).  No range is
    truncated — the size guard is applied at the prompt level, not here.
    """
    return "\n\n".join(text for _label, text in _render_chunk_parts(chunks))


def _estimate_prompt_chars(
    system: str,
    user_template: str,
    chunks_block: str,
) -> int:
    """Estimate total prompt chars after substitution (size guard).

    The schema no longer requires ``<<<STATIC_HITS>>>`` so we don't add
    a separate budget for it — that's the validator's problem now.
    """
    return len(system) + len(user_template) + len(chunks_block)


# Module-level predicate functions.  Defined here (rather than as
# ``staticmethod`` inside a ``ClassVar``) so the type checker can see their
# signatures as ``Callable[[FileChunk], bool]`` — staticmethod desugars to
# ``() -> bool`` at the class attribute level and confuses mypy.


def _is_code_chunk(chunk: FileChunk) -> bool:
    return bool(chunk.is_code)


def _is_text_chunk(chunk: FileChunk) -> bool:
    return not bool(chunk.is_code)


# ─── Shared implementation (mixin) ────────────────────────────────────────


class _DiscoveryRunMixin:
    """Shared LLM discovery implementation for the two split stages.

    Not a stage itself.  :class:`LLMDiscoveryCodeStage` and
    :class:`LLMDiscoveryTextStage` subclass this and set:
        - ``name: ClassVar[str]`` — registry key.  Must be one of the
          keys in :data:`_STAGE_PROMPT_CONFIG` or ``__init__`` raises.

    The mixin owns the pipeline: chunk filtering → rendering → size guard
    → single LLM call → JSON parse → schema-validate → emit findings.
    """

    # Overridable via flow YAML ``params:``.
    _DEFAULT_MAX_CHARS_PER_BATCH: ClassVar[int] = 60_000

    # Subclass-set attributes (typed here for IDE/type-checker help).
    name: ClassVar[str]
    _chunk_predicate: ClassVar[Callable[[FileChunk], bool]]

    def __init__(self) -> None:
        # Orchestrator may inject an LLMClient instance after construction.
        self._llm: LLMClient | None = None
        # Per-stage prompt + message-length limit, resolved from `name`.
        self._prompt_path: Path
        self._max_message_length: int
        self._prompt_path, self._max_message_length = _resolve_prompt_config(
            self.name
        )
        self._prompt_system: str
        self._prompt_user_template: str
        (
            self._prompt_system,
            self._prompt_user_template,
        ) = _load_prompt(self._prompt_path)

    async def run(
        self,
        ctx: SkillContext,
        upstream: UpstreamFindings,
        **params: Any,
    ) -> list[Finding]:
        """Run LLM discovery on the chunks accepted by ``_chunk_predicate``.

        Args:
            ctx: Scan context with chunks.
            upstream: Empty dict (source stage — no dependencies).
            **params: Optional configuration overrides from flow YAML.
                Supported keys:
                - ``max_chars_per_batch``: prompt-char budget.  When exceeded
                  the stage returns empty findings + a warning
                  (default 60_000).

        Returns:
            List of discovery findings.  Empty (with a ``ctx.warnings``
            entry) when no LLM is configured, when no chunks match the
            predicate, or when the prompt would exceed the size budget.
        """
        findings: list[Finding] = []

        if ctx is None:
            return findings

        # 1. Resolve LLM client — graceful when absent.
        llm = self._llm
        if llm is None:
            ctx.warnings.append(
                f"{self.name}: no LLM client configured; skipping discovery"
            )
            log.warning("llm_discovery_no_llm", stage=self.name)
            return findings

        # 2. Filter chunks by the subclass's predicate.
        chunks = _collect_chunks(
            ctx, self._chunk_predicate  # type: ignore[arg-type]
        )
        if not chunks:
            return findings

        # 3. Resolve the prompt before sizing: its length is part of the
        #    per-batch budget.
        prompt_system = self._prompt_system
        prompt_user = self._prompt_user_template
        prompt_name = params.get("prompt")
        if isinstance(prompt_name, str) and prompt_name:
            prompt_system, prompt_user = _load_prompt(_PROMPTS_DIR / prompt_name)

        max_chars = int(
            params.get("max_chars_per_batch", self._DEFAULT_MAX_CHARS_PER_BATCH)
        )
        max_concurrency = int(params.get("max_concurrency", 4))

        # 4. Keep the single-call fast path when everything fits.  Sharding a
        #    small, self-contained skill would add prompt overhead and split
        #    related files for no benefit.
        chunks_block = _render_chunks_block(chunks)
        total = _estimate_prompt_chars(prompt_system, prompt_user, chunks_block)
        if total <= max_chars:
            return dedup_findings(
                await self._scan_batch(
                    chunks,
                    ctx,
                    llm,
                    prompt_system=prompt_system,
                    prompt_user=prompt_user,
                    max_chars=max_chars,
                )
            )

        # 5. Otherwise split any single oversized chunk, then map-reduce.
        #    ``batch_chunks_by_budget`` only guarantees that each *chunk* is
        #    handed to the model; one chunk can still be larger than the
        #    prompt budget.  Splitting first means no file block is dropped.
        body_budget = max(
            1_000,
            max_chars - len(prompt_system) - len(prompt_user) - 512,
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
                prompt_user=prompt_user,
                max_chars=max_chars,
            )

        ctx.warnings.append(
            f"{self.name}: prompt size {total} exceeds budget {max_chars}; "
            f"sharding into map-reduce batches "
            f"({len(sharded)} chunk(s) from {len(chunks)})"
        )
        log.warning(
            "llm_discovery_sharded",
            stage=self.name,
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
            reduce_fn=None,
        )
        return dedup_findings(mapped)

    async def _scan_batch(
        self,
        batch: list[FileChunk],
        ctx: SkillContext,
        llm: LLMClient,
        *,
        prompt_system: str,
        prompt_user: str,
        max_chars: int,
    ) -> list[Finding]:
        """Scan one map batch and return its findings (plus any gap)."""
        findings: list[Finding] = []
        chunks_block = _render_chunks_block(batch)
        total = _estimate_prompt_chars(prompt_system, prompt_user, chunks_block)

        # Defensive fallback: a batch can still exceed the budget if a single
        # rendered header is unexpectedly large.  Trim whole parts rather
        # than sending an over-budget prompt; the gap names what was dropped.
        if total > max_chars:
            file_budget = max(0, max_chars - len(prompt_system) - len(prompt_user))
            chunk_parts = _render_chunk_parts(batch)
            chunks_block, omitted_files = fit_parts_to_budget(
                chunk_parts,
                file_budget,
                marker_prefix="[CONTENT TRUNCATED]",
            )
            total = _estimate_prompt_chars(prompt_system, prompt_user, chunks_block)
            ctx.warnings.append(
                f"{self.name}: batch prompt size {total} exceeds budget "
                f"{max_chars}; {len(omitted_files)} of {len(chunk_parts)} "
                f"file block(s) omitted"
            )
            log.warning(
                "llm_discovery_batch_truncated",
                stage=self.name,
                total=total,
                budget=max_chars,
                omitted=len(omitted_files),
            )
            findings.append(
                make_coverage_gap_finding(
                    rule_id=f"coverage_gap.{self.name}.prompt_truncated",
                    risk_point=(
                        "Discovery ran on a truncated batch; some content was "
                        "not analysed"
                    ),
                    evidence=(
                        f"batch prompt size {total} exceeds budget {max_chars}; "
                        f"{len(omitted_files)} of {len(chunk_parts)} file "
                        f"block(s) omitted: "
                        f"{', '.join(omitted_files) or 'none'}"
                    ),
                )
            )

        user = prompt_user.replace("<<<FILES>>>", chunks_block)
        try:
            raw = await llm.chat(system=prompt_system, user=user)
        except Exception as e:
            ctx.warnings.append(f"{self.name}: LLM call failed: {e}")
            log.warning(
                "llm_discovery_llm_failed",
                stage=self.name,
                error=str(e),
            )
            return findings

        parsed = self._parse_llm_response(raw)
        if parsed is None:
            ctx.warnings.append(
                f"{self.name}: LLM returned non-JSON response"
            )
            return findings

        return [*findings, *self._entries_to_findings(parsed, ctx)]

    # ─── Helpers (used by run) ───────────────────────────────────────────────

    @staticmethod
    def _parse_llm_response(raw: str) -> list[dict[str, Any]] | None:
        """Parse the LLM's raw response text into a list of entry dicts.

        Tolerates leading/trailing prose and markdown fences (`` ```json ``)
        by extracting the first balanced ``[...]`` block.  Returns ``None``
        when no JSON array can be located.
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
        candidate = stripped[start : end + 1]
        try:
            data = json.loads(candidate)
        except json.JSONDecodeError:
            return None
        if not isinstance(data, list):
            return None
        return [e for e in data if isinstance(e, dict)]

    def _entries_to_findings(
        self,
        parsed: list[dict[str, Any]],
        ctx: SkillContext,
    ) -> list[Finding]:
        """Convert schema-validated entries into :class:`Finding` instances.

        Malformed entries are dropped with a warning — never aborting the
        whole scan.  Each emitted ``Finding`` carries the producing stage's
        name in its ``stage`` field so downstream stages can route on it.

        ``message`` length is bounded by ``self._max_message_length``
        (200 for code, 400 for text — see ``_STAGE_PROMPT_CONFIG``).  A longer
        message is **clipped**, not rejected — rejecting it dropped the whole
        finding.  The clipping is reported as a coverage-gap finding.
        """
        findings: list[Finding] = []
        for entry in parsed:
            parsed_entry, err = _validate_entry(
                entry, max_message_length=self._max_message_length
            )
            if err is not None or parsed_entry is None:
                ctx.warnings.append(
                    f"{self.name}: invalid LLM entry dropped: {err}"
                )
                continue
            findings.append(
                Finding(
                    rule_id=parsed_entry["rule_id"],  # type: ignore[arg-type]
                    severity=parsed_entry["severity"],  # type: ignore[arg-type]
                    confidence=parsed_entry["confidence"],  # type: ignore[arg-type]
                    file_path=parsed_entry["file_path"],
                    line_number=parsed_entry["line_number"],
                    evidence=parsed_entry["message"],
                    stage=self.name,
                )
            )
            if parsed_entry.get("message_truncated"):
                original_length = parsed_entry.get("message_original_length", 0)
                ctx.warnings.append(
                    f"{self.name}: message for "
                    f"{parsed_entry['rule_id']!r} was {original_length} chars; "
                    f"truncated to {self._max_message_length} (finding kept)"
                )
                # §coverage: the finding survives, but the evidence the
                # operator reads is clipped — report the gap so it cannot
                # silently under-weight a confirmed finding.
                findings.append(
                    make_coverage_gap_finding(
                        rule_id=f"coverage_gap.{self.name}.message_truncated",
                        risk_point=(
                            "Discovery evidence was truncated; the finding was "
                            "not fully explained"
                        ),
                        evidence=(
                            f"message for {parsed_entry['rule_id']!r} was "
                            f"{original_length} characters and was clipped to "
                            f"{self._max_message_length}"
                        ),
                        severity=parsed_entry["severity"],  # type: ignore[arg-type]
                        confidence=parsed_entry["confidence"],  # type: ignore[arg-type]
                        file_path=parsed_entry["file_path"],
                        line_number=parsed_entry["line_number"],
                    )
                )
        return findings


# ─── Split stages (default flow) ────────────────────────────────────────────


class LLMDiscoveryCodeStage(_DiscoveryRunMixin):
    """Async source stage that runs LLM discovery on **code** chunks only.

    Splits LLM discovery by ``chunk.is_code`` so code findings flow to
    ``code_validate`` (LLM deep verification on code-level discoveries),
    while text findings flow to ``llm_validate`` via
    :class:`LLMDiscoveryTextStage`.

    Uses ``prompts/code_discovery.txt`` (shell injection, obfuscation,
    credential access, exfiltration, persistence, supply chain, anti-
    analysis, cross-function data flow, novel exec paths).  ``message``
    cap is 200 chars — code findings are usually short with a line cite.
    """

    name: ClassVar[str] = "llm_discovery_code"
    _chunk_predicate = staticmethod(_is_code_chunk)


class LLMDiscoveryTextStage(_DiscoveryRunMixin):
    """Async source stage that runs LLM discovery on **text** chunks only.

    Counterpart to :class:`LLMDiscoveryCodeStage` — scans text/markdown/
    config chunks.  Its findings flow to ``llm_validate`` (LLM deep
    verification on prompt-injection / hidden-instruction findings).

    Uses ``prompts/text_discovery.txt`` (prompt injection, hidden
    instructions, suspicious URLs, secret leakage, supply-chain typosquat
    in docs, indirect injection vectors, misleading docs, hidden config,
    unicode tricks).  The ``message`` safety cap is 1000 chars; text findings
    need to quote the suspicious snippet for a reviewer to recognize the
    pattern.
    """

    name: ClassVar[str] = "llm_discovery_text"
    _chunk_predicate = staticmethod(_is_text_chunk)


__all__ = [
    "LLMDiscoveryCodeStage",
    "LLMDiscoveryTextStage",
]

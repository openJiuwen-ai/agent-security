"""Core data types for security_skill_scan.

Defines all data models from the design spec §3:
- Finding: immutable value object for a security finding
- CompressionStatus: enum for chunk compression state
- FileChunk: chunk with immutable compressed_content (set by builder)
- SkillFile: immutable file metadata
- SkillContext: shared context between stages
- AuditEvent: immutable audit event
- ScanResult: final scan output

It also owns the two target-kind constants.  The kind is decided by the
*caller* — :func:`~security_skill_scan.core.orchestrator.scan_skill` scans a
skill, :func:`~security_skill_scan.core.orchestrator.scan_package` scans a
package — never by inspecting the target's content.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Literal

# ─── Target kinds ────────────────────────────────────────────────────────

TARGET_KIND_SKILL = "skill"
"""Target kind: a skill — its declaration document enters a model's context."""

TARGET_KIND_PACKAGE = "package"
"""Target kind: a package — no document of its own enters a model's context."""

# ─── Type aliases ────────────────────────────────────────────────────────

Severity = Literal["critical", "high", "medium", "low", "none"]
"""Risk severity level."""

Verdict = Literal["agree", "disagree", "uncertain"]
"""Validator verdict for a finding."""


# ─── §3.1 Finding ────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Finding:
    """An immutable value object representing one security finding.

    All stages produce Findings. The summary stage aggregates them.
    """

    rule_id: str
    """Globally unique rule identifier, e.g. ``regex.cmd_injection``."""

    severity: Severity
    """Risk severity level.

    Required (no default). For detector findings (regex, semgrep, llm_*):
    read from the originating rule's YAML ``severity:`` field.

    For validator findings (code_validate, llm_validate): MUST inherit the
    original (referred-to) finding's severity, with one exception — see the
    ``verdict``-based table in spec §9 (Default Stages). Summary stage relies
    on every validator finding carrying a meaningful severity so it can
    reconstruct the original risk score.
    """

    confidence: float
    """Confidence score in the range ``[0.0, 1.0]``."""

    file_path: str | None = None
    """Relative path within the skill directory, if applicable."""

    line_number: int | None = None
    """Line number (1-based) where the issue was found, if applicable."""

    evidence: str | None = None
    """Snippet of the matched content.

    Semgrep/ast-grep cap it at ``settings.evidence.max_chars`` from their
    rules YAML (500 by default).  The regex stages fold and cap multi-line
    matches per their own ``settings.evidence``, but keep single-line matches
    verbatim (see ``TestEvidenceTruncation``), so this is not a hard
    invariant.
    """

    refers_to: tuple[str, ...] = ()
    """For validator stages: the ``rule_id``(s) of the findings being validated."""

    verdict: Verdict | None = None
    """Validator verdict (``agree`` / ``disagree`` / ``uncertain``), if applicable."""

    risk_point: str = ""
    """Human-readable description of the risk, e.g. 'Executes shell command with unsanitized user input'."""

    stage: str = ""
    """Name of the stage that produced this finding."""

    category: str = ""
    """Detector category carried through from discovery.

    SkillHub maps this value to its user-facing check catalog, so it must
    survive validators and deduplication unchanged.
    """


# ─── §3.2 CompressionStatus + FileChunk + SkillFile + SkillContext ───────


class CompressionStatus(StrEnum):
    """Compression state of a ``FileChunk``."""

    RAW = "raw"
    """No compression applied (original content)."""

    AST_COMPRESSED = "ast_compressed"
    """AST-based compression (code files only, done synchronously by reader)."""

    LLM_COMPRESSED = "llm_compressed"
    """LLM-based compression (set by ``SkillContextBuilder`` during context build)."""

    FAILED = "failed"
    """Compression failed; content truncated as fallback."""


@dataclass
class FileChunk:
    """A contiguous slice of a file, optionally with a compressed variant.

    ``compressed_content`` is set **immutably** by ``SkillContextBuilder``
    during context construction.  Stages should read ``effective_content``
    but never write ``compressed_content`` directly.
    """

    file_path: str
    """Relative path within the skill directory."""

    start_line: int
    """1-based start line (inclusive)."""

    end_line: int
    """1-based end line (inclusive)."""

    is_code: bool
    """Whether this chunk comes from a code file (AST summary is meaningful)."""

    content: str
    """Raw (or AST-compressed) text content of this chunk."""

    ast_summary: dict | None = None
    """AST summary for code chunks (``None`` for text chunks)."""

    is_truncated: bool = False
    """``True`` when the source file was split into multiple chunks (> cap_lines)."""

    compression_status: CompressionStatus = CompressionStatus.RAW
    """Current compression state.

    Set by ``SkillContextBuilder`` during context construction.
    Stages should treat this as read-only.
    """

    compressed_content: str | None = None
    """LLM-compressed version (1:1 with ``content``).

    Set **immutably** by ``SkillContextBuilder`` during context construction.
    Stages must NOT write to this field — use ``effective_content`` for reading.
    """

    line_map: dict[int, int] = field(default_factory=dict)
    """Maps 1-based line numbers within ``content`` back to original-source line numbers.

    Empty dict when no serialization was applied. Populated by the reader when
    ``serialize_code`` drops comments/blank lines so finding line numbers can
    be remapped from compressed coordinates back to original source coordinates.
    """

    @property
    def chunk_id(self) -> str:
        """Unique identifier: ``{file_path}:{start_line}-{end_line}``."""
        return f"{self.file_path}:{self.start_line}-{self.end_line}"

    @property
    def effective_content(self) -> str:
        """Return the best available content.

        Priority: LLM-compressed > raw/AST-compressed.
        """
        if self.compressed_content is not None:
            return self.compressed_content
        return self.content


def make_validator_finding(
    original: Finding,
    verdict: Verdict,
    *,
    rule_id: str,
    confidence: float,
    evidence: str | None = None,
    risk_point: str = "",
    stage: str = "",
) -> Finding:
    """Build a validator Finding with severity-preservation contract.

    Enforces spec §9.0.1 (Validator Severity 约定):
      - verdict="agree"     → severity inherits from original
      - verdict="disagree"  → severity="none" (filter false positives in summary)
      - verdict="uncertain" → severity inherits from original

    Validator stage authors SHOULD use this helper instead of constructing
    Finding directly, so severity is never accidentally dropped.

    Args:
        original: The Finding being validated (must carry its own severity).
        verdict: One of "agree" / "disagree" / "uncertain".
        rule_id: e.g. "code_validate.agree" or "llm_validate.disagree".
        confidence: The validator's own confidence score (0.0-1.0).
        evidence: Optional rationale text (verifier's explanation).
        risk_point: Optional human-readable description.
        stage: The validator stage name (e.g. "code_validate").

    Returns:
        A new Finding with severity set per the verdict-based rule.
    """
    if verdict == "disagree":
        severity: Severity = "none"
    else:
        severity = original.severity
    return Finding(
        rule_id=rule_id,
        severity=severity,
        confidence=confidence,
        file_path=original.file_path,
        line_number=original.line_number,
        evidence=evidence if evidence is not None else original.evidence,
        refers_to=(original.rule_id,),
        verdict=verdict,
        risk_point=risk_point,
        stage=stage,
        category=original.category,
    )


@dataclass(frozen=True)
class SkillFile:
    """Immutable metadata for a single file discovered during scanning."""

    relative_path: str
    """Relative path within the skill directory."""

    absolute_path: Path
    """Absolute filesystem path (resolved)."""

    extension: str
    """File extension in lowercase, e.g. ``.py``, ``.md``."""

    size_bytes: int
    """File size in bytes."""

    is_text: bool
    """Whether the file is classified as a text file (readable)."""

    content: str | None = None
    """Full file content for small files (``None`` for oversized files)."""

    is_symlink: bool = False
    """Whether the original path was a symbolic link."""

    is_external: bool = False
    """Whether the resolved path points outside the skill directory (symlink escape)."""


@dataclass(frozen=True)
class ExcludedFile:
    """A file that was excluded from content scanning (metadata only).

    Populated when a file cannot be scanned: it exceeds the per-file or
    total size limit, could not be read/stat'ed, sits in an unreadable
    directory, or lives inside an archive that could not be opened.  The
    orchestrator emits ``file_excluded`` audit events; unreadable input
    also fails the scan.
    """

    relative_path: str
    """Relative path within the skill directory."""

    reason: str
    """Reason, e.g. ``"exceeds_total_scan_size"`` or ``"read_failed"``."""

    size_bytes: int
    """File size in bytes."""


@dataclass
class SkillContext:
    """Shared mutable context passed to every stage.

    Stage read interface:
    - ``get_raw(rel_path)`` → raw full content (or ``None`` if oversized)
    - ``get_chunks(rel_path)`` → list of ``FileChunk``
    - ``get_compressed(rel_path)`` → concatenated effective content
    - ``needs_compression(rel_path)`` → whether LLM compression is needed
    - ``compression_status(rel_path)`` → aggregate compression state
    - ``declaration_doc`` → location of the resolved declaration document,
      relative to the target root (``SKILL.md`` / ``README.md``, or
      ``pkg/SKILL.md`` when the scan falls back to the extraction root);
      never hardcode either
    """

    skill_path: Path
    """Absolute path to the skill directory being scanned."""

    files: list[SkillFile]
    """Metadata for every discovered file (for hash computation, etc.)."""

    raw_files: dict[str, str]
    """Mapping ``{relative_path: full_content}`` for small files (≤ cap_lines)."""

    chunks: dict[str, list[FileChunk]]
    """Mapping ``{relative_path: [chunks]}`` — the primary data interface."""

    chunks_by_ext: dict[str, list[FileChunk]]
    """Chunks indexed by file extension, e.g. ``{'.py': [chunks]}``."""

    dir_hash: str
    """SHA-256 hash of the entire skill directory."""

    config: object
    """The ``FlowConfig`` instance in effect (defined in ``core/flow.py``)."""

    excluded_files: list[ExcludedFile] = field(default_factory=list)
    """Files excluded from content scanning (metadata only), e.g. because
    a file exceeded the per-file limit or the total scan size limit was
    exceeded.  The orchestrator emits ``file_excluded`` audit events for
    each entry."""

    warnings: list[str] = field(default_factory=list)
    """Warnings accumulated during stage execution.  The orchestrator reads
    these after each stage and emits ``stage_warning`` audit events."""

    declaration_doc: str = "SKILL.md"
    """Location of the declaration document, relative to the target root.

    Supplied by the caller (``"SKILL.md"`` for a skill, ``"README.md"`` for a
    package) — never detected from the target's content.  The file itself may
    be absent: stages that need it (e.g. ``llm_tp4``'s declared-vs-code
    cross-check) must skip with a warning instead of hardcoding a filename."""

    # ─── Reader interface (called by stages) ──────────────────────────

    def get_raw(self, rel_path: str) -> str | None:
        """Return the full raw content for *rel_path*, or ``None`` if oversized."""
        return self.raw_files.get(rel_path)

    def get_chunks(self, rel_path: str) -> list[FileChunk]:
        """Return all chunks for *rel_path* (empty list if not found)."""
        return self.chunks.get(rel_path, [])

    def get_compressed(self, rel_path: str) -> str | None:
        """Concatenate ``effective_content`` of all chunks for *rel_path*.

        Returns ``None`` if the file has no chunks.
        """
        chunks = self.chunks.get(rel_path, [])
        if not chunks:
            return None
        return "\n".join(c.effective_content for c in chunks)

    def needs_compression(self, rel_path: str) -> bool:
        """Check whether *rel_path* requires LLM compression.

        Only large text files (truncated, not code, still RAW) need compression.
        Code files are already AST-compressed by the reader.
        """
        chunks = self.chunks.get(rel_path, [])
        return any(
            c.is_truncated and not c.is_code and c.compression_status == CompressionStatus.RAW
            for c in chunks
        )

    def compression_status(self, rel_path: str) -> CompressionStatus:
        """Return the aggregate compression status for *rel_path*.

        The most *advanced* status wins:
        ``raw < ast_compressed < failed < llm_compressed``.
        """
        chunks = self.chunks.get(rel_path, [])
        if not chunks:
            return CompressionStatus.RAW
        order = {
            CompressionStatus.RAW: 0,
            CompressionStatus.AST_COMPRESSED: 1,
            CompressionStatus.FAILED: 2,
            CompressionStatus.LLM_COMPRESSED: 3,
        }
        return max(chunks, key=lambda c: order.get(c.compression_status, 0)).compression_status


# ─── §3.3 AuditEvent + ScanResult ────────────────────────────────────────

AuditEventType = Literal[
    "scan_started",
    "scan_completed",
    "scan_failed",
    "stage_started",
    "stage_completed",
    "stage_failed",
    "stage_skipped",
    "stage_timeout",
    "finding_emitted",
    "audit_subscriber_error",
    "file_excluded",
    "stage_warning",
]
"""Literal type for all possible audit event kinds."""


@dataclass(frozen=True)
class AuditEvent:
    """An immutable audit event emitted during a scan."""

    timestamp: float
    """Unix timestamp from ``time.time()``."""

    event_type: AuditEventType
    """Kind of audit event."""

    scan_id: str
    """UUID string shared across all events from the same scan."""

    skill_dir_hash: str
    """SHA-256 hash of the skill directory."""

    stage_name: str | None = None
    """Stage name associated with this event (if applicable)."""

    payload: dict = field(default_factory=dict)
    """Additional event-specific data."""

    sequence: int = 0
    """Monotonic per-emitter sequence number, used to de-duplicate SSE replays."""


@dataclass
class ScanResult:
    """Final output of a single scan."""

    skill_dir: str
    """Path to the scanned skill directory."""

    dir_hash: str
    """SHA-256 hash of the skill directory."""

    risks: list[Finding]
    """Aggregated findings, sorted by severity descending."""

    overall_risk_level: Severity
    """Overall risk level derived from findings."""

    overall_confidence: float
    """Aggregate confidence: ``1 - Π(1 - confidence_i)``."""

    audit_log: list[AuditEvent]
    """Complete audit event stream for this scan."""

    stage_durations: dict[str, float]
    """Mapping ``{stage_name: duration_in_seconds}``."""

    flow_used: str
    """Which flow was used: the flow's file stem (``"default_flow"`` /
    ``"package_flow"``) or a user flow path."""

    stage_backends: dict[str, str] = field(default_factory=dict)
    """Mapping ``{stage_name: backend_name}`` recording which analysis
    backend was used by each stage (e.g. ``"opengrep"`` or ``"ast_grep"``
    for the semgrep stage)."""

    target_kind: str = TARGET_KIND_SKILL
    """The kind of the scanned target.

    Either :data:`TARGET_KIND_SKILL` or :data:`TARGET_KIND_PACKAGE`, decided
    by the caller through the entrypoint it chose.
    """

    declaration_doc: str = ""
    """Location of the target's declaration document, relative to the scanned
    root (``"SKILL.md"`` or ``"README.md"``; ``"pkg/SKILL.md"`` when the scan
    falls back to the extraction root).  Empty when unknown."""

    status: str = "completed"
    """Terminal status: ``"completed"`` or ``"failed"``.

    ``"failed"`` covers a stage that raised or timed out, and input (file,
    directory or archive) that could not be read.

    ``"completed"`` means no stage raised or timed out and every input was
    readable; coverage gaps inside a stage (backend fallback, truncation) are
    reported as warnings.
    ``"failed"`` also covers a scan whose stage timed out: a partial run must
    not present itself as complete.

    A cancelled scan never produces a result: ``DELETE /scans/{id}`` removes
    the entry instead of storing a ``"cancelled"`` one.

    A failed scan must not be indistinguishable from a clean scan: the REST
    client uses this field to reject a result with no findings as a failure.
    """

    error: str | None = None
    """Human-readable failure reason when ``status != "completed"``."""

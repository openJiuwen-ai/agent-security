"""Orchestrator — DAG-based scan execution engine.

Spec §6 — Orchestrator:
- :func:`scan_skill`: public entry point for a *skill* target
- :func:`scan_package`: public entry point for a *package* target
- :func:`_scan`: the shared implementation both entry points delegate to
- :func:`_run_level`: runs all stages in one DAG level concurrently
- :func:`_run_async_stage`: wraps an async stage with audit events
- :func:`_run_sync_stage`: wraps a sync stage with audit events (via thread)
- :func:`_collect_upstream`: extracts upstream findings from per-scan cache
- :func:`_build_scan_result`: assembles the final ``ScanResult``
- ContextVar ``_stage_outputs``: per-scan finding cache (keyed by stage name)

The kind of the scanned target is decided by the *caller*: it picks
:func:`scan_skill` or :func:`scan_package`, and the entry point selects the
matching bundled flow and summary config.  Nothing is detected from the
target's content.

DAG execution model (§6.3):
- Levels are executed sequentially (topological order).
- Within a level, all stages run concurrently.
- Async stages use ``asyncio.gather``; sync stages use ``asyncio.to_thread``.
- A stage failure never blocks the DAG — downstream stages receive empty findings.
- A stage that runs past ``DEFAULT_STAGE_TIMEOUT_SECONDS`` is abandoned the same
  way, with a ``stage_timeout`` audit event instead of an error.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import threading
import time
import uuid
from contextvars import ContextVar
from pathlib import Path
from typing import Any

from security_skill_scan.audit.emitter import (
    AuditEmitter,
    reset_scan_context,
    set_scan_context,
)
from security_skill_scan.core.context import SkillContextBuilder
from security_skill_scan.core.flow import FlowConfig, FlowLoader, FlowStageEntry
from security_skill_scan.core.stages import (
    StageRegistry,
    UpstreamFindings,
)
from security_skill_scan.core.types import (
    TARGET_KIND_PACKAGE,
    TARGET_KIND_SKILL,
    Finding,
    ScanResult,
    Severity,
)
from security_skill_scan.paths import CONFIG_DIR
from security_skill_scan.stages import (
    CodeValidateStage,
    FileIntegrityStage,
    LLMDiscoveryCodeStage,
    LLMDiscoveryTextStage,
    LLMTP4Stage,
    LLMValidateStage,
    RegexCodeStage,
    RegexTxtStage,
    SemgrepStage,
    SummaryStage,
)
from security_skill_scan.stages.helpers.dedup import dedup_findings
from security_skill_scan.stages.llm_client import LLMClient, load_config
from security_skill_scan.stages.summary_stage import (
    PACKAGE_SUMMARY_CONFIG,
    SKILL_SUMMARY_CONFIG,
    configure_summary,
)

logger = logging.getLogger(__name__)

# ─── Module-level constants ───────────────────────────────────────────────

_CONFIG_DIR = CONFIG_DIR
_FLOW_DIR = _CONFIG_DIR / "flow"

DEFAULT_FLOW_PATH = _FLOW_DIR / "default_flow.yaml"
"""Default flow for skill targets — every built-in stage, text side included."""

PACKAGE_FLOW_PATH = _FLOW_DIR / "package_flow.yaml"
"""Default flow for package targets (a root without a ``SKILL.md``).

Same engine, one fewer stage surface: the text-side stages are omitted rather
than gated, because a package's ``README.md`` never reaches a model and the
markdown-injection rules have no target there.
"""

SKILL_DECLARATION_DOC = "SKILL.md"
"""The declaration document of a skill target."""

PACKAGE_DECLARATION_DOC = "README.md"
"""The declaration document of a package target (absent when the file is)."""

DEFAULT_STAGE_TIMEOUT_SECONDS = 900.0
"""How long a single stage may run before it is abandoned.

A hung model call, a pathological regex, or a stage that never returns should
cost one stage, not the whole scan.  ``None`` disables the budget.
"""

# The bundled summary configs are imported from
# :mod:`security_skill_scan.stages.summary_stage` (single source of truth) —
# see the import at the top of this module.

# Severity ordering for sorted output (highest first).
_SEVERITY_RANK: dict[Severity, int] = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "none": 1,
}


# ─── ContextVar: per-scan stage output cache ──────────────────────────────

_stage_outputs: ContextVar[dict[str, list[Finding]]] = ContextVar(
    "_stage_outputs", default={}
)
"""Per-scan finding cache shared across stages in the same scan.

Keyed by stage name (``str``), valued by the list of ``Finding`` instances
the stage produced.  ``_collect_upstream`` reads from this cache to build
the ``upstream`` parameter for downstream stages.

The orchestrator sets this at the start of ``scan_package`` and resets it in
the ``finally`` block, ensuring scans running concurrently (e.g. in
different ``asyncio.Task`` s) do not interfere.
"""

_timed_out_stages: ContextVar[list[tuple[str, float]] | None] = ContextVar(
    "_timed_out_stages", default=None
)
"""Per-scan record of ``(stage_name, budget)`` pairs that expired.

A stage that times out still yields a result, but the scan must not present
itself as a clean, complete run: ``_scan`` turns any entry here into
``status="failed"`` with a ``stage_timeout`` error.
"""

_stage_failures: ContextVar[list[str] | None] = ContextVar(
    "_stage_failures", default=None
)
"""Per-scan record of stages that raised, so the scan is reported failed."""


# ─── Default registry factory ─────────────────────────────────────────────


def _create_default_registry() -> StageRegistry:
    """Build and return a :class:`StageRegistry` with all 10 default stages.

    Returns:
        A populated ``StageRegistry``.
    """
    registry = StageRegistry()
    registry.register(RegexCodeStage)
    registry.register(RegexTxtStage)
    registry.register(SemgrepStage)
    registry.register(LLMDiscoveryCodeStage)
    registry.register(LLMDiscoveryTextStage)
    registry.register(FileIntegrityStage)
    registry.register(CodeValidateStage)
    registry.register(LLMTP4Stage)
    registry.register(LLMValidateStage)
    registry.register(SummaryStage)
    return registry


# ─── Public entry points ─────────────────────────────────────────────────


async def scan_skill(
    skill_dir: str | Path,
    *,
    user_flow: str | Path | None = None,
    subscribers: list[Any] | None = None,
    scan_id: str | None = None,
    declaration_doc: str | None = None,
    flow_path: str | Path | None = None,
    stage_registry: StageRegistry | None = None,
    stage_timeout_seconds: float | None = DEFAULT_STAGE_TIMEOUT_SECONDS,
) -> ScanResult:
    """Scan a *skill* directory and return a ``ScanResult``.

    A skill is a target whose declaration document (``SKILL.md``) is injected
    into a model's context.  It runs the bundled skill flow
    (:data:`DEFAULT_FLOW_PATH`, stem ``default_flow``) and scores under
    :data:`SKILL_SUMMARY_CONFIG` — the full stage surface, text side included.

    Args:
        skill_dir: Path to the skill directory to scan.
        user_flow: Optional path to a ``user_flow.yaml`` for custom stages.
        subscribers: Optional list of ``AuditSubscriber`` instances.
        scan_id: Optional custom scan ID (default: auto-generated UUID4).
        declaration_doc: Optional declaration path relative to *skill_dir*
            (default: ``SKILL.md``).  The REST API passes the path it resolved
            inside an extracted upload so declaration-aware stages still find
            the document when the scan root is the extraction root.
        flow_path: Optional replacement for the bundled skill flow.  The REST
            API passes the flow file it validated at startup; ``None`` keeps
            :data:`DEFAULT_FLOW_PATH`.
        stage_timeout_seconds: Per-stage budget (default 900s, ``None``
            disables it).  Must be positive when set.

    Returns:
        A fully populated ``ScanResult`` with ``target_kind == "skill"``.

    Raises:
        NotADirectoryError: If *skill_dir* does not exist or is not a directory.
        FlowValidationError: If the flow configuration is invalid.
    """
    return await _scan(
        skill_dir,
        target_kind=TARGET_KIND_SKILL,
        declaration_doc=declaration_doc or SKILL_DECLARATION_DOC,
        flow_path=Path(flow_path) if flow_path is not None else DEFAULT_FLOW_PATH,
        summary_config=SKILL_SUMMARY_CONFIG,
        user_flow=user_flow,
        stage_registry=stage_registry,
        subscribers=subscribers,
        scan_id=scan_id,
        stage_timeout_seconds=stage_timeout_seconds,
    )


async def scan_package(
    package_dir: str | Path,
    *,
    user_flow: str | Path | None = None,
    subscribers: list[Any] | None = None,
    scan_id: str | None = None,
    declaration_doc: str | None = None,
    flow_path: str | Path | None = None,
    stage_registry: StageRegistry | None = None,
    stage_timeout_seconds: float | None = DEFAULT_STAGE_TIMEOUT_SECONDS,
) -> ScanResult:
    """Scan a *package* directory and return a ``ScanResult``.

    A package is a target with no declaration document of its own: a tool
    a host installs and invokes, not instructions a model reads.  It runs the
    bundled package flow (:data:`PACKAGE_FLOW_PATH`, stem ``package_flow``)
    and scores under :data:`PACKAGE_SUMMARY_CONFIG`.

    The package flow keeps the text-side stages (``regex_txt``,
    ``llm_discovery_text``, ``llm_validate``): MCP tool descriptions and
    ``mcpServers`` configuration live in JSON/YAML, not code, so the
    text-side rules need a target there.  It uses its own prompt copies
    (``code_discovery_package.txt`` / ``text_discovery_package.txt``), so the
    MCP declaration surface is scanned without ever putting MCP guidance
    into the skill flow's prompts.  Code-side coverage (``regex_code``,
    ``semgrep``, ``code_validate``) and the structural checks
    (``file_integrity``) are identical to the skill flow.

    Args:
        package_dir: Path to the package directory to scan.
        user_flow: Optional path to a ``user_flow.yaml`` for custom stages.
        subscribers: Optional list of ``AuditSubscriber`` instances.
        scan_id: Optional custom scan ID (default: auto-generated UUID4).
        declaration_doc: Optional declaration path relative to *package_dir*
            (default: ``README.md``), resolved the same way as for skills.
        flow_path: Optional replacement for the bundled package flow.  The
            REST API passes the file it validated at startup; ``None`` keeps
            :data:`PACKAGE_FLOW_PATH`.
        stage_timeout_seconds: Per-stage budget (default 900s, ``None``
            disables it).  Must be positive when set.

    Returns:
        A fully populated ``ScanResult`` with ``target_kind == "package"``.

    Raises:
        NotADirectoryError: If *package_dir* does not exist or is not a directory.
        FlowValidationError: If the flow configuration is invalid.
    """
    return await _scan(
        package_dir,
        target_kind=TARGET_KIND_PACKAGE,
        declaration_doc=declaration_doc or PACKAGE_DECLARATION_DOC,
        flow_path=Path(flow_path) if flow_path is not None else PACKAGE_FLOW_PATH,
        summary_config=PACKAGE_SUMMARY_CONFIG,
        user_flow=user_flow,
        stage_registry=stage_registry,
        subscribers=subscribers,
        scan_id=scan_id,
        stage_timeout_seconds=stage_timeout_seconds,
    )


async def _scan(
    target_dir: str | Path,
    *,
    target_kind: str,
    declaration_doc: str,
    flow_path: Path,
    summary_config: Path,
    user_flow: str | Path | None = None,
    subscribers: list[Any] | None = None,
    scan_id: str | None = None,
    stage_registry: StageRegistry | None = None,
    stage_timeout_seconds: float | None = DEFAULT_STAGE_TIMEOUT_SECONDS,
) -> ScanResult:
    """Run the DAG over *target_dir* and return a ``ScanResult``.

    The shared implementation behind :func:`scan_skill` and
    :func:`scan_package`.  It:

    1. Creates an ``AuditEmitter`` with the provided *subscribers*.
    2. Loads and validates the flow configuration (bundled + optional user).
    3. Builds a ``SkillContext`` from *target_dir* (async, with optional LLM compression).
    4. Executes the DAG level by level (topological order).  Sink stages
       (those with no downstream consumers) run in the last level and
       receive their ``depends_on`` upstream just like any other stage.
    5. Assembles and returns a ``ScanResult``.

    The orchestrator is agnostic to stage names: it does not special-case
    ``summary`` or any validator.  Which findings a sink receives is
    determined entirely by its ``depends_on`` declaration in the flow YAML.

    Args:
        target_dir: Path to the directory to scan.
        target_kind: The kind of the target — one of
            :data:`~security_skill_scan.core.types.TARGET_KIND_SKILL` or
            :data:`~security_skill_scan.core.types.TARGET_KIND_PACKAGE`.
        declaration_doc: Filename of the target's declaration document
            relative to *target_dir*.
        flow_path: The bundled flow to run.
        summary_config: The summary config to score the scan under.
        user_flow: Optional path to a ``user_flow.yaml`` for custom stages.
        subscribers: Optional list of ``AuditSubscriber`` instances.
        scan_id: Optional custom scan ID (default: auto-generated UUID4).

    Returns:
        A fully populated ``ScanResult``.

    Raises:
        NotADirectoryError: If *target_dir* does not exist or is not a directory.
        FlowValidationError: If the flow configuration is invalid.
    """
    if stage_timeout_seconds is not None and stage_timeout_seconds <= 0:
        raise ValueError("stage_timeout_seconds must be positive or None")
    scan_id = scan_id or str(uuid.uuid4())
    audit = AuditEmitter(subscribers or [])

    root = Path(target_dir)
    if not root.is_dir():
        raise NotADirectoryError(f"Target directory not found: {target_dir}")

    # Build registry and load flow.  Copy a caller-provided registry so a
    # shared instance (the REST app keeps one) is not mutated: each scan
    # attaches its own LLM client, and concurrent scans must not overwrite
    # or close each other's client through the shared slot.
    registry = (
        stage_registry.clone()
        if stage_registry is not None
        else _create_default_registry()
    )
    flow_loader = FlowLoader(flow_path, registry)
    user_flow_path = Path(user_flow) if user_flow else None
    flow = flow_loader.load(user_flow_path)

    # Configure summary stage from YAML (or built-in defaults).
    configure_summary(summary_config)

    # Inject a shared LLMClient into every stage that declares ``_llm``.
    # StageRegistry.get() instantiates a fresh stage per call, so we attach
    # the client to the registry itself; get() then copies it onto each new
    # instance.  Failure to construct (missing yaml / unset env) degrades
    # gracefully: stages keep their ``_llm = None`` default and emit a
    # warning instead of aborting the DAG (their "absent → empty findings"
    # contract).
    llm_client: LLMClient | None = None
    try:
        llm_config = load_config()
        llm_client = LLMClient(**llm_config)
        registry.attach_llm(llm_client)
    except Exception as exc:  # noqa: BLE001 — intentional broad guard
        logger.warning(
            "LLM client construction failed; LLM stages will fall back to "
            "empty findings: %s",
            exc,
        )

    # Build SkillContext (async, includes optional LLM compression)
    try:
        ctx = await SkillContextBuilder().build(
            root,
            config=flow,
            declaration_doc=declaration_doc,
        )
    except BaseException:
        # The client is created above but only closed in the ``finally`` below,
        # which is not reached when building the context fails.  Close it here
        # so a failed scan does not leak the HTTP session.
        if llm_client is not None:
            try:
                await llm_client.__aexit__(None, None, None)
            except Exception as exc:  # noqa: BLE001 — close failure is non-fatal
                logger.warning("LLMClient shutdown error: %s", exc)
        raise

    # Set ContextVars for AuditEmitter
    ctx_tokens = set_scan_context(scan_id, ctx.dir_hash)

    # Per-scan state
    outputs: dict[str, list[Finding]] = {}
    token = _stage_outputs.set(outputs)
    timed_out_token = _timed_out_stages.set([])
    stage_failures_token = _stage_failures.set([])
    durations: dict[str, float] = {}
    stage_backends: dict[str, str] = {}
    # Stages in one level run concurrently and all append to ``ctx.warnings``,
    # so a warning raised by one stage can be observed by several.  Tracking
    # what was already reported keeps each warning in the audit log once.
    emitted_warnings: set[str] = set()

    try:
        # Emit audit events for any files excluded during context building.
        for ef in ctx.excluded_files:
            audit.emit(
                "file_excluded",
                relative_path=ef.relative_path,
                reason=ef.reason,
                size_bytes=ef.size_bytes,
            )

        audit.emit("scan_started", skill_dir=str(target_dir))

        # Warnings raised while building the context (refused archive members,
        # skipped symlinks, ...) are recorded before any stage runs, so no
        # stage would ever report them.  Emit them here and remember them as
        # reported.
        for warning in list(ctx.warnings):
            audit.emit("stage_warning", stage="context", warning=warning)
            emitted_warnings.add(warning)

        # Execute DAG levels sequentially (each level runs concurrently).
        # Sink stages (no downstream consumers) run in the last level and
        # receive their depends_on upstream just like any other stage.
        for level_idx, level in enumerate(flow.levels):
            await _run_level(
                level_idx,
                level,
                ctx,
                registry,
                audit,
                durations,
                stage_backends,
                emitted_warnings,
                stage_timeout_seconds,
            )

        result = _build_scan_result(
            ctx,
            flow,
            audit,
            durations,
            user_flow,
            stage_backends,
            target_kind=target_kind,
            flow_used=flow_path.stem,
        )
        # A stage that ran out of budget or crashed still contributes nothing,
        # and unreadable input was never analysed, so the result must not
        # claim to be a clean, complete scan.
        failures: list[str] = []
        timed_out = _timed_out_stages.get() or []
        timeout_failures = 0
        if timed_out:
            failures.append(
                "stage_timeout: "
                + ", ".join(f"{name} ({budget:g}s)" for name, budget in timed_out)
            )
            timeout_failures = 1
        for name in _stage_failures.get() or []:
            failures.append(f"stage_error: {name}")
        for ef in ctx.excluded_files:
            if (
                target_kind == TARGET_KIND_SKILL
                and ef.relative_path == declaration_doc
            ):
                # A skill's declaration document is mandatory: if it could
                # not be scanned (oversized, symlink escape, unreadable, ...),
                # the scan must not report completed.  Ordinary files and a
                # package's README.md stay coverage findings without failing.
                failures.append(
                    f"declaration_unscannable: {ef.relative_path} ({ef.reason})"
                )
            elif ef.reason in _HARD_FAILURE_REASONS:
                failures.append(f"unreadable: {ef.relative_path} ({ef.reason})")
        # A declaration doc can be recorded twice (declaration read + walk);
        # keep the public error text free of duplicates.
        failures = list(dict.fromkeys(failures))
        if failures:
            result.status = "failed"
            result.error = "; ".join(failures)
            audit.emit(
                "scan_failed",
                error_type=(
                    "StageTimeout"
                    if len(failures) == timeout_failures
                    else "ScanIncomplete"
                ),
                error=result.error,
            )
        else:
            audit.emit(
                "scan_completed",
                overall_risk_level=result.overall_risk_level,
            )
        # Refresh the audit log to include the terminal event.
        result.audit_log = audit.history()
    except BaseException as exc:
        # Observability: subscribers must be able to tell a scan that died
        # from one that finished.  ``scan_failed`` used to be a declared but
        # never-emitted event type.
        audit.emit(
            "scan_failed",
            error_type=type(exc).__name__,
            error=str(exc),
        )
        raise
    finally:
        _stage_outputs.reset(token)
        _timed_out_stages.reset(timed_out_token)
        _stage_failures.reset(stage_failures_token)
        reset_scan_context(ctx_tokens)
        if llm_client is not None:
            try:
                await llm_client.__aexit__(None, None, None)
            except Exception as exc:  # noqa: BLE001 — close failure is non-fatal
                logger.warning("LLMClient shutdown error: %s", exc)

    return result


# ─── Level execution ──────────────────────────────────────────────────────


async def _run_level(
    level_idx: int,
    level: list[FlowStageEntry],
    ctx: object,
    registry: StageRegistry,
    audit: AuditEmitter,
    durations: dict[str, float],
    stage_backends: dict[str, str],
    emitted_warnings: set[str] | None = None,
    stage_timeout: float | None = None,
) -> None:
    """Execute all stages in a single DAG level concurrently.

    Stages are split into async (``asyncio.gather``) and sync
    (``asyncio.to_thread``) groups.  All tasks within the level share
    the same ``return_exceptions=True`` gather, so a single stage
    failure never blocks the rest of the level.

    Args:
        level_idx: Zero-based index of this level (for audit events).
        level: List of ``FlowStageEntry`` instances in this level.
        ctx: The ``SkillContext`` (passed to every stage).
        registry: ``StageRegistry`` for stage instantiation.
        audit: ``AuditEmitter`` for event recording.
        durations: Shared dict for recording stage durations.
        stage_backends: Shared dict recording which backend each stage used.
        emitted_warnings: Warnings already reported to the audit log.
        stage_timeout: Per-stage budget in seconds (``None`` = unlimited).
    """
    if emitted_warnings is None:
        emitted_warnings = set()

    # Separate async and sync entries
    async_tasks: list[asyncio.Task[list[Finding] | BaseException]] = []
    # The flow entry each task was created from.  ``async_tasks`` is ordered
    # "all async first, then all sync", which is NOT the flow order of a mixed
    # level — pairing results against ``level`` directly therefore files a
    # stage's findings under another stage's name.
    task_entries: list[FlowStageEntry] = []
    # Set when the level gives up waiting, so an abandoned stage stops
    # emitting audit events for a stage that is already reported as timed
    # out.  Cancellation reaches async stages at their next ``await``, but a
    # stage that has just returned from ``run`` would still emit its
    # completion block, hence the flag for both kinds.
    task_flags: list[threading.Event | None] = []
    # Wall-clock start per task, so a timeout records the real elapsed time
    # instead of the budget (which also includes executor queueing time).
    task_starts: list[float] = []
    sync_entries: list[tuple[int, FlowStageEntry, object, threading.Event]] = []
    sync_futures: list[asyncio.Future[list[Finding]]] = []

    for entry in level:
        stage = registry.get(entry.name)
        # Dispatch by type: use structural check instead of Protocol isinstance
        # to avoid pyright "overlap unsafe" warning on runtime-checkable protocols.
        if hasattr(stage, "run") and inspect.iscoroutinefunction(stage.run):
            task_flag = threading.Event()
            task = asyncio.ensure_future(
                _run_async_stage(  # type: ignore[arg-type]
                    level_idx,
                    entry,
                    stage,
                    ctx,
                    audit,
                    durations,
                    stage_backends,
                    emitted_warnings,
                    task_flag,
                )
            )
            async_tasks.append(task)
            task_entries.append(entry)
            task_flags.append(task_flag)
            task_starts.append(time.monotonic())
        else:
            sync_entries.append((level_idx, entry, stage, threading.Event()))

    # Add sync stages as thread tasks (using to_thread to propagate ContextVars)
    if sync_entries:
        for level_idx_e, entry, stage, abandoned in sync_entries:
            inner = asyncio.ensure_future(
                asyncio.to_thread(
                    _run_sync_stage,
                    level_idx_e,
                    entry,
                    stage,
                    ctx,
                    audit,
                    durations,
                    stage_backends,
                    emitted_warnings,
                    abandoned,
                )
            )
            sync_futures.append(inner)  # type: ignore[arg-type]
            # Shield the thread future: cancelling the wrapper below must not
            # hide the fact that the thread is still running.
            task = asyncio.ensure_future(asyncio.shield(inner))
            async_tasks.append(task)  # type: ignore[arg-type]
            task_entries.append(entry)
            task_flags.append(abandoned)
            task_starts.append(time.monotonic())

    # Gather all tasks; failures and timeouts are captured as exceptions.
    try:
        results = await asyncio.gather(
            *(
                _with_stage_budget(task, stage_timeout, entry, flag)
                for task, entry, flag in zip(async_tasks, task_entries, task_flags)
            ),
            return_exceptions=True,
        )
    except asyncio.CancelledError:
        # Sync stages run in threads that cannot be cancelled.  Keep the scan
        # task (and, above it, the scan concurrency slot) alive until those
        # workers actually finish, so a cancelled scan cannot overlap with a
        # replacement scan and exceed the configured concurrency.
        if sync_futures:
            await asyncio.gather(*sync_futures, return_exceptions=True)
        raise

    # Write back outputs (even failures → empty list)
    outputs = _stage_outputs.get()
    for entry, result, started in zip(task_entries, results, task_starts):
        if isinstance(result, _StageTimeoutError):
            recorded = _timed_out_stages.get()
            if recorded is not None:
                recorded.append((entry.name, result.timeout))
            logger.warning(
                "Stage '%s' exceeded its %.1fs budget in level %d",
                entry.name,
                result.timeout,
                level_idx,
            )
            durations[entry.name] = round(time.monotonic() - started, 3)
            audit.emit(
                "stage_timeout",
                stage=entry.name,
                level=level_idx,
                timeout=result.timeout,
            )
            outputs[entry.name] = []
        elif isinstance(result, BaseException):
            logger.warning(
                "Stage '%s' failed in level %d: %s",
                entry.name,
                level_idx,
                result,
            )
            recorded_failures = _stage_failures.get()
            if recorded_failures is not None:
                recorded_failures.append(entry.name)
            audit.emit(
                "stage_failed",
                stage=entry.name,
                level=level_idx,
                error=str(result),
            )
            outputs[entry.name] = []
        else:
            outputs[entry.name] = result

    # A timed-out sync stage still has a worker thread.  Wait for it here,
    # before this level returns and the scan can release its concurrency
    # slot, so a replacement scan cannot overlap with the abandoned worker.
    # The timeout event has already been emitted above; the thread's late
    # output is ignored by the abandoned flag, but its resources are not.
    if sync_futures:
        drain = asyncio.ensure_future(
            asyncio.gather(*sync_futures, return_exceptions=True)
        )
        try:
            await asyncio.shield(drain)
        except asyncio.CancelledError:
            # Keep waiting even when the scan itself is cancelled: the worker
            # thread cannot be stopped, so the caller must not release the
            # work directory or quota while it is still running.
            await drain
            raise


class _StageTimeoutError(Exception):
    """Raised when a stage exceeds its per-stage time budget."""

    def __init__(self, stage_name: str, timeout: float) -> None:
        super().__init__(f"stage '{stage_name}' exceeded its {timeout:.1f}s budget")
        self.stage_name = stage_name
        self.timeout = timeout


def _consume_task_result(task: asyncio.Future[object]) -> None:
    """Retrieve a cancelled/abandoned task's exception to silence the loop."""
    if task.cancelled():
        return
    task.exception()


async def _with_stage_budget(
    task: asyncio.Task[list[Finding]],
    timeout: float | None,
    entry: FlowStageEntry,
    abandoned: threading.Event | None,
) -> list[Finding]:
    """Await *task*, giving up after *timeout* seconds.

    ``asyncio.wait`` (rather than ``wait_for(shield(task))``) is used so that
    two different things stay distinguishable and cancellation keeps
    working:

    * a ``TimeoutError`` raised by the stage itself is re-raised as a stage
      failure, not reported as a budget timeout;
    * an explicit cancel of the whole scan (``DELETE /scans``) reaches the
      stage task instead of leaving it running as an orphan.

    Sync stages run in a thread that cannot be killed; the flag tells the
    worker to stop emitting events, and the thread is left to unwind on its
    own.  Async stages are cancelled at their next ``await``.
    """
    if timeout is None:
        return await task
    try:
        done, _pending = await asyncio.wait({task}, timeout=timeout)
    except asyncio.CancelledError:
        # The scan itself was cancelled (``DELETE /scans``).  A sync stage
        # runs in a thread that ``task.cancel()`` cannot stop, so flag it to
        # stop emitting events before unwinding.
        if abandoned is not None:
            abandoned.set()
        task.cancel()
        raise
    if done:
        return task.result()
    if abandoned is not None:
        abandoned.set()
    task.cancel()
    task.add_done_callback(_consume_task_result)
    raise _StageTimeoutError(entry.name, timeout)


# ─── Stage wrappers ───────────────────────────────────────────────────────


async def _run_async_stage(
    level_idx: int,
    entry: FlowStageEntry,
    stage: object,
    ctx: object,
    audit: AuditEmitter,
    durations: dict[str, float],
    stage_backends: dict[str, str],
    emitted_warnings: set[str] | None = None,
    abandoned: threading.Event | None = None,
) -> list[Finding]:
    """Run an async stage with audit event wrappers.

    Args:
        level_idx: Current DAG level index.
        entry: The flow entry for this stage.
        stage: The instantiated async stage.
        ctx: ``SkillContext`` for the scan.
        audit: ``AuditEmitter`` for event recording.
        durations: Shared duration tracking dict.
        stage_backends: Shared dict recording which backend each stage used.

    Returns:
        List of ``Finding`` instances produced by the stage.
    """
    if emitted_warnings is None:
        emitted_warnings = set()
    if abandoned is not None and abandoned.is_set():
        return []
    start_warnings = len(getattr(ctx, "warnings", [])) if ctx is not None else 0
    upstream = _collect_upstream(entry)
    audit.emit(
        "stage_started",
        stage=stage.name,  # type: ignore[union-attr]
        level=level_idx,
        depends_on=list(entry.depends_on or []),
    )  # type: ignore[union-attr]
    t0 = time.monotonic()
    batch = await stage.run(ctx, upstream, **entry.params)  # type: ignore[union-attr]
    if abandoned is not None and abandoned.is_set():
        return batch
    elapsed = time.monotonic() - t0
    durations[stage.name] = elapsed  # type: ignore[union-attr]
    backend = getattr(stage, "_backend_used", None)
    if backend:
        stage_backends[entry.name] = backend
    audit.emit(
        "stage_completed",
        stage=stage.name,  # type: ignore[union-attr]
        level=level_idx,
        count=len(batch),
        duration=elapsed,
    )
    if ctx is not None:
        warnings = getattr(ctx, "warnings", [])
        for i in range(start_warnings, len(warnings)):
            text = warnings[i]
            if text in emitted_warnings:
                continue
            emitted_warnings.add(text)
            audit.emit(
                "stage_warning",
                stage=stage.name,  # type: ignore[union-attr]
                warning=text,
            )
    for f in batch:
        audit.emit(
            "finding_emitted",
            stage=stage.name,  # type: ignore[union-attr]
            level=level_idx,
            finding=f,
        )
    return batch


def _run_sync_stage(
    level_idx: int,
    entry: FlowStageEntry,
    stage: object,
    ctx: object,
    audit: AuditEmitter,
    durations: dict[str, float],
    stage_backends: dict[str, str],
    emitted_warnings: set[str] | None = None,
    abandoned: threading.Event | None = None,
) -> list[Finding]:
    """Run a sync stage (via ``asyncio.to_thread``) with audit event wrappers.

    Args:
        level_idx: Current DAG level index.
        entry: The flow entry for this stage.
        stage: The instantiated sync stage.
        ctx: ``SkillContext`` for the scan.
        audit: ``AuditEmitter`` for event recording.
        durations: Shared duration tracking dict.
        stage_backends: Shared dict recording which backend each stage used.
        emitted_warnings: Warnings already reported to the audit log.
        abandoned: Set when the level stopped waiting for this stage; the
            worker then returns without emitting events.

    Returns:
        List of ``Finding`` instances produced by the stage.
    """
    if emitted_warnings is None:
        emitted_warnings = set()
    if abandoned is not None and abandoned.is_set():
        return []
    start_warnings = len(getattr(ctx, "warnings", [])) if ctx is not None else 0
    upstream = _collect_upstream(entry)
    audit.emit(
        "stage_started",
        stage=entry.name,
        level=level_idx,
        depends_on=list(entry.depends_on or []),
    )
    t0 = time.monotonic()
    batch = stage.run(ctx, upstream, **entry.params)  # type: ignore[union-attr]
    if abandoned is not None and abandoned.is_set():
        return []
    elapsed = time.monotonic() - t0
    durations[entry.name] = elapsed
    backend = getattr(stage, "_backend_used", None)
    if backend:
        stage_backends[entry.name] = backend
    audit.emit(
        "stage_completed",
        stage=entry.name,
        level=level_idx,
        count=len(batch),
        duration=elapsed,
    )
    if ctx is not None:
        warnings = getattr(ctx, "warnings", [])
        for i in range(start_warnings, len(warnings)):
            if abandoned is not None and abandoned.is_set():
                return batch
            text = warnings[i]
            if text in emitted_warnings:
                continue
            emitted_warnings.add(text)
            audit.emit(
                "stage_warning",
                stage=entry.name,
                warning=text,
            )
    for f in batch:
        audit.emit(
            "finding_emitted",
            stage=entry.name,
            level=level_idx,
            finding=f,
        )
    return batch


# ─── Upstream collection ──────────────────────────────────────────────────


def _collect_upstream(entry: FlowStageEntry) -> UpstreamFindings:
    """Build the ``upstream`` dict for *entry* from per-scan stage outputs.

    Reads the current ``_stage_outputs`` ContextVar and extracts findings
    for every stage listed in ``entry.depends_on``.

    §coverage: each dep's finding list is deduplicated by
    ``(file_path, line_number, evidence)`` before being handed to the stage.
    This covers duplicate matches from the SAME upstream stage (e.g. regex
    firing multiple rules at one source location) for ALL downstream stages
    — including user-defined custom validators that don't call
    ``dedup_findings`` themselves. Cross-stage duplicates (regex_code vs
    semgrep at the same point) are still deduplicated by the default
    validators' own ``_collect_upstream`` merge step.

    Args:
        entry: The flow entry whose dependencies should be collected.

    Returns:
        A dict ``{dep_name: list[Finding]}`` for each direct dependency,
        with per-dep duplicates collapsed.
    """
    outputs = _stage_outputs.get()
    return {
        dep: dedup_findings(list(outputs.get(dep, [])))
        for dep in (entry.depends_on or [])
    }


# ─── ScanResult assembly ──────────────────────────────────────────────────


_HARD_FAILURE_REASONS = frozenset(
    {
        "root_unreadable",
        "dir_unreadable",
        "stat_failed",
        "read_failed",
        "archive_unreadable",
        "archive_member_read_failed",
    }
)
"""Reasons that mean input could not be read; the scan is reported failed."""


def _build_scan_result(
    ctx: object,
    flow: FlowConfig,
    audit: AuditEmitter,
    durations: dict[str, float],
    user_flow: str | Path | None,
    stage_backends: dict[str, str] | None = None,
    *,
    target_kind: str = TARGET_KIND_SKILL,
    flow_used: str | None = None,
) -> ScanResult:
    """Assemble the final ``ScanResult`` from stage outputs and audit data.

    Sink stages (those with no downstream consumers) are identified purely
    from the DAG structure — the orchestrator never references stage names
    like ``summary``.  The overall risk level and confidence are derived
    from the output of the single sink, if there is exactly one; otherwise
    they default to ``"none"`` / ``0.0`` and the sink outputs are folded
    into ``all_findings`` like any other stage.

    Args:
        ctx: The ``SkillContext`` (provides ``skill_path`` and ``dir_hash``).
        flow: The ``FlowConfig`` that was executed.
        audit: The ``AuditEmitter`` (provides event history).
        durations: Dict of ``{stage_name: seconds}``.
        user_flow: The user flow path (or ``None`` for default flow).
        stage_backends: Dict of ``{stage_name: backend_name}``.
        target_kind: The kind of the scanned target.
        flow_used: Stem of the bundled flow that was selected; used as the
            ``flow_used`` value when no user flow was supplied.

    Returns:
        A fully populated ``ScanResult``.
    """
    skill_path: Path = getattr(ctx, "skill_path", Path("."))
    dir_hash: str = getattr(ctx, "dir_hash", "")

    # Identify sink stages from pure DAG structure (no name hardcoding).
    consumed = {
        dep for s in flow.stages for dep in (s.depends_on or [])
    }
    sink_names = {s.name for s in flow.stages if s.name not in consumed}
    # Only a *single* sink can act as the overall verdict; with several sinks
    # there is no unambiguous answer, so their findings must stay visible in
    # ``risks`` instead of vanishing into ``sink_findings``.
    single_sink = next(iter(sink_names)) if len(sink_names) == 1 else None

    # Collect all findings from all stages.
    outputs = _stage_outputs.get()
    all_findings: list[Finding] = []
    sink_findings: list[Finding] = []
    for stage_name, findings in outputs.items():
        if stage_name == single_sink:
            sink_findings.extend(findings)
        else:
            all_findings.extend(findings)

    # Determine overall risk level from the (single) sink output, if any.
    overall_risk_level: Severity = "none"
    overall_confidence: float = 0.0
    if sink_findings:
        primary = max(
            sink_findings,
            key=lambda f: _SEVERITY_RANK.get(f.severity, 0),
        )
        overall_risk_level = primary.severity
        overall_confidence = primary.confidence
        all_findings.extend(f for f in sink_findings if f is not primary)

    # Sort findings by severity descending
    all_findings.sort(
        key=lambda x: _SEVERITY_RANK.get(x.severity, 0), reverse=True
    )

    return ScanResult(
        skill_dir=str(skill_path),
        dir_hash=dir_hash,
        risks=all_findings,
        overall_risk_level=overall_risk_level,
        overall_confidence=overall_confidence,
        audit_log=audit.history(),
        stage_durations=dict(durations),
        flow_used=str(user_flow) if user_flow else (flow_used or "default"),
        stage_backends=dict(stage_backends) if stage_backends else {},
        target_kind=target_kind,
        declaration_doc=str(getattr(ctx, "declaration_doc", "") or ""),
    )

"""FastAPI route handlers for the scan REST API.

Spec §8.2 — REST endpoints:

| Method | Path | Purpose |
|--------|------|---------|
| GET | ``/health`` | Health check |
| POST | ``/scans`` | Start a **skill** scan |
| POST | ``/package-scans`` | Start a **package** scan |
| GET | ``/scans/{scan_id}`` | Get scan result |
| GET | ``/scans/{scan_id}/audit`` | Get audit log |
| GET | ``/scans/{scan_id}/audit/stream`` | SSE audit stream |

There are **two explicit scan endpoints**, one per target kind.  Nothing on
the server inspects the directory to guess the kind: the endpoint the client
posts to *is* the declaration of what kind of target it is.

============  ==================  =====================  ==============
Endpoint      Kind                Flow                   ``flow_used``
============  ==================  =====================  ==============
``/scans``    ``skill``           ``default_flow.yaml``  ``default_flow``
``/package-scans``  ``package``   ``package_flow.yaml``  ``package_flow``
============  ==================  =====================  ==============

Both endpoints accept a multipart body with a ZIP archive in ``file``.  The
flow is fixed by the service configuration; the request cannot select one.
``202`` is returned as soon as the archive is stored, and the extraction and
the scan run in the background.

Spec §8.3 — Error responses:
- 400 ``invalid_archive`` — upload is empty or over the size budget
- 404 ``scan_not_found`` — scan_id not found
- 500 ``internal`` — unexpected internal error

Problems found after the upload is stored (unsafe archive, unreadable flow)
are reported through ``status="failed"`` and ``error`` on the result.
"""

from __future__ import annotations

import asyncio
import logging
import os
import shutil
import tempfile
import time
import uuid
import zipfile
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass, replace
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, TypeVar

from fastapi import APIRouter, File, HTTPException, Request, UploadFile
from security_skill_scan.api.registry import ScanEntry
from security_skill_scan.api.sse import audit_stream_generator
from security_skill_scan.api.uploads import (
    ArchiveError,
    extract_archive,
    resolve_scan_target,
    save_upload,
)
from security_skill_scan.audit.subscribers import SSEBridge, SyncCallback
from security_skill_scan.core.orchestrator import (
    scan_package,
    scan_skill,
)
from security_skill_scan.core.types import (
    TARGET_KIND_PACKAGE,
    TARGET_KIND_SKILL,
    AuditEvent,
    Finding,
    ScanResult,
)
from security_skill_scan.paths import CONFIG_DIR, PACKAGE_DIR
from sse_starlette.sse import EventSourceResponse

if TYPE_CHECKING:
    from security_skill_scan.api.registry import ScanRegistry
    from security_skill_scan.core.stages import StageRegistry

router = APIRouter()

logger = logging.getLogger(__name__)


# Each spec binds the endpoint to its scanner *and* its flow vocabulary, so
# the success path and the error path can never disagree about ``flow_used``.

_SkillScanner = Callable[..., Awaitable["ScanResult"]]
"""Signature shared by ``scan_skill`` and ``scan_package``."""


@dataclass(frozen=True)
class _EndpointSpec:
    """Static facts about one scan endpoint.

    Attributes:
        target_kind: ``"skill"`` or ``"package"`` — what the endpoint scans.
        flow_used: Stem of the flow the service is configured with.
        default_flow: Path to that flow YAML for this kind.
        scan: The orchestrator entry point for this kind.
    """

    target_kind: str
    flow_used: str
    default_flow: Path
    scan: _SkillScanner


def build_endpoint_specs(flow_dir: Path) -> dict[str, _EndpointSpec]:
    """Build the two endpoint specs for a flow directory.

    A flow directory holds ``default_flow.yaml`` (skills) and
    ``package_flow.yaml`` (packages), so one configured path covers both
    endpoints without a per-kind mapping.

    Args:
        flow_dir: Directory holding the two bundled flow files.

    Returns:
        Mapping of target kind to its endpoint spec.
    """
    skill_flow = flow_dir / "default_flow.yaml"
    package_flow = flow_dir / "package_flow.yaml"
    return {
        TARGET_KIND_SKILL: _EndpointSpec(
            target_kind=TARGET_KIND_SKILL,
            flow_used=skill_flow.stem,
            default_flow=skill_flow,
            scan=scan_skill,
        ),
        TARGET_KIND_PACKAGE: _EndpointSpec(
            target_kind=TARGET_KIND_PACKAGE,
            flow_used=package_flow.stem,
            default_flow=package_flow,
            scan=scan_package,
        ),
    }


# ─── GET /health ────────────────────────────────────────────────────────────


@router.get("/health")
async def health() -> dict[str, str]:
    """Health check endpoint.

    Returns:
        ``{"status": "ok"}`` when the service is running.
    """
    return {"status": "ok"}


# ─── POST /scans (skill) and POST /package-scans (package) ──────────────────


@router.post("/scans", status_code=202)
async def create_scan(
    request: Request,
    file: Annotated[UploadFile, File()],
) -> dict[str, str]:
    """Start a **skill** scan asynchronously from an uploaded ZIP.

    This endpoint is the declaration that the target is a *skill*: it runs
    :func:`security_skill_scan.scan_skill` with ``default_flow`` and reports
    ``target_kind == "skill"``.  No manifest is consulted and no directory
    content is inspected to decide the kind.  Returns ``202`` immediately with
    ``{"scan_id": ..., "target_kind": "skill", "flow_used": "default_flow"}``.

    Args:
        request: The Starlette ``Request`` (for app state).
        file: The uploaded ZIP archive.

    Returns:
        A dict with ``scan_id``, ``target_kind`` and ``flow_used``.

    Raises:
        HTTPException(400): If the upload is empty or over the size budget.
    """
    return await _launch_scan(file, request, request.app.state.endpoints[TARGET_KIND_SKILL])


@router.post("/package-scans", status_code=202)
async def create_package_scan(
    request: Request,
    file: Annotated[UploadFile, File()],
) -> dict[str, str]:
    """Start a **package** scan asynchronously from an uploaded ZIP.

    This endpoint is the declaration that the target is a *tool package*: it
    runs :func:`security_skill_scan.scan_package` with ``package_flow`` and
    reports ``target_kind == "package"``.  The request body is identical to
    ``POST /scans``; no manifest is consulted and no directory content is
    inspected to decide the kind.  Returns ``202`` immediately with
    ``{"scan_id": ..., "target_kind": "package", "flow_used": "package_flow"}``.

    Args:
        request: The Starlette ``Request`` (for app state).
        file: The uploaded ZIP archive.

    Returns:
        A dict with ``scan_id``, ``target_kind`` and ``flow_used``.

    Raises:
        HTTPException(400): If the upload is empty or over the size budget.
    """
    return await _launch_scan(file, request, request.app.state.endpoints[TARGET_KIND_PACKAGE])


async def _launch_scan(
    file: UploadFile,
    request: Request,
    spec: _EndpointSpec,
) -> dict[str, str]:
    """Store the upload, register the scan, and return immediately.

    Only storing the archive runs on the request path.  Extraction, the scan
    and the cleanup happen in a background task, so a large upload does not
    hold the request open.
    """
    scan_id = str(uuid.uuid4())
    work_dir = Path(tempfile.mkdtemp(prefix=f"skillscan-upload-{scan_id}-"))
    archive_path = work_dir / "input.zip"

    # Bound the number of scans that hold a work directory.  The upload gate
    # alone is released before the background task starts, so without this
    # admission gate a fast uploader could queue an unbounded number of
    # complete extraction trees behind a slow scanner.
    pending_semaphore = request.app.state.pending_semaphore
    if pending_semaphore.locked():
        _schedule_rmtree(work_dir)
        raise HTTPException(
            status_code=429,
            detail={
                "error": "scan_capacity",
                "details": "too many scans are queued; retry later",
            },
        )
    await pending_semaphore.acquire()
    try:
        # The bytes have to reach the disk before the request returns, so cap
        # how many clients can be streaming into the temporary directory.
        async with request.app.state.upload_semaphore:
            await save_upload(file, archive_path)
    except ArchiveError as exc:
        pending_semaphore.release()
        _schedule_rmtree(work_dir)
        raise HTTPException(
            status_code=400,
            detail={"error": "invalid_archive", "details": str(exc)},
        ) from exc
    except BaseException:
        # Also cleans up when the request is cancelled mid-upload.
        pending_semaphore.release()
        _schedule_rmtree(work_dir)
        raise

    registry: ScanRegistry = request.app.state.scan_registry

    sse_bridge = SSEBridge()
    entry = ScanEntry(scan_id=scan_id, sse_bridge=sse_bridge, work_dir=work_dir)
    try:
        await registry.register(entry)
    except BaseException:
        pending_semaphore.release()
        _schedule_rmtree(work_dir)
        raise

    # Set by the task when the extraction thread outlives a cancellation, so
    # the done-callback does not delete the tree while it is still written to.
    cleanup_state: list[bool] = [False]

    try:
        entry.task = asyncio.ensure_future(
            _run_scan_task(
                work_dir=work_dir,
                archive_path=archive_path,
                scan_id=scan_id,
                registry=registry,
                sse_bridge=sse_bridge,
                spec=spec,
                upload_semaphore=request.app.state.upload_semaphore,
                scan_semaphore=request.app.state.scan_semaphore,
                stage_registry=request.app.state.stage_registry,
                stage_timeout_seconds=request.app.state.stage_timeout_seconds,
                cleanup_state=cleanup_state,
            )
        )
        entry.task.add_done_callback(
            partial(
                _release_work_dir,
                work_dir=work_dir,
                registry=registry,
                scan_id=scan_id,
                cleanup_state=cleanup_state,
                pending_semaphore=pending_semaphore,
            )
        )
    except Exception:
        pending_semaphore.release()
        await registry.unregister(scan_id)
        _schedule_rmtree(work_dir)
        raise

    return {
        "scan_id": scan_id,
        "target_kind": spec.target_kind,
        "flow_used": spec.flow_used,
    }


_BACKGROUND_TASKS: set[asyncio.Task[None]] = set()


def _schedule_rmtree(path: Path) -> None:
    """Delete *path* off the event loop, keeping the task referenced.

    ``asyncio.create_task`` results may be garbage collected while still
    pending, so the task is held in a module-level set until it finishes.
    """
    try:
        task = asyncio.get_running_loop().create_task(
            asyncio.to_thread(shutil.rmtree, path, ignore_errors=True)
        )
    except RuntimeError:
        shutil.rmtree(path, ignore_errors=True)
        return
    _BACKGROUND_TASKS.add(task)
    task.add_done_callback(_BACKGROUND_TASKS.discard)


def _rmtree_when_done(future: asyncio.Future[None], path: Path) -> None:
    """Delete *path* once the extraction thread that writes into it stopped."""
    try:
        future.exception()
    except BaseException:
        pass
    _schedule_rmtree(path)


_T = TypeVar("_T")


async def _await_thread_step(
    awaitable: "Awaitable[_T]",
    work_dir: Path,
    cleanup_state: list[bool],
) -> _T:
    """Await a worker-thread step, deferring cleanup if the task is cancelled.

    ``asyncio.to_thread`` cannot be interrupted.  Deleting the work directory
    while the worker is still creating or reading files races with it (and a
    half-finished ``mkdir`` can resurrect the tree), so the delete waits for
    the thread to stop.
    """
    future = asyncio.ensure_future(awaitable)
    try:
        return await asyncio.shield(future)
    except asyncio.CancelledError:
        cleanup_state[0] = True
        future.add_done_callback(partial(_rmtree_when_done, path=work_dir))
        raise


def _failed_result(
    spec: _EndpointSpec,
    entry: ScanEntry | None,
    message: str,
) -> ScanResult:
    """Build the result that reports a background failure to the client."""
    return ScanResult(
        # The upload never became a scannable tree, and the temporary path is
        # a server-side detail.
        skill_dir="",
        dir_hash="",
        risks=[],
        overall_risk_level="none",
        overall_confidence=0.0,
        audit_log=list(entry.events if entry is not None else []),
        stage_durations={},
        flow_used=spec.flow_used,
        target_kind=spec.target_kind,
        status="failed",
        error=message,
    )


def _release_work_dir(
    task: asyncio.Task[None],
    work_dir: Path,
    registry: ScanRegistry,
    scan_id: str,
    cleanup_state: list[bool],
    pending_semaphore: asyncio.Semaphore,
) -> None:
    # Release admission here, in the task's single done-callback: a task that
    # is cancelled before its coroutine body ever runs never reaches the
    # body's ``finally``, so a release there would leak the permit forever.
    pending_semaphore.release()
    try:
        error = task.exception()
    except asyncio.CancelledError:
        error = None
    if error is not None:
        logger.error("scan task failed: %s", error, exc_info=error)
    # A task cancelled before its first await never reaches the body's
    # ``finally``; stamping here keeps such entries eligible for TTL cleanup.
    registry.mark_finished(scan_id)
    if not cleanup_state[0]:
        _schedule_rmtree(work_dir)


async def _run_scan_task(
    *,
    work_dir: Path,
    archive_path: Path,
    scan_id: str,
    registry: ScanRegistry,
    sse_bridge: SSEBridge,
    spec: _EndpointSpec,
    upload_semaphore: asyncio.Semaphore,
    scan_semaphore: asyncio.Semaphore,
    stage_registry: StageRegistry,
    stage_timeout_seconds: float | None,
    cleanup_state: list[bool],
) -> None:
    """Expand the upload, run the scan, and store the result.

    The archive is untrusted and the request has already returned, so every
    archive problem becomes a ``status="failed"`` result with an
    ``invalid_archive`` error rather than a synchronous 400.

    Args:
        work_dir: Temporary directory owned by this task.
        archive_path: The stored upload inside *work_dir*.
        scan_id: UUID identifying the scan.
        registry: The scan registry to store the result in.
        sse_bridge: The SSE bridge for real-time event streaming.
        spec: The endpoint declaration (kind + flow + scanner).
        upload_semaphore: Caps how many archives are expanded at once.
        scan_semaphore: Caps how many scans run at once in this process.
        cleanup_state: One-element flag set when cleanup must wait for the
            extraction thread.
    """
    entry = await registry.get(scan_id)

    def live_collector(event: AuditEvent) -> None:
        """Append event to the entry's events list in real-time."""
        try:
            if entry is not None:
                entry.events.append(event)
        except Exception:
            logger.debug("audit collector failed", exc_info=True)

    subs: list = [sse_bridge, SyncCallback(live_collector)]
    target_dir = work_dir / "target"

    try:
        async with upload_semaphore:
            is_archive = await _await_thread_step(
                asyncio.to_thread(zipfile.is_zipfile, archive_path),
                work_dir,
                cleanup_state,
            )
            if not is_archive:
                raise ArchiveError("uploaded file is not a ZIP archive")
            await _await_thread_step(
                asyncio.to_thread(extract_archive, archive_path, target_dir),
                work_dir,
                cleanup_state,
            )
            target_dir, declaration_doc = await _await_thread_step(
                asyncio.to_thread(
                    resolve_scan_target, target_dir, spec.target_kind
                ),
                work_dir,
                cleanup_state,
            )

        async with scan_semaphore:
            scan_task = asyncio.ensure_future(
                spec.scan(
                    str(target_dir),
                    scan_id=scan_id,
                    subscribers=subs,
                    declaration_doc=declaration_doc,
                    flow_path=str(spec.default_flow),
                    stage_registry=stage_registry,
                    stage_timeout_seconds=stage_timeout_seconds,
                )
            )
            try:
                result = await asyncio.shield(scan_task)
            except asyncio.CancelledError:
                # A DELETE cancels this wrapper.  Cancel the scan task, but
                # keep the scan semaphore until the orchestrator has drained
                # its uncancellable sync workers.
                scan_task.cancel()
                try:
                    await asyncio.shield(scan_task)
                except BaseException:
                    pass
                raise
        result.flow_used = spec.flow_used
        _redact_result_paths(result, target_dir, work_dir, spec)
        await registry.set_result(scan_id, result)
    except asyncio.CancelledError:
        # DELETE /scans/{scan_id} cancels this task.  Do not turn a client
        # cancellation into a "failed" result: the client is gone and the
        # entry is unregistered right after.
        if entry is not None:
            entry.done = True
            entry.finished_at = time.monotonic()
        raise
    except Exception as exc:
        # Store a failed result so clients can see why.  Without the explicit
        # status a failed scan looks exactly like a clean scan with no
        # findings - a silent false negative for a security check.
        if isinstance(exc, ArchiveError):
            message = f"invalid_archive: {exc}"
        else:
            message = f"{type(exc).__name__}: {exc}"
        # Exception text can name the temporary tree or the bundled flow; keep
        # the server layout out of responses.
        message = _redact_paths(
            message, _scan_path_replacements(target_dir, work_dir, spec)
        )
        failed = _failed_result(spec, entry, message)
        # Failed results carry the same audit payloads as successful ones, and
        # their error text is the most likely to name the server-side tree.
        _redact_result_paths(failed, target_dir, work_dir, spec)
        await registry.set_result(scan_id, failed)
        # Re-raise so it's visible in server logs
        raise
    finally:
        # Cancelled before the body ran (or by a BaseException) still counts
        # as finished, otherwise the entry is immune to the TTL sweeper.
        if entry is not None and entry.finished_at is None:
            entry.finished_at = time.monotonic()
        # Deletion can touch ~100 MB of extracted files; keep it off the loop.
        if not cleanup_state[0]:
            _schedule_rmtree(work_dir)


# ─── DELETE /scans/{scan_id} ────────────────────────────────────────────────


@router.delete("/scans/{scan_id}", status_code=204)
async def delete_scan(scan_id: str, request: Request) -> None:
    """Cancel a running scan and drop its in-memory state.

    skillhub calls this when its own scan budget expires.  The upload
    directory is not removed here: the background task may still be reading
    it, so cleanup happens in the task's ``finally``, or in its done callback
    when the task was cancelled before it started.

    Args:
        scan_id: UUID of the scan to cancel.
        request: The Starlette ``Request`` (for app state).

    Raises:
        HTTPException(404): If *scan_id* is not found.
    """
    registry: ScanRegistry = request.app.state.scan_registry
    entry = await registry.get(scan_id)

    if entry is None:
        raise HTTPException(
            status_code=404,
            detail={"error": "scan_not_found", "scan_id": scan_id},
        )

    if entry.task is not None and not entry.task.done():
        entry.task.cancel()
    entry.done = True
    await registry.unregister(scan_id)


# ─── GET /scans/{scan_id} ──────────────────────────────────────────────────


@router.get("/scans/{scan_id}")
async def get_scan(scan_id: str, request: Request) -> dict:
    """Get the result of a completed scan.

    Args:
        scan_id: UUID of the scan to retrieve.
        request: The Starlette ``Request`` (for app state).

    Returns:
        The ``ScanResult`` serialised as JSON.

    Raises:
        HTTPException(404): If *scan_id* is not found.
    """
    registry: ScanRegistry = request.app.state.scan_registry
    entry = await registry.get(scan_id)

    if entry is None:
        raise HTTPException(
            status_code=404,
            detail={"error": "scan_not_found", "scan_id": scan_id},
        )

    if entry.result is None:
        return {"scan_id": scan_id, "status": "running"}

    return _serialize_result(entry.result)


# ─── GET /scans/{scan_id}/audit ────────────────────────────────────────────


@router.get("/scans/{scan_id}/audit")
async def get_scan_audit(scan_id: str, request: Request) -> list[dict]:
    """Get the full audit log for a scan.

    Args:
        scan_id: UUID of the scan.
        request: The Starlette ``Request`` (for app state).

    Returns:
        A list of ``AuditEvent`` dicts.

    Raises:
        HTTPException(404): If *scan_id* is not found.
    """
    registry: ScanRegistry = request.app.state.scan_registry
    entry = await registry.get(scan_id)

    if entry is None:
        raise HTTPException(
            status_code=404,
            detail={"error": "scan_not_found", "scan_id": scan_id},
        )

    if entry.result is not None:
        return [asdict(e) for e in entry.result.audit_log]

    # Scan is still running — return events collected so far
    return [asdict(e) for e in entry.events]


# ─── GET /scans/{scan_id}/audit/stream (SSE) ────────────────────────────────


@router.get("/scans/{scan_id}/audit/stream")
async def stream_scan_audit(
    scan_id: str,
    request: Request,
) -> EventSourceResponse:
    """Stream audit events via Server-Sent Events.

    Sends all past audit events immediately, then streams new events as
    they are emitted by the scan orchestrator.

    Args:
        scan_id: UUID of the scan.
        request: The Starlette ``Request`` (for disconnect detection).

    Returns:
        An ``EventSourceResponse`` streaming ``AuditEvent`` objects.

    Raises:
        HTTPException(404): If *scan_id* is not found.
    """
    registry: ScanRegistry = request.app.state.scan_registry
    entry = await registry.get(scan_id)

    if entry is None:
        raise HTTPException(
            status_code=404,
            detail={"error": "scan_not_found", "scan_id": scan_id},
        )

    bridge = entry.sse_bridge

    # Subscribe to the bridge BEFORE taking the past_events snapshot,
    # so no events are lost between subscription and snapshot.
    sse_queue: asyncio.Queue[dict] | None = None
    sse_callback: object = None

    if bridge is not None and not entry.done:
        sse_queue = asyncio.Queue()
        sse_callback = sse_queue.put_nowait
        bridge.register(sse_callback)

    # Take snapshot AFTER bridge subscription
    if entry.result is not None:
        past_events: list = entry.result.audit_log
    else:
        past_events = list(entry.events)

    return EventSourceResponse(
        audit_stream_generator(
            bridge=bridge,
            request=request,
            past_events=past_events,
            scan_done=entry.done,
            queue=sse_queue,
            sse_callback=sse_callback,
            registry=registry,
            scan_id=scan_id,
        )
    )


# ─── Serialisation helpers ─────────────────────────────────────────────────


_EXPOSE_INTERNAL_FINDING_FIELDS = os.getenv(
    "SECURITY_SCAN_EXPOSE_INTERNAL",
    "",
).lower() in {"1", "true", "yes"}

_PUBLIC_FINDING_FIELDS = (
    "rule_id",
    "severity",
    "confidence",
    "file_path",
    "line_number",
    "evidence",
    "risk_point",
    "category",
)


def _scan_path_replacements(
    target_dir: Path, work_dir: Path, spec: "_EndpointSpec"
) -> tuple[tuple[str, str], ...]:
    """Server-side paths that must never appear in a public response."""
    # ``target_dir`` may itself contain a symlink while the scan reports the
    # resolved root, so both spellings must be scrubbed.
    def forms(path: Path) -> list[str]:
        values = [str(path)]
        try:
            resolved = str(path.resolve())
        except OSError:
            return values
        if resolved not in values:
            values.append(resolved)
        return values

    return (
        *((path, "<target_dir>") for path in forms(target_dir)),
        *((path, "<work_dir>") for path in forms(work_dir)),
        (str(spec.default_flow), spec.flow_used),
        (str(CONFIG_DIR), "<config_dir>"),
        (str(PACKAGE_DIR), "<package_dir>"),
    )


def _redact_paths(
    message: str | None, replacements: tuple[tuple[str, str], ...]
) -> str | None:
    if message is None:
        return None
    for path, label in replacements:
        message = message.replace(path, label)
    return message


def _redact_payload_paths(
    value: object, replacements: tuple[tuple[str, str], ...]
) -> None:
    """Recursively scrub server paths from a mutable audit-event payload."""
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, str):
                value[key] = _redact_paths(item, replacements)
            elif isinstance(item, Finding):
                value[key] = replace(
                    item,
                    evidence=_redact_paths(item.evidence, replacements),
                    risk_point=_redact_paths(item.risk_point, replacements),
                )
            else:
                _redact_payload_paths(item, replacements)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            if isinstance(item, str):
                value[index] = _redact_paths(item, replacements)
            elif isinstance(item, Finding):
                value[index] = replace(
                    item,
                    evidence=_redact_paths(item.evidence, replacements),
                    risk_point=_redact_paths(item.risk_point, replacements),
                )
            else:
                _redact_payload_paths(item, replacements)


def _redact_result_paths(
    result: ScanResult, target_dir: Path, work_dir: Path, spec: "_EndpointSpec"
) -> None:
    """Scrub server paths from fields a completed scan exposes publicly."""
    replacements = _scan_path_replacements(target_dir, work_dir, spec)
    result.skill_dir = _redact_paths(result.skill_dir, replacements)
    if result.error:
        result.error = _redact_paths(result.error, replacements)
    result.risks = [
        replace(
            finding,
            evidence=_redact_paths(finding.evidence, replacements),
            risk_point=_redact_paths(finding.risk_point, replacements),
        )
        for finding in result.risks
    ]
    for event in result.audit_log:
        _redact_payload_paths(event.payload, replacements)


def _serialize_finding(finding: Finding) -> dict:
    """Serialize the human-facing part of a finding.

    ``stage`` / ``refers_to`` / ``verdict`` are flow metadata.  They are
    exposed only in an opt-in ``internal`` layer for debugging; the public
    ``risks`` payload never carries them.  The audit log and SSE channel
    still forward whole findings as a diagnostic surface.
    """
    payload = {name: getattr(finding, name) for name in _PUBLIC_FINDING_FIELDS}
    if _EXPOSE_INTERNAL_FINDING_FIELDS:
        payload["internal"] = {
            "stage": finding.stage,
            "refers_to": list(finding.refers_to),
            "verdict": finding.verdict,
        }
    return payload


def _serialize_result(result: object) -> dict:
    """Convert a ``ScanResult`` dataclass to a JSON-serialisable dict.

    This manually handles nested dataclasses (Finding, AuditEvent) for
    clean JSON output.

    Args:
        result: A ``ScanResult`` instance.

    Returns:
        A plain dict suitable for FastAPI JSON serialisation.
    """
    if not isinstance(result, ScanResult):
        return {"error": "invalid_result"}

    return {
        "skill_dir": result.skill_dir,
        "dir_hash": result.dir_hash,
        "target_kind": result.target_kind,
        "risks": [_serialize_finding(f) for f in result.risks],
        "overall_risk_level": result.overall_risk_level,
        "overall_confidence": result.overall_confidence,
        "audit_log": [asdict(e) for e in result.audit_log],
        "stage_durations": result.stage_durations,
        "flow_used": result.flow_used,
        "stage_backends": result.stage_backends,
        "declaration_doc": result.declaration_doc,
        "status": result.status,
        "error": result.error,
    }

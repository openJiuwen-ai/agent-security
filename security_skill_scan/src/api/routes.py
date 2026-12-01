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

Both endpoints accept a multipart body: a ZIP archive in ``file`` and an
optional ``user_flow`` form field.  They return ``202`` immediately.

Spec §8.3 — Error responses:
- 400 ``invalid_archive`` — upload is empty, not a ZIP, or unsafe
- 400 ``invalid_user_flow`` — user_flow escapes the bundled flow directory
- 404 ``scan_not_found`` — scan_id not found
- 500 ``internal`` — unexpected internal error

A flow that fails validation is only discovered once the background scan
runs, so it is reported through ``status="failed"`` and ``error`` on the
result rather than as a synchronous 422.
"""

from __future__ import annotations

import asyncio
import logging
import shutil
import tempfile
import uuid
import zipfile
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Annotated

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from sse_starlette.sse import EventSourceResponse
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
    DEFAULT_FLOW_PATH,
    PACKAGE_FLOW_PATH,
    scan_package,
    scan_skill,
)
from security_skill_scan.core.types import (
    TARGET_KIND_PACKAGE,
    TARGET_KIND_SKILL,
    AuditEvent,
    ScanResult,
)

if TYPE_CHECKING:
    from security_skill_scan.api.registry import ScanRegistry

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
        flow_used: Stem of the bundled flow, reported when no ``user_flow``
            overrides it.
        default_flow: Path to the bundled flow YAML for this kind.
        scan: The orchestrator entry point for this kind.
    """

    target_kind: str
    flow_used: str
    default_flow: Path
    scan: _SkillScanner


_SKILL_ENDPOINT = _EndpointSpec(
    target_kind=TARGET_KIND_SKILL,
    flow_used=DEFAULT_FLOW_PATH.stem,
    default_flow=DEFAULT_FLOW_PATH,
    scan=scan_skill,
)

_PACKAGE_ENDPOINT = _EndpointSpec(
    target_kind=TARGET_KIND_PACKAGE,
    flow_used=PACKAGE_FLOW_PATH.stem,
    default_flow=PACKAGE_FLOW_PATH,
    scan=scan_package,
)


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
    user_flow: Annotated[str | None, Form()] = None,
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
        user_flow: Optional path to a YAML flow inside the bundled flow dir.

    Returns:
        A dict with ``scan_id``, ``target_kind`` and ``flow_used``.

    Raises:
        HTTPException(400): If the upload or user flow is invalid.
    """
    return await _launch_scan(file, user_flow, request, _SKILL_ENDPOINT)


@router.post("/package-scans", status_code=202)
async def create_package_scan(
    request: Request,
    file: Annotated[UploadFile, File()],
    user_flow: Annotated[str | None, Form()] = None,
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
        user_flow: Optional path to a YAML flow inside the bundled flow dir.

    Returns:
        A dict with ``scan_id``, ``target_kind`` and ``flow_used``.

    Raises:
        HTTPException(400): If the upload or user flow is invalid.
    """
    return await _launch_scan(file, user_flow, request, _PACKAGE_ENDPOINT)


def _validate_user_flow(user_flow: str | None) -> str | None:
    """Restrict *user_flow* to a YAML file inside the bundled flow directory."""
    if not user_flow:
        return None
    flow_root = DEFAULT_FLOW_PATH.parent.resolve()
    candidate = Path(user_flow)
    resolved = candidate.resolve() if candidate.is_absolute() else (flow_root / candidate).resolve()
    if not resolved.is_relative_to(flow_root) or not resolved.is_file():
        raise HTTPException(
            status_code=400,
            detail={
                "error": "invalid_user_flow",
                "details": "user_flow must name a YAML file in the bundled flow directory",
            },
        )
    return str(resolved)


async def _launch_scan(
    file: UploadFile,
    user_flow: str | None,
    request: Request,
    spec: _EndpointSpec,
) -> dict[str, str]:
    """Save the upload, register the scan, and run it in the background."""
    user_flow = _validate_user_flow(user_flow)
    scan_id = str(uuid.uuid4())
    work_dir = Path(tempfile.mkdtemp(prefix=f"skillscan-upload-{scan_id}-"))
    archive_path = work_dir / "input.zip"

    semaphore: asyncio.Semaphore = request.app.state.upload_semaphore
    defer_cleanup = False
    try:
        # Gate saving and expanding too: otherwise unbounded concurrent
        # uploads can fill the disk before the scan semaphore is ever taken.
        async with semaphore:
            await save_upload(file, archive_path)
            if not zipfile.is_zipfile(archive_path):
                raise ArchiveError("uploaded file is not a ZIP archive")
            extracted_dir = work_dir / "target"
            extract_future = asyncio.ensure_future(
                asyncio.to_thread(extract_archive, archive_path, extracted_dir)
            )
            try:
                await asyncio.shield(extract_future)
            except asyncio.CancelledError:
                # The worker thread cannot be interrupted.  Deleting the tree
                # now races with its mkdir calls and can resurrect it, so wait
                # until the thread has actually stopped.
                defer_cleanup = True
                extract_future.add_done_callback(
                    partial(_rmtree_when_done, path=work_dir)
                )
                raise
            target_dir, declaration_doc = resolve_scan_target(
                extracted_dir, spec.target_kind
            )
    except ArchiveError as exc:
        if not defer_cleanup:
            _schedule_rmtree(work_dir)
        raise HTTPException(
            status_code=400,
            detail={"error": "invalid_archive", "details": str(exc)},
        ) from exc
    except BaseException:
        # Also cleans up when the request is cancelled mid-upload.
        if not defer_cleanup:
            _schedule_rmtree(work_dir)
        raise

    registry: ScanRegistry = request.app.state.scan_registry

    # Create entry with SSE bridge for real-time streaming
    sse_bridge = SSEBridge()
    entry = ScanEntry(scan_id=scan_id, sse_bridge=sse_bridge, work_dir=work_dir)
    try:
        await registry.register(entry)
    except BaseException:
        _schedule_rmtree(work_dir)
        raise

    # Launch scan in background.  The task removes work_dir in its ``finally``
    # when it ran at all; ``_release_work_dir`` covers a task cancelled before
    # its first step and keeps the exception from going unretrieved.
    try:
        entry.task = asyncio.ensure_future(
            _run_scan_task(
                work_dir=work_dir,
                target_dir=target_dir,
                user_flow=user_flow,
                scan_id=scan_id,
                registry=registry,
                sse_bridge=sse_bridge,
                spec=spec,
                semaphore=request.app.state.scan_semaphore,
                declaration_doc=declaration_doc,
            )
        )
        entry.task.add_done_callback(partial(_release_work_dir, work_dir=work_dir))
    except Exception:
        await registry.unregister(scan_id)
        _schedule_rmtree(work_dir)
        raise

    return {
        "scan_id": scan_id,
        "target_kind": spec.target_kind,
        "flow_used": user_flow or spec.flow_used,
    }


_BACKGROUND_TASKS: set["asyncio.Task[None]"] = set()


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


def _rmtree_when_done(future: "asyncio.Future[None]", path: Path) -> None:
    """Delete *path* once the extraction thread that writes into it stopped."""
    try:
        future.exception()
    except BaseException:
        pass
    _schedule_rmtree(path)


def _release_work_dir(task: "asyncio.Task[None]", work_dir: Path) -> None:
    try:
        error = task.exception()
    except asyncio.CancelledError:
        error = None
    if error is not None:
        logger.error("scan task failed: %s", error, exc_info=error)
    _schedule_rmtree(work_dir)


async def _run_scan_task(
    *,
    work_dir: Path,
    target_dir: Path,
    user_flow: str | None,
    scan_id: str,
    registry: ScanRegistry,
    sse_bridge: SSEBridge,
    spec: _EndpointSpec,
    semaphore: asyncio.Semaphore,
    declaration_doc: str | None = None,
) -> None:
    """Run the scan on the extracted target and store the result in the registry.

    Events are appended to the entry's events list in real-time so that
    SSE clients connecting mid-scan see past events immediately.

    The scanner entry point comes from *spec*, which the endpoint fixed; the
    directory is never probed to guess the kind.

    Args:
        work_dir: Temporary directory owned by this task.
        target_dir: Extracted directory the scanner should read.
        user_flow: Optional path to a user flow YAML.
        scan_id: UUID identifying the scan.
        registry: The scan registry to store the result in.
        sse_bridge: The SSE bridge for real-time event streaming.
        spec: The endpoint declaration (kind + flow + scanner).
        semaphore: Caps how many scans run at once in this process.
        declaration_doc: Declaration path relative to *target_dir*, when the
            upload laid the target out differently from the scanner default.
    """
    # Collect events in the entry for later retrieval.
    # The collector appends to entry.events in real-time (the entry
    # reference is stable and list.append is safe in asyncio since
    # cooperative multitasking means no concurrent modification).
    entry = await registry.get(scan_id)

    def live_collector(event: AuditEvent) -> None:
        """Append event to the entry's events list in real-time."""
        try:
            if entry is not None:
                entry.events.append(event)
        except Exception:
            logger.debug("audit collector failed", exc_info=True)

    # Build subscribers: SSE bridge for real-time streaming + collector
    # for storing in the entry
    subs: list = [sse_bridge, SyncCallback(live_collector)]

    try:
        async with semaphore:
            result = await spec.scan(
                str(target_dir),
                user_flow=user_flow,
                scan_id=scan_id,
                subscribers=subs,
                declaration_doc=declaration_doc,
            )
        await registry.set_result(scan_id, result)
    except asyncio.CancelledError:
        # DELETE /scans/{scan_id} cancels this task.  Do not turn a client
        # cancellation into a "failed" result: the client is gone and the
        # entry is unregistered right after.
        if entry is not None:
            entry.done = True
        raise
    except Exception as exc:
        # Store a failed result so clients can see why.  Without the explicit
        # status a failed scan looks exactly like a clean scan with no
        # findings - a silent false negative for a security check.
        error_result = ScanResult(
            skill_dir=str(target_dir),
            dir_hash="",
            risks=[],
            overall_risk_level="none",
            overall_confidence=0.0,
            audit_log=list(entry.events if entry else []),
            stage_durations={},
            flow_used=user_flow or spec.flow_used,
            target_kind=spec.target_kind,
            status="failed",
            error=f"{type(exc).__name__}: {exc}",
        )
        await registry.set_result(scan_id, error_result)
        # Re-raise so it's visible in server logs
        raise
    finally:
        # Deletion can touch ~1GB of extracted files; keep it off the loop.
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
        "risks": [asdict(f) for f in result.risks],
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

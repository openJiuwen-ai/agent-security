"""SSE (Server-Sent Events) handler for real-time audit streaming.

Spec §8.2 — ``GET /scans/{scan_id}/audit/stream`` returns a
``text/event-stream`` that pushes ``AuditEvent`` instances as they
are emitted by the scan orchestrator.

The bridge uses ``sse_starlette.EventSourceResponse`` and the
``SSEBridge`` subscriber from the audit subsystem.
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import asdict
from typing import TYPE_CHECKING, AsyncGenerator

if TYPE_CHECKING:
    from starlette.requests import Request

    from security_skill_scan.api.registry import ScanRegistry
    from security_skill_scan.audit.subscribers import SSEBridge
    from security_skill_scan.core.types import AuditEvent

logger = logging.getLogger(__name__)


def _canonical_signature_value(value: object) -> object:
    """Return a JSON-compatible value with type-safe, stable mapping keys."""
    if isinstance(value, dict):
        return {
            f"{type(key).__name__}:{key!s}": _canonical_signature_value(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_canonical_signature_value(item) for item in value]
    return value


def _event_signature(event: object) -> str:
    """Return a stable identity for an audit event payload.

    The queue is subscribed before the past-events snapshot is taken, so it
    can replay events that the snapshot already contains.  The snapshot is
    not guaranteed to be a contiguous prefix of the emitter sequence (the
    collector and the SSE bridge can make progress at different rates), so a
    sequence watermark would drop live events that were never replayed.
    Compare the complete event instead: only exact snapshot entries are
    suppressed.
    """
    if isinstance(event, dict):
        data = event
    else:
        try:
            data = asdict(event)  # type: ignore[arg-type]
        except Exception:
            data = {
                "event_type": getattr(event, "event_type", "unknown"),
                "timestamp": str(getattr(event, "timestamp", "")),
                "error": "event serialization failed",
            }
    canonical = _canonical_signature_value(data)
    return json.dumps(canonical, sort_keys=True, default=str, separators=(",", ":"))


async def audit_stream_generator(
    bridge: SSEBridge | None,
    request: Request,
    past_events: list[AuditEvent] | None = None,
    *,
    scan_done: bool = False,
    queue: asyncio.Queue[dict] | None = None,
    sse_callback: object = None,
    registry: ScanRegistry | None = None,
    scan_id: str | None = None,
) -> AsyncGenerator[dict[str, str], None]:
    """Yield SSE-formatted audit events, past events first.

    Args:
        bridge: The ``SSEBridge`` subscriber (``None`` if not available).
        request: The Starlette ``Request`` (for disconnect detection).
        past_events: Events emitted before the SSE client connected.
        scan_done: Whether the scan has already completed.
        queue: A pre-subscribed queue receiving events from the bridge.
        sse_callback: The callback registered on the bridge (for cleanup).
        registry: Scan registry (for polling scan completion).
        scan_id: Scan ID (for polling the registry).

    Yields:
        Dicts with ``event`` and ``data`` keys for
        ``EventSourceResponse``.
    """
    # The queue is subscribed *before* the past-events snapshot is taken, so
    # it can replay events that the snapshot already contains.  Suppress only
    # exact snapshot entries: a sequence watermark drops live events whose
    # sequence was never included in the snapshot.
    try:
        snapshot_signatures: set[str] = set()
        snapshot_events: list[AuditEvent] = []
        for event in past_events or []:
            try:
                snapshot_signatures.add(_event_signature(event))
                snapshot_events.append(event)
            except Exception:
                logger.warning(
                    "sse_snapshot_signature_failed",
                    extra={"event_type": getattr(event, "event_type", "unknown")},
                    exc_info=True,
                )

        # Send past events that could be fingerprinted for deduplication.
        if snapshot_events:
            for event in snapshot_events:
                if await request.is_disconnected():
                    return
                yield {
                    "event": event.event_type,
                    "data": json.dumps(asdict(event), default=str),
                }

        if scan_done or queue is None:
            return

        # Stream events from the queue, then drain whatever is still queued
        # once the scan is reported done.
        drain_remaining = False
        while True:
            if drain_remaining:
                try:
                    payload = queue.get_nowait()
                except asyncio.QueueEmpty:
                    break
            else:
                try:
                    payload = await asyncio.wait_for(
                        queue.get(), timeout=0.5
                    )
                except asyncio.TimeoutError:
                    if await request.is_disconnected():
                        break
                    # Check if scan has completed
                    if registry is not None and scan_id is not None:
                        entry = await registry.get(scan_id)
                        if entry is None or entry.done:
                            # The queue may still hold the final events; keep
                            # consuming until it is empty instead of dropping
                            # them (scan_completed would be lost otherwise).
                            drain_remaining = True
                    continue

            if await request.is_disconnected():
                break

            try:
                signature = _event_signature(payload)
            except Exception:
                logger.warning(
                    "sse_queue_signature_failed",
                    extra={"event_type": payload.get("event_type", "unknown")},
                    exc_info=True,
                )
                signature = None
            if signature is not None and signature in snapshot_signatures:
                continue

            yield {
                "event": payload.get("event_type", "event"),  # type: ignore[union-attr]
                "data": json.dumps(payload, default=str),
            }
    finally:
        if sse_callback is not None and bridge is not None:
            try:
                bridge.unregister(sse_callback)  # type: ignore[arg-type]
            except (ValueError, LookupError):
                pass

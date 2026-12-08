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
from dataclasses import asdict
from typing import TYPE_CHECKING, AsyncGenerator

if TYPE_CHECKING:
    from starlette.requests import Request

    from security_skill_scan.api.registry import ScanRegistry
    from security_skill_scan.audit.subscribers import SSEBridge
    from security_skill_scan.core.types import AuditEvent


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
    # it can replay events that the snapshot already contains.  Events carry
    # a per-emitter sequence number, so a watermark drops exactly the replays
    # without conflating legitimate duplicates (e.g. two identical findings).
    snapshot_sequence = max(
        (
            getattr(event, "sequence", None)
            for event in (past_events or [])
            if isinstance(getattr(event, "sequence", None), int)
        ),
        default=None,
    )

    try:
        # Send past events
        if past_events:
            for event in past_events:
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

            sequence = payload.get("sequence")
            if (
                snapshot_sequence is not None
                and isinstance(sequence, int)
                and sequence <= snapshot_sequence
            ):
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

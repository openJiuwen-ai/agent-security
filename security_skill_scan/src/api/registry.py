"""In-memory scan registry.

Stores scan state (result, emitter, events, SSE bridge) for active and
completed scans.  Thread-safe via ``asyncio.Lock``.

Spec §8.2 — Scans are identified by a ``scan_id`` (UUID string).
The registry is the single source of truth for all in-progress and
completed scans within a process.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from security_skill_scan.audit.emitter import AuditEmitter
    from security_skill_scan.audit.subscribers import SSEBridge
    from security_skill_scan.core.types import AuditEvent, ScanResult


@dataclass
class ScanEntry:
    """State associated with a single scan."""

    scan_id: str
    result: ScanResult | None = None
    emitter: AuditEmitter | None = None
    events: list[AuditEvent] = field(default_factory=list)
    sse_bridge: SSEBridge | None = None
    done: bool = False
    task: asyncio.Task | None = None
    """Background task, kept so DELETE /scans/{id} can cancel it."""
    work_dir: Path | None = None
    """Temporary upload/extraction directory owned by the scan task."""
    completed_at: float | None = None
    """Monotonic completion time, used for lazy eviction."""


class ScanRegistry:
    """Thread-safe registry for active and completed scans.

    Usage::

        registry = ScanRegistry()
        entry = ScanEntry(scan_id="abc-123")
        await registry.register(entry)
        entry = await registry.get("abc-123")
        await registry.unregister("abc-123")
    """

    _MAX_COMPLETED = 128
    _COMPLETED_TTL_SECONDS = 3600.0

    def __init__(self) -> None:
        self._scans: dict[str, ScanEntry] = {}
        self._lock = asyncio.Lock()

    def _evict_locked(self) -> None:
        """Drop expired/completed entries; caller must hold the lock."""
        now = time.monotonic()
        for scan_id, entry in list(self._scans.items()):
            if (
                entry.done
                and entry.completed_at is not None
                and now - entry.completed_at > self._COMPLETED_TTL_SECONDS
            ):
                self._scans.pop(scan_id, None)
        completed = [
            (entry.completed_at or 0.0, scan_id)
            for scan_id, entry in self._scans.items()
            if entry.done
        ]
        for _, scan_id in sorted(completed)[: max(0, len(completed) - self._MAX_COMPLETED)]:
            self._scans.pop(scan_id, None)

    async def register(self, entry: ScanEntry) -> None:
        """Register a new scan entry.

        Args:
            entry: The ``ScanEntry`` to register.
        """
        async with self._lock:
            self._evict_locked()
            self._scans[entry.scan_id] = entry

    async def get(self, scan_id: str) -> ScanEntry | None:
        """Retrieve a scan entry by its *scan_id*.

        Args:
            scan_id: The scan UUID string.

        Returns:
            The ``ScanEntry``, or ``None`` if not found.
        """
        async with self._lock:
            self._evict_locked()
            return self._scans.get(scan_id)

    async def unregister(self, scan_id: str) -> None:
        """Remove a scan entry from the registry.

        Args:
            scan_id: The scan UUID string to remove.
        """
        async with self._lock:
            self._scans.pop(scan_id, None)

    async def set_result(self, scan_id: str, result: ScanResult) -> None:
        """Set the result for a completed scan.

        Args:
            scan_id: The scan UUID string.
            result: The ``ScanResult`` to store.
        """
        async with self._lock:
            entry = self._scans.get(scan_id)
            if entry:
                entry.result = result
                entry.done = True
                entry.completed_at = time.monotonic()
                self._evict_locked()

    async def append_events(
        self, scan_id: str, events: list[AuditEvent]
    ) -> None:
        """Append audit events to a scan entry.

        Args:
            scan_id: The scan UUID string.
            events: List of ``AuditEvent`` to append.
        """
        async with self._lock:
            entry = self._scans.get(scan_id)
            if entry:
                entry.events.extend(events)


# Module-level singleton for convenience
@lru_cache(maxsize=1)
def get_registry() -> ScanRegistry:
    """Return the process-wide ``ScanRegistry`` singleton."""
    return ScanRegistry()

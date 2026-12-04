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
    result: "ScanResult | None" = None
    emitter: "AuditEmitter | None" = None
    events: "list[AuditEvent]" = field(default_factory=list)
    sse_bridge: "SSEBridge | None" = None
    done: bool = False
    task: "asyncio.Task | None" = None
    """Background task, kept so DELETE /scans/{id} can cancel it."""
    work_dir: Path | None = None
    """Temporary upload/extraction directory owned by the scan task."""
    finished_at: float | None = None
    """``time.monotonic()`` when the entry became done, if it has."""


DEFAULT_TTL_SECONDS = 3600.0
"""Age after which a finished scan is dropped (one hour)."""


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
    _DEFAULT_TTL_SECONDS = DEFAULT_TTL_SECONDS

    def __init__(self, ttl_seconds: float | None = _DEFAULT_TTL_SECONDS) -> None:
        """Create a registry.

        Args:
            ttl_seconds: Retention window for finished entries.  Entries older
                than this are dropped on the next access (and by
                :meth:`purge_expired`); entries that never finish are kept,
                since the API has no overall scan deadline and cancelling a
                live scan is DELETE's job.  ``None`` disables age-based
                cleanup (the count cap still applies).  Defaults to one hour.
        """
        if ttl_seconds is not None and ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive when set")
        self._scans: dict[str, ScanEntry] = {}
        self._lock = asyncio.Lock()
        self.ttl_seconds = ttl_seconds

    def _purge_expired_locked(self) -> None:
        """Drop expired/overflowing entries (lock must be held)."""
        now = time.monotonic()
        if self.ttl_seconds is not None:
            cutoff = now - self.ttl_seconds
            expired = []
            for scan_id, entry in self._scans.items():
                if entry.finished_at is None or entry.finished_at > cutoff:
                    continue
                if entry.task is not None and not entry.task.done():
                    continue
                expired.append(scan_id)
            for scan_id in expired:
                del self._scans[scan_id]
        completed = [
            (entry.finished_at or 0.0, scan_id)
            for scan_id, entry in self._scans.items()
            if entry.done
        ]
        for _, scan_id in sorted(completed)[: max(0, len(completed) - self._MAX_COMPLETED)]:
            self._scans.pop(scan_id, None)

    async def purge_expired(self) -> int:
        """Drop finished entries past the TTL (and any count overflow).

        Returns:
            Number of entries removed.
        """
        async with self._lock:
            before = len(self._scans)
            self._purge_expired_locked()
            return before - len(self._scans)

    async def register(self, entry: ScanEntry) -> None:
        """Register a new scan entry.

        Args:
            entry: The ``ScanEntry`` to register.
        """
        async with self._lock:
            self._purge_expired_locked()
            self._scans[entry.scan_id] = entry

    async def get(self, scan_id: str) -> ScanEntry | None:
        """Retrieve a scan entry by its *scan_id*.

        Args:
            scan_id: The scan UUID string.

        Returns:
            The ``ScanEntry``, or ``None`` if not found.
        """
        async with self._lock:
            self._purge_expired_locked()
            return self._scans.get(scan_id)

    async def unregister(self, scan_id: str) -> None:
        """Remove a scan entry from the registry.

        Args:
            scan_id: The scan UUID string to remove.
        """
        async with self._lock:
            self._scans.pop(scan_id, None)

    def mark_finished(self, scan_id: str) -> None:
        """Timestamp *scan_id* as finished without touching its result.

        Used by the task done-callback: a task can end (cancellation, a
        ``BaseException``) without ever reaching :meth:`set_result`, and an
        entry with ``finished_at=None`` is never eligible for TTL cleanup.

        Synchronous by design: it runs inside a done-callback on the event
        loop thread, where the single ``finished_at`` assignment is atomic;
        it must not be called from another thread.

        Args:
            scan_id: UUID of the scan that just ended.
        """
        entry = self._scans.get(scan_id)
        if entry is not None and entry.finished_at is None:
            entry.finished_at = time.monotonic()

    async def set_result(self, scan_id: str, result: "ScanResult") -> None:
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
                entry.finished_at = time.monotonic()
                self._purge_expired_locked()

    async def append_events(
        self, scan_id: str, events: "list[AuditEvent]"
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
    """Return the process-wide ``ScanRegistry`` singleton.

    The REST app builds its own registry per app; this helper exists for
    callers that want a shared, process-wide one.
    """
    return ScanRegistry()

"""Audit event emitter with ContextVar-based scan context.

Provides:
- ``AuditEmitter``: central event bus that fans out to subscribers
- ``set_scan_context`` / ``reset_scan_context``: helpers to manage
  per-scan ``ContextVar`` state (scan_id, dir_hash)
"""

from __future__ import annotations

import logging
import threading
import time
from contextvars import ContextVar, Token
from typing import Sequence

from security_skill_scan.audit.events import AuditEvent, AuditEventType
from security_skill_scan.audit.subscribers import AuditSubscriber

logger = logging.getLogger(__name__)


# ─── §7.4 Scan ID / dir_hash context ─────────────────────────────────────

_current_scan_id: ContextVar[str | None] = ContextVar(
    "_current_scan_id", default=None
)
_current_dir_hash: ContextVar[str | None] = ContextVar(
    "_current_dir_hash", default=None
)

_UNKNOWN = "unknown"
_warned_missing_context = False


def _warn_missing_context(name: str) -> None:
    global _warned_missing_context  # noqa: PLW0603
    if not _warned_missing_context:
        _warned_missing_context = True
        logger.warning(
            "audit context %s missing (ContextVar not propagated to this "
            "thread); events will use 'unknown'",
            name,
        )


def _current_scan_id_fallback() -> str:
    """Return the current ``scan_id`` or ``"unknown"`` if not set."""
    val = _current_scan_id.get()
    if val is None:
        _warn_missing_context("scan_id")
        return _UNKNOWN
    return val


def _current_dir_hash_fallback() -> str:
    """Return the current ``dir_hash`` or ``"unknown"`` if not set."""
    val = _current_dir_hash.get()
    if val is None:
        _warn_missing_context("dir_hash")
        return _UNKNOWN
    return val


def set_scan_context(
    scan_id: str | None, dir_hash: str | None
) -> tuple[Token[str | None], Token[str | None]]:
    """Set ``scan_id`` and ``dir_hash`` on the current ``ContextVar``.

    Returns a tuple of ``Token`` s that can be passed to
    :func:`reset_scan_context` to restore previous values.
    """
    t1 = _current_scan_id.set(scan_id)
    t2 = _current_dir_hash.set(dir_hash)
    return (t1, t2)


def reset_scan_context(tokens: tuple[Token[str | None], Token[str | None]]) -> None:
    """Restore ``ContextVar`` state from *tokens* (returned by ``set_scan_context``)."""
    _current_scan_id.reset(tokens[0])
    _current_dir_hash.reset(tokens[1])


# ─── §7.3 AuditEmitter ───────────────────────────────────────────────────


class AuditEmitter:
    """Central audit event emitter.

    Subscribers registered at construction time receive every event
    via their ``on_event`` method.  A failing subscriber never blocks
    other subscribers — the exception is logged and processing continues.
    """

    def __init__(self, subscribers: Sequence[AuditSubscriber] | None = None) -> None:
        self._subscribers: list[AuditSubscriber] = list(subscribers) if subscribers else []
        self._history: list[AuditEvent] = []
        self._sequence = 0
        self._lock = threading.Lock()

    def emit(self, event_type: AuditEventType, *,
             stage: str | None = None,
             **payload: object) -> None:
        """Build and dispatch an ``AuditEvent``.

        The event is automatically populated with:
        - ``timestamp`` from ``time.time()``
        - ``scan_id`` from the current ``ContextVar`` (or ``"unknown"``)
        - ``skill_dir_hash`` from the current ``ContextVar`` (or ``"unknown"``)
        - ``stage_name`` taken from the ``stage=`` keyword argument if
          provided (and removed from the kwargs pool so it does not
          appear duplicated inside ``payload``).

        Any remaining keyword arguments are passed as ``payload``.
        """
        with self._lock:
            event = AuditEvent(
                timestamp=time.time(),
                event_type=event_type,
                scan_id=_current_scan_id_fallback(),
                skill_dir_hash=_current_dir_hash_fallback(),
                stage_name=stage,
                payload=payload,
                sequence=self._sequence,
            )
            self._sequence += 1
            self._history.append(event)

        for sub in self._subscribers:
            try:
                sub.on_event(event)
            except Exception as exc:
                logger.exception(
                    "audit_subscriber_error",
                    extra={
                        "subscriber": type(sub).__name__,
                        "error": str(exc),
                        "event_type": event_type,
                    },
                )

    def history(self) -> list[AuditEvent]:
        """Return a shallow copy of all events emitted so far."""
        return list(self._history)

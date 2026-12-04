"""Built-in audit event subscribers.

Provides:
- ``AuditSubscriber``: runtime-checkable Protocol for custom subscribers
- ``SyncCallback``: direct forwarding to a callable
- ``AsyncQueueSubscriber``: puts events into an ``asyncio.Queue`` (dropped when full)
- ``SSEBridge``: broadcasts events to registered SSE client callbacks
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import asdict
from typing import AsyncIterator, Callable, Protocol, runtime_checkable

from security_skill_scan.audit.events import AuditEvent


# ─── §7.1 Protocol ────────────────────────────────────────────────────────


@runtime_checkable
class AuditSubscriber(Protocol):
    """Protocol for any audit event subscriber.

    Implementations **must** provide ``on_event(event: AuditEvent) -> None``.
    The method should return quickly: throw work into a queue or delegate
    to a thread.  Exceptions raised by ``on_event`` are caught by
    ``AuditEmitter`` and logged — they never block other subscribers.
    """

    def on_event(self, event: AuditEvent) -> None:
        """Handle a single audit event synchronously."""
        ...


# ─── §7.2 Built-in subscribers ───────────────────────────────────────────


class SyncCallback:
    """Wraps a plain callable as an ``AuditSubscriber``.

    Usage::

        events: list[AuditEvent] = []
        sub = SyncCallback(events.append)
    """

    def __init__(self, callback: Callable[[AuditEvent], None]) -> None:
        self.callback = callback

    def on_event(self, event: AuditEvent) -> None:
        """Forward *event* to the wrapped callable."""
        self.callback(event)


class AsyncQueueSubscriber:
    """Pushes events into an ``asyncio.Queue`` for async consumption.

    If the queue is full the event is **silently dropped** — callers
    should back-pressure appropriately.

    Usage::

        sub = AsyncQueueSubscriber(maxsize=1000)
        # ... after scan ...
        async for event in sub.stream():
            process(event)
    """

    def __init__(self, maxsize: int = 1000) -> None:
        self.queue: asyncio.Queue[AuditEvent] = asyncio.Queue(maxsize=maxsize)
        self._loop: asyncio.AbstractEventLoop | None = None

    def _put(self, event: AuditEvent) -> None:
        try:
            self.queue.put_nowait(event)
        except asyncio.QueueFull:
            pass

    def on_event(self, event: AuditEvent) -> None:
        """Put *event* into the queue (non-blocking); drop on overflow.

        Sync stages emit from worker threads, where ``put_nowait`` on a
        queue owned by the event loop does not wake the loop's waiters.
        ``call_soon_threadsafe`` schedules the put on the loop thread.
        """
        loop = self._loop
        if loop is not None:
            try:
                running = asyncio.get_running_loop()
            except RuntimeError:
                running = None
            if running is not loop and loop.is_running():
                try:
                    loop.call_soon_threadsafe(self._put, event)
                except RuntimeError:
                    pass
                return
        self._put(event)

    async def stream(self) -> AsyncIterator[AuditEvent]:
        """Async generator yielding events as they arrive (blocking get)."""
        self._loop = asyncio.get_running_loop()
        while True:
            yield await self.queue.get()


logger = logging.getLogger(__name__)


def _invoke_safely(callback: Callable[[dict], None], payload: dict) -> None:
    """Call *callback* and swallow its exceptions (other clients are unaffected)."""
    try:
        callback(payload)
    except Exception:
        logger.debug("audit subscriber callback failed", exc_info=True)


class SSEBridge:
    """Bridges audit events to RESTful SSE (Server-Sent Events) clients.

    Maintains a list of callbacks (one per connected SSE client).  Each
    callback receives the event serialised as a ``dict`` (via
    ``dataclasses.asdict``).

    A failing callback is silently skipped — other clients are unaffected.
    """

    def __init__(self) -> None:
        # Each entry remembers the loop that registered the callback so a
        # callback can be invoked on that loop even when ``on_event`` runs
        # on a worker thread (sync stages).
        self._subscribers: list[
            tuple[Callable[[dict], None], asyncio.AbstractEventLoop | None]
        ] = []

    def on_event(self, event: AuditEvent) -> None:
        """Broadcast *event* (as dict) to all registered SSE callbacks."""
        try:
            payload = asdict(event)
        except Exception:
            logger.warning(
                "failed to serialize audit event for SSE; sending fallback",
                exc_info=True,
            )
            payload = {
                "event_type": getattr(event, "event_type", "unknown"),
                "timestamp": str(getattr(event, "timestamp", "")),
                "error": "event serialization failed",
            }
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        for cb, loop in list(self._subscribers):
            if loop is not None and loop is not running and loop.is_running():
                try:
                    loop.call_soon_threadsafe(_invoke_safely, cb, payload)
                except RuntimeError:
                    pass
                continue
            _invoke_safely(cb, payload)

    def register(self, callback: Callable[[dict], None]) -> None:
        """Register a new SSE client callback.

        The *callback* receives ``dict`` representations of every
        subsequent event.
        """
        try:
            loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        self._subscribers.append((callback, loop))

    def unregister(self, callback: Callable[[dict], None]) -> None:
        """Remove a previously registered SSE callback."""
        for idx, (cb, _loop) in enumerate(self._subscribers):
            if cb is callback or cb == callback:
                del self._subscribers[idx]
                return

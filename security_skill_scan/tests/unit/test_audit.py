"""Comprehensive tests for the audit subsystem.

Covers:
- ``events`` module re-exports
- ``SyncCallback`` forwards correctly
- ``AsyncQueueSubscriber`` enqueue + stream
- ``SSEBridge`` register/unregister/broadcast
- ``AuditEmitter`` emit, history, subscriber isolation
- ContextVar scan_id/dir_hash propagation and isolation
- ``audit.__init__`` public API
"""

from __future__ import annotations

import asyncio
import threading
from dataclasses import asdict

import pytest
import security_skill_scan.audit as audit_pkg
from security_skill_scan.audit import (
    AuditEvent,
    AuditEventType,
)
from security_skill_scan.audit.emitter import (
    AuditEmitter,
    reset_scan_context,
    set_scan_context,
)
from security_skill_scan.audit.subscribers import (
    AsyncQueueSubscriber,
    AuditSubscriber,
    SSEBridge,
    SyncCallback,
)

# ─── Fixtures ─────────────────────────────────────────────────────────────


@pytest.fixture
def sample_event() -> AuditEvent:
    return AuditEvent(
        timestamp=1000.0,
        event_type="scan_started",
        scan_id="test-scan-1",
        skill_dir_hash="abc123",
        payload={"skill_dir": "/tmp/test"},
    )


@pytest.fixture
def emitter() -> AuditEmitter:
    return AuditEmitter()


# ─── §7.1 AuditSubscriber protocol ────────────────────────────────────────


class TestAuditSubscriberProtocol:
    """Verify that the Protocol is runtime-checkable."""

    @staticmethod
    def test_protocol_is_runtime_checkable() -> None:
        assert hasattr(AuditSubscriber, "__instancecheck__")

    @staticmethod
    def test_sync_callback_is_subscriber() -> None:
        sub = SyncCallback(lambda e: None)
        assert isinstance(sub, AuditSubscriber)

    @staticmethod
    def test_async_queue_subscriber_is_subscriber() -> None:
        sub = AsyncQueueSubscriber()
        assert isinstance(sub, AuditSubscriber)

    @staticmethod
    def test_ss_bridge_is_subscriber() -> None:
        """SSEBridge conforms to AuditSubscriber (on_event takes AuditEvent)."""
        bridge = SSEBridge()
        assert isinstance(bridge, AuditSubscriber)

    @staticmethod
    def test_plain_object_is_not_subscriber() -> None:
        assert not isinstance(42, AuditSubscriber)
        assert not isinstance("string", AuditSubscriber)


# ─── §7.2 SyncCallback ────────────────────────────────────────────────────


class TestSyncCallback:
    @staticmethod
    def test_forwards_event(sample_event: AuditEvent) -> None:
        collected: list[AuditEvent] = []
        sub = SyncCallback(collected.append)
        sub.on_event(sample_event)
        assert collected == [sample_event]

    @staticmethod
    def test_multiple_events() -> None:
        collected: list[AuditEvent] = []
        sub = SyncCallback(collected.append)
        e1 = AuditEvent(timestamp=1.0, event_type="scan_started", scan_id="s1", skill_dir_hash="h1")
        e2 = AuditEvent(timestamp=2.0, event_type="scan_completed", scan_id="s1", skill_dir_hash="h1")
        sub.on_event(e1)
        sub.on_event(e2)
        assert collected == [e1, e2]

    @staticmethod
    def test_wraps_lambda() -> None:
        results: list[str] = []
        sub = SyncCallback(lambda e: results.append(e.event_type))
        sub.on_event(AuditEvent(timestamp=0.0, event_type="scan_started", scan_id="s", skill_dir_hash="h"))
        assert results == ["scan_started"]


# ─── §7.2 AsyncQueueSubscriber ────────────────────────────────────────────


class TestAsyncQueueSubscriber:
    async def test_on_event_puts_into_queue(self, sample_event: AuditEvent) -> None:
        sub = AsyncQueueSubscriber(maxsize=10)
        sub.on_event(sample_event)
        retrieved = await sub.queue.get()
        assert retrieved == sample_event

    async def test_on_event_drops_when_full(self, sample_event: AuditEvent) -> None:
        sub = AsyncQueueSubscriber(maxsize=1)
        sub.on_event(sample_event)
        # Queue is now full; second event should be dropped silently
        second = AuditEvent(
            timestamp=2000.0,
            event_type="scan_completed",
            scan_id="test-scan-1",
            skill_dir_hash="abc123",
        )
        sub.on_event(second)  # should not raise
        # Only the first event is in the queue
        retrieved = await sub.queue.get()
        assert retrieved == sample_event
        # Queue should be empty now (second was dropped)
        assert sub.queue.empty()

    async def test_stream_yields_events_in_order(self) -> None:
        sub = AsyncQueueSubscriber(maxsize=10)
        e1 = AuditEvent(timestamp=1.0, event_type="scan_started", scan_id="s1", skill_dir_hash="h1")
        e2 = AuditEvent(timestamp=2.0, event_type="scan_completed", scan_id="s1", skill_dir_hash="h1")

        sub.on_event(e1)
        sub.on_event(e2)

        # Consume both events via stream (with timeout)
        collected: list[AuditEvent] = []
        async for event in sub.stream():
            collected.append(event)
            if len(collected) == 2:
                break

        assert collected == [e1, e2]

    async def test_stream_blocks_until_event_available(self) -> None:
        """stream() should block until an event is put into the queue."""
        sub = AsyncQueueSubscriber(maxsize=10)
        e1 = AuditEvent(timestamp=1.0, event_type="scan_started", scan_id="s1", skill_dir_hash="h1")

        # Schedule event delivery in background
        async def deliver() -> None:
            await asyncio.sleep(0.05)
            sub.on_event(e1)

        async with asyncio.TaskGroup() as tg:
            tg.create_task(deliver())
            async for event in sub.stream():
                assert event == e1
                break


# ─── §7.2 SSEBridge ────────────────────────────────────────────────────────


class TestSSEBridge:
    @staticmethod
    def test_register_and_broadcast(sample_event: AuditEvent) -> None:
        bridge = SSEBridge()
        received: list[dict] = []

        bridge.register(received.append)
        bridge.on_event(sample_event)

        expected = asdict(sample_event)
        assert received == [expected]

    @staticmethod
    def test_multiple_subscribers(sample_event: AuditEvent) -> None:
        bridge = SSEBridge()
        r1: list[dict] = []
        r2: list[dict] = []

        bridge.register(r1.append)
        bridge.register(r2.append)
        bridge.on_event(sample_event)

        expected = asdict(sample_event)
        assert r1 == [expected]
        assert r2 == [expected]

    @staticmethod
    def test_failing_subscriber_does_not_block_others(sample_event: AuditEvent) -> None:
        bridge = SSEBridge()
        good: list[dict] = []

        def failing(_: dict) -> None:
            msg = "SSE send failure"
            raise RuntimeError(msg)

        bridge.register(failing)
        bridge.register(good.append)

        # Should not raise
        bridge.on_event(sample_event)

        expected = asdict(sample_event)
        assert good == [expected]

    @staticmethod
    def test_serialization_failure_sends_fallback() -> None:
        """A non-copyable payload must not crash or drop the SSE event."""
        bridge = SSEBridge()
        received: list[dict] = []
        bridge.register(received.append)

        event = AuditEvent(
            timestamp=123.5,
            event_type="stage_started",
            scan_id="scan-1",
            skill_dir_hash="hash-1",
            payload={"lock": threading.Lock()},
        )

        bridge.on_event(event)

        assert len(received) == 1
        assert received[0]["error"] == "event serialization failed"
        assert received[0]["event_type"] == "stage_started"
        assert received[0]["timestamp"] == "123.5"

    @staticmethod
    def test_unregister_removes_callback(sample_event: AuditEvent) -> None:
        bridge = SSEBridge()
        received: list[dict] = []

        cb = received.append
        bridge.register(cb)
        bridge.unregister(cb)
        bridge.on_event(sample_event)

        assert received == []

    @staticmethod
    def test_unregister_missing_is_silent() -> None:
        bridge = SSEBridge()
        # Should not raise
        bridge.unregister(lambda _: None)


# ─── §7.3 AuditEmitter ────────────────────────────────────────────────────


class TestAuditEmitter:
    @staticmethod
    def test_emit_adds_to_history(emitter: AuditEmitter) -> None:
        emitter.emit("scan_started", skill_dir="/tmp/test")
        assert len(emitter.history()) == 1

        emitter.emit("scan_completed", overall_risk_level="low")
        assert len(emitter.history()) == 2

    @staticmethod
    def test_history_returns_shallow_copy(emitter: AuditEmitter) -> None:
        emitter.emit("scan_started")
        hist = emitter.history()
        hist.append(
            AuditEvent(
                timestamp=0.0,
                event_type="scan_completed",
                scan_id="",
                skill_dir_hash="",
            )
        )
        # Original should still have 1
        assert len(emitter.history()) == 1

    @staticmethod
    def test_emit_sets_timestamp(emitter: AuditEmitter) -> None:
        import time

        before = time.time()
        emitter.emit("scan_started")
        after = time.time()
        event = emitter.history()[0]
        assert before <= event.timestamp <= after

    @staticmethod
    def test_emit_passes_payload(emitter: AuditEmitter) -> None:
        emitter.emit("stage_started", stage="regex", level=0)
        event = emitter.history()[0]
        assert event.stage_name == "regex"
        assert event.payload == {"level": 0}

    @staticmethod
    def test_emit_forwards_to_sync_subscriber() -> None:
        collected: list[AuditEvent] = []
        sub = SyncCallback(collected.append)
        em = AuditEmitter(subscribers=[sub])
        em.emit("scan_started")
        assert len(collected) == 1
        assert collected[0].event_type == "scan_started"

    async def test_emit_forwards_to_async_subscriber(self) -> None:
        sub = AsyncQueueSubscriber(maxsize=10)
        em = AuditEmitter(subscribers=[sub])
        em.emit("scan_started")
        event = await sub.queue.get()
        assert event.event_type == "scan_started"

    @staticmethod
    def test_subscriber_isolation() -> None:
        """A failing subscriber should not block other subscribers."""
        collected: list[AuditEvent] = []

        class FailingSubscriber:
            @staticmethod
            def on_event(event: AuditEvent) -> None:
                msg = "oops"
                raise RuntimeError(msg)

        em = AuditEmitter(subscribers=[FailingSubscriber(), SyncCallback(collected.append)])
        # Should not raise
        em.emit("scan_started")

        assert len(collected) == 1

    @staticmethod
    def test_subscriber_isolation_multiple_failures() -> None:
        """Multiple failing subscribers should all be handled."""

        class Fail1:
            @staticmethod
            def on_event(event: AuditEvent) -> None:
                msg = "fail1"
                raise ValueError(msg)

        class Fail2:
            @staticmethod
            def on_event(event: AuditEvent) -> None:
                msg = "fail2"
                raise TypeError(msg)

        collected: list[AuditEvent] = []
        em = AuditEmitter(subscribers=[Fail1(), Fail2(), SyncCallback(collected.append)])
        em.emit("scan_started")
        assert len(collected) == 1

    @staticmethod
    def test_concurrent_emit_assigns_unique_sequences() -> None:
        """Concurrent emitters must not observe duplicate sequence numbers."""
        em = AuditEmitter()
        thread_count = 8
        events_per_thread = 200
        barrier = threading.Barrier(thread_count)

        def worker() -> None:
            barrier.wait()
            for _ in range(events_per_thread):
                em.emit("stage_progress")

        threads = [threading.Thread(target=worker) for _ in range(thread_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        events = em.history()
        assert len(events) == thread_count * events_per_thread
        assert sorted(event.sequence for event in events) == list(
            range(thread_count * events_per_thread)
        )

    @staticmethod
    def test_no_subscribers(emitter: AuditEmitter) -> None:
        """Emit should work with no subscribers."""
        emitter.emit("scan_started")
        assert len(emitter.history()) == 1

    @staticmethod
    def test_empty_subscribers_list() -> None:
        """Explicit empty list should work."""
        em = AuditEmitter(subscribers=[])
        em.emit("scan_started")
        assert len(em.history()) == 1

    @staticmethod
    def test_emitted_event_type(emitter: AuditEmitter) -> None:
        for et in [
            "scan_started",
            "scan_completed",
            "scan_failed",
            "stage_started",
            "stage_completed",
            "stage_failed",
            "stage_skipped",
            "finding_emitted",
            "audit_subscriber_error",
        ]:
            emitter.emit(et)  # type: ignore[arg-type]
            assert emitter.history()[-1].event_type == et


# ─── §7.4 ContextVar scan_id / dir_hash ──────────────────────────────────


class TestScanContext:
    """Verify ContextVar-based scan context isolation."""

    @staticmethod
    def test_default_is_unknown(emitter: AuditEmitter) -> None:
        emitter.emit("scan_started")
        event = emitter.history()[0]
        assert event.scan_id == "unknown"
        assert event.skill_dir_hash == "unknown"

    @staticmethod
    def test_set_scan_context_applies_to_emitter() -> None:
        token = set_scan_context("scan-42", "deadbeef")
        try:
            em = AuditEmitter()
            em.emit("scan_started")
            event = em.history()[0]
            assert event.scan_id == "scan-42"
            assert event.skill_dir_hash == "deadbeef"
        finally:
            reset_scan_context(token)

    @staticmethod
    def test_reset_scan_context_restores_previous() -> None:
        token1 = set_scan_context("scan-1", "hash-1")

        em1 = AuditEmitter()
        em1.emit("scan_started")
        assert em1.history()[0].scan_id == "scan-1"

        token2 = set_scan_context("scan-2", "hash-2")
        em2 = AuditEmitter()
        em2.emit("scan_started")
        assert em2.history()[0].scan_id == "scan-2"
        assert em2.history()[0].skill_dir_hash == "hash-2"

        reset_scan_context(token2)
        em3 = AuditEmitter()
        em3.emit("scan_started")
        assert em3.history()[0].scan_id == "scan-1"
        assert em3.history()[0].skill_dir_hash == "hash-1"

        reset_scan_context(token1)
        em4 = AuditEmitter()
        em4.emit("scan_started")
        assert em4.history()[0].scan_id == "unknown"

    @staticmethod
    def test_context_isolation_across_async_tasks() -> None:
        """Each asyncio.Task should have its own scan context."""

        async def scan(scan_id: str, dir_hash: str, results: list[str]) -> None:
            token = set_scan_context(scan_id, dir_hash)
            try:
                em = AuditEmitter()
                em.emit("scan_started")
                results.append(em.history()[0].scan_id)
            finally:
                reset_scan_context(token)

        async def run() -> None:
            results: list[str] = []
            async with asyncio.TaskGroup() as tg:
                tg.create_task(scan("s1", "h1", results))
                tg.create_task(scan("s2", "h2", results))
            assert sorted(results) == ["s1", "s2"]

        asyncio.run(run())

    async def test_to_thread_preserves_scan_context(self) -> None:
        """ContextVar values must survive ``asyncio.to_thread``."""
        received: list[AuditEvent] = []
        em = AuditEmitter([SyncCallback(received.append)])

        token = set_scan_context("scan-thread", "hash-thread")
        try:
            await asyncio.to_thread(em.emit, "stage_started")
        finally:
            reset_scan_context(token)

        assert len(received) == 1
        assert received[0].scan_id == "scan-thread"
        assert received[0].skill_dir_hash == "hash-thread"

    @staticmethod
    def test_set_scan_context_returns_token_tuple() -> None:
        token = set_scan_context("s1", "h1")
        assert isinstance(token, tuple)
        assert len(token) == 2
        reset_scan_context(token)

    @staticmethod
    def test_scan_context_with_none_values(emitter: AuditEmitter) -> None:
        """Setting None should result in 'unknown' in emitted events."""
        token = set_scan_context(None, None)
        try:
            emitter.emit("scan_started")
            event = emitter.history()[-1]
            assert event.scan_id == "unknown"
            assert event.skill_dir_hash == "unknown"
        finally:
            reset_scan_context(token)


# ─── audit.__init__ public API ────────────────────────────────────────────


class TestAuditInit:
    """Verify that ``audit.__init__`` re-exports the expected names."""

    @staticmethod
    def test_audit_imports_event_types() -> None:
        assert getattr(audit_pkg, "AuditEvent", None) is not None
        assert getattr(audit_pkg, "AuditEventType", None) is not None

    @staticmethod
    def test_audit_imports_subscribers() -> None:
        for name in (
            "AsyncQueueSubscriber",
            "AuditSubscriber",
            "SSEBridge",
            "SyncCallback",
        ):
            assert getattr(audit_pkg, name, None) is not None

    @staticmethod
    def test_audit_imports_emitter_and_context() -> None:
        for name in ("AuditEmitter", "reset_scan_context", "set_scan_context"):
            assert getattr(audit_pkg, name, None) is not None

    @staticmethod
    def test_audit_all_defined() -> None:
        import security_skill_scan.audit as audit_mod

        expected = {
            "AuditEvent",
            "AuditEventType",
            "AuditSubscriber",
            "SyncCallback",
            "AsyncQueueSubscriber",
            "SSEBridge",
            "AuditEmitter",
            "set_scan_context",
            "reset_scan_context",
        }
        assert set(getattr(audit_mod, "__all__")) == expected


# ─── Smoke test ───────────────────────────────────────────────────────────


class TestSmoke:
    """End-to-end smoke test demonstrating the full audit subsystem."""

    async def test_full_flow(self) -> None:
        """SyncCallback + AsyncQueueSubscriber + emitter together."""
        sync_events: list[AuditEvent] = []
        async_sub = AsyncQueueSubscriber(maxsize=100)
        sse_bridge = SSEBridge()
        sse_events: list[dict] = []
        sse_bridge.register(sse_events.append)

        token = set_scan_context("smoke-scan", "smoke-hash")
        try:
            em = AuditEmitter(subscribers=[
                SyncCallback(sync_events.append),
                async_sub,
                sse_bridge,
            ])

            em.emit("scan_started", skill_dir="/tmp/smoke")
            em.emit("stage_started", stage="regex", level=0)
            em.emit("finding_emitted", rule_id="regex.test", severity="low")
            em.emit("stage_completed", stage="regex", level=0, duration=0.5)
            em.emit("scan_completed", overall_risk_level="low")
        finally:
            reset_scan_context(token)

        # SyncCallback collected all events
        assert len(sync_events) == 5
        assert sync_events[0].event_type == "scan_started"
        assert sync_events[-1].event_type == "scan_completed"

        # All events have scan context
        for ev in sync_events:
            assert ev.scan_id == "smoke-scan"
            assert ev.skill_dir_hash == "smoke-hash"

        # History matches
        assert len(em.history()) == 5

        # AsyncQueueSubscriber has all events
        async_count = 0
        async for event in async_sub.stream():
            async_count += 1
            if async_count == 5:
                break
        assert async_count == 5

        # SSEBridge received all events
        assert len(sse_events) == 5
        assert sse_events[0]["event_type"] == "scan_started"

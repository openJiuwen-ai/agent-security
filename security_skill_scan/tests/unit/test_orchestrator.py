"""Comprehensive tests for the orchestrator and DAG execution engine.

Covers:
- ``scan_skill`` / ``scan_package`` full-flow smoke tests (real temp directories)
- ``_run_level`` with mixed sync/async stages (parallelism)
- ``_run_async_stage`` wrapper (audit events, durations)
- ``_run_sync_stage`` wrapper (audit events, durations via thread)
- ``_collect_upstream`` finding cache interaction
- ``_build_scan_result`` ScanResult assembly
- Stage failure isolation (DAG continues with empty findings)
- ContextVar ``_stage_outputs`` isolation
- Custom subscribers receive audit events
- ``entrypoints.py`` re-exports
- ``__init__`` public API
"""

from __future__ import annotations

import asyncio
import os
import time
import zipfile
from contextvars import ContextVar
from pathlib import Path
from typing import Any, ClassVar

import pytest

import security_skill_scan
import security_skill_scan.entrypoints as entrypoints_pkg
from security_skill_scan.audit.emitter import AuditEmitter
from security_skill_scan.audit.subscribers import AuditSubscriber, SyncCallback
from security_skill_scan.core.context import SkillContextBuilder
from security_skill_scan.core.errors import FlowValidationError
from security_skill_scan.core.flow import FlowConfig, FlowStageEntry
from security_skill_scan.core.orchestrator import (
    _build_scan_result,
    _collect_upstream,
    _create_default_registry,
    _run_async_stage,
    _run_level,
    _run_sync_stage,
    _stage_outputs,
    scan_package,
    scan_skill,
)
from security_skill_scan.core.stages import (
    AsyncStage,
    StageRegistry,
    StageType,
)
from security_skill_scan.core.types import AuditEvent, Finding, ScanResult, SkillContext


# ═══════════════════════════════════════════════════════════════════════════
#  Mock stages for testing
# ═══════════════════════════════════════════════════════════════════════════


class MockSyncStage:
    """A sync stage that produces a single fixed finding after a short delay."""

    name: ClassVar[str] = "mock_sync"

    @staticmethod
    def run(
        ctx: SkillContext | None,
        upstream: dict[str, list[Finding]],
        **params: Any,
    ) -> list[Finding]:
        """Return one finding."""
        time.sleep(0.005)
        return [
            Finding(
                rule_id="mock_sync.test",
                severity="low",
                confidence=0.5,
                stage="mock_sync",
            ),
        ]


class MockAsyncStage:
    """An async stage that produces a single fixed finding after a short delay."""

    name: ClassVar[str] = "mock_async"

    async def run(
        self,
        ctx: SkillContext | None,
        upstream: dict[str, list[Finding]],
        **params: Any,
    ) -> list[Finding]:
        """Return one finding."""
        await asyncio.sleep(0.005)
        return [
            Finding(
                rule_id="mock_async.test",
                severity="medium",
                confidence=0.7,
                stage="mock_async",
            ),
        ]


class FailingSyncStage:
    """A sync stage that always raises an exception."""

    name: ClassVar[str] = "failing_sync"

    @staticmethod
    def run(
        ctx: SkillContext | None,
        upstream: dict[str, list[Finding]],
        **params: Any,
    ) -> list[Finding]:
        """Raise a runtime error."""
        msg = "sync stage failure"
        raise RuntimeError(msg)


class FailingAsyncStage:
    """An async stage that always raises an exception."""

    name: ClassVar[str] = "failing_async"

    async def run(
        self,
        ctx: SkillContext | None,
        upstream: dict[str, list[Finding]],
        **params: Any,
    ) -> list[Finding]:
        """Raise a runtime error."""
        msg = "async stage failure"
        raise RuntimeError(msg)


class TimedSyncStage:
    """Sync stage that records start/end times for parallelism detection."""

    name: ClassVar[str] = "timed_sync"

    def __init__(self) -> None:
        self.start_time: float | None = None
        self.end_time: float | None = None

    def run(
        self,
        ctx: SkillContext | None,
        upstream: dict[str, list[Finding]],
        **params: Any,
    ) -> list[Finding]:
        """Sleep 50 ms and record timing."""
        self.start_time = time.monotonic()
        time.sleep(0.05)
        self.end_time = time.monotonic()
        return [
            Finding(
                rule_id="timed_sync.test",
                severity="low",
                confidence=0.5,
                stage="timed_sync",
            ),
        ]


class TimedAsyncStage:
    """Async stage that records start/end times for parallelism detection."""

    name: ClassVar[str] = "timed_async"

    def __init__(self) -> None:
        self.start_time: float | None = None
        self.end_time: float | None = None

    async def run(
        self,
        ctx: SkillContext | None,
        upstream: dict[str, list[Finding]],
        **params: Any,
    ) -> list[Finding]:
        """Sleep 50 ms and record timing."""
        self.start_time = time.monotonic()
        await asyncio.sleep(0.05)
        self.end_time = time.monotonic()
        return [
            Finding(
                rule_id="timed_async.test",
                severity="medium",
                confidence=0.7,
                stage="timed_async",
            ),
        ]


# ═══════════════════════════════════════════════════════════════════════════
#  Test helpers
# ═══════════════════════════════════════════════════════════════════════════


def _make_detached_registry() -> StageRegistry:
    """Return a registry with mock stages (no default stages)."""
    r = StageRegistry()
    r.register(MockSyncStage)
    r.register(MockAsyncStage)
    r.register(FailingSyncStage)
    r.register(FailingAsyncStage)
    return r


def _make_async_run(target: TimedAsyncStage):
    """Return a proper async ``run`` method that delegates to *target*.

    This is needed instead of a lambda because ``iscoroutinefunction``
    checks the function object itself, not the return value — lambdas
    are never coroutine functions.
    """
    async def _run(self, ctx, upstream, **kw):
        return await target.run(ctx, upstream, **kw)
    return _run


def _entry(
    name: str,
    stage_type: StageType = StageType.SYNC,
    depends_on: list[str] | None = None,
) -> FlowStageEntry:
    """Build a ``FlowStageEntry`` with minimal boilerplate."""
    return FlowStageEntry(
        name=name,
        type=stage_type,
        depends_on=depends_on or [],
    )


class _CustomSubscriber:
    """Collects events for testing."""

    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    def on_event(self, event: AuditEvent) -> None:
        self.events.append(event)


@pytest.fixture
def emitter() -> AuditEmitter:
    return AuditEmitter()


@pytest.fixture
def empty_ctx() -> None:
    return None


# ═══════════════════════════════════════════════════════════════════════════
#  _create_default_registry
# ═══════════════════════════════════════════════════════════════════════════


class TestDefaultRegistry:
    """Verify the default registry factory."""

    @staticmethod
    def test_creates_all_9_stages() -> None:
        registry = _create_default_registry()
        for name in (
            "regex_code",
            "regex_txt",
            "semgrep",
            "llm_discovery_code",
            "llm_discovery_text",
            "code_validate",
            "llm_tp4",
            "llm_validate",
            "summary",
        ):
            assert registry.has(name), f"Missing stage: {name}"

    @staticmethod
    def test_each_stage_is_instantiable() -> None:
        registry = _create_default_registry()
        for name in registry.default_stage_names:
            instance = registry.get(name)
            assert instance is not None
            assert instance.name == name


# ═══════════════════════════════════════════════════════════════════════════
#  _collect_upstream
# ═══════════════════════════════════════════════════════════════════════════


class TestCollectUpstream:
    """Verify upstream finding extraction from the per-scan cache."""

    @staticmethod
    def test_no_deps_returns_empty() -> None:
        entry = _entry("source")
        upstream = _collect_upstream(entry)
        assert upstream == {}

    @staticmethod
    def test_single_dep_returns_findings() -> None:
        token = _stage_outputs.set({"a": [Finding(rule_id="x", severity="low", confidence=0.5)]})
        try:
            entry = _entry("b", depends_on=["a"])
            upstream = _collect_upstream(entry)
            assert "a" in upstream
            assert len(upstream["a"]) == 1
            assert upstream["a"][0].rule_id == "x"
        finally:
            _stage_outputs.reset(token)

    @staticmethod
    def test_multiple_deps() -> None:
        token = _stage_outputs.set({
            "a": [Finding(rule_id="a1", severity="low", confidence=0.5)],
            "b": [Finding(rule_id="b1", severity="high", confidence=0.9)],
        })
        try:
            entry = _entry("c", depends_on=["a", "b"])
            upstream = _collect_upstream(entry)
            assert "a" in upstream
            assert "b" in upstream
            assert len(upstream["a"]) == 1
            assert len(upstream["b"]) == 1
        finally:
            _stage_outputs.reset(token)

    @staticmethod
    def test_missing_dep_returns_empty_list() -> None:
        # Dep is not in outputs yet
        token = _stage_outputs.set({})
        try:
            entry = _entry("x", depends_on=["nonexistent"])
            upstream = _collect_upstream(entry)
            assert upstream == {"nonexistent": []}
        finally:
            _stage_outputs.reset(token)

    @staticmethod
    def test_returns_copy_not_reference() -> None:
        findings = [Finding(rule_id="f1", severity="low", confidence=0.5)]
        token = _stage_outputs.set({"src": findings})
        try:
            entry = _entry("dst", depends_on=["src"])
            upstream = _collect_upstream(entry)
            # Modifying the returned list should not affect the cache
            upstream["src"].append(
                Finding(rule_id="f2", severity="high", confidence=0.9)
            )
            cached = _stage_outputs.get()
            assert len(cached["src"]) == 1
        finally:
            _stage_outputs.reset(token)


class TestStageBudget:
    """Verify the per-stage time budget."""

    async def test_a_hung_async_stage_is_abandoned(self) -> None:
        class HangingAsync:
            name = "hanging_async"

            async def run(self, ctx: Any, upstream: Any, **kw: Any) -> list[Finding]:
                await asyncio.sleep(30)
                return []

        registry = StageRegistry()
        registry.register(HangingAsync)
        sub = _CustomSubscriber()
        token = _stage_outputs.set({})
        start = time.monotonic()
        try:
            await _run_level(
                0,
                [_entry("hanging_async", StageType.ASYNC)],
                None,
                registry,
                AuditEmitter(subscribers=[sub]),
                {},
                {},
                None,
                0.05,
            )
            assert time.monotonic() - start < 5
            assert _stage_outputs.get()["hanging_async"] == []
        finally:
            _stage_outputs.reset(token)
        timed_out = [e for e in sub.events if e.event_type == "stage_timeout"]
        assert len(timed_out) == 1
        assert timed_out[0].stage_name == "hanging_async"
        assert not [e for e in sub.events if e.event_type == "stage_completed"]

    async def test_a_timed_out_sync_stage_waits_for_worker_before_return(self) -> None:
        class HangingSync:
            name = "hanging_sync"

            @staticmethod
            def run(ctx: Any, upstream: Any, **kw: Any) -> list[Finding]:
                time.sleep(0.5)
                return []

        registry = StageRegistry()
        registry.register(HangingSync)
        sub = _CustomSubscriber()
        token = _stage_outputs.set({})
        start = time.monotonic()
        try:
            await _run_level(
                0,
                [_entry("hanging_sync")],
                None,
                registry,
                AuditEmitter(subscribers=[sub]),
                {},
                {},
                None,
                0.05,
            )
            # The level must keep its slot until the uncancellable worker
            # exits, rather than returning while the thread is still running.
            assert time.monotonic() - start >= 0.4
            assert _stage_outputs.get()["hanging_sync"] == []
        finally:
            _stage_outputs.reset(token)
        assert [e for e in sub.events if e.event_type == "stage_timeout"]
        assert not [e for e in sub.events if e.event_type == "stage_completed"]

    async def test_no_budget_means_wait_forever(self) -> None:
        registry = _make_detached_registry()
        token = _stage_outputs.set({})
        try:
            await _run_level(
                0,
                [_entry("mock_sync")],
                None,
                registry,
                AuditEmitter(),
                {},
                {},
                None,
                None,
            )
            assert len(_stage_outputs.get()["mock_sync"]) == 1
        finally:
            _stage_outputs.reset(token)

    async def test_a_stage_timeout_error_is_not_a_budget_timeout(self) -> None:
        """A stage that raises TimeoutError itself must not look abandoned."""

        class RaisesTimeout:
            name = "raises_timeout"

            async def run(self, ctx: Any, upstream: Any, **kw: Any) -> list[Finding]:
                raise TimeoutError("upstream model timed out")

        registry = StageRegistry()
        registry.register(RaisesTimeout)
        sub = _CustomSubscriber()
        token = _stage_outputs.set({})
        try:
            await _run_level(
                0,
                [_entry("raises_timeout", StageType.ASYNC)],
                None,
                registry,
                AuditEmitter(subscribers=[sub]),
                {},
                {},
                None,
                5.0,
            )
            assert _stage_outputs.get()["raises_timeout"] == []
        finally:
            _stage_outputs.reset(token)
        assert not [e for e in sub.events if e.event_type == "stage_timeout"]
        failed = [e for e in sub.events if e.event_type == "stage_failed"]
        assert len(failed) == 1
        assert "upstream model timed out" in str(failed[0].payload["error"])

    async def test_cancelling_the_scan_cancels_the_stage_task(self) -> None:
        """DELETE /scans must reach the stage coroutine, not orphan it."""
        started = asyncio.Event()
        cancelled = asyncio.Event()

        class Blocking:
            name = "blocking"

            async def run(self, ctx: Any, upstream: Any, **kw: Any) -> list[Finding]:
                started.set()
                try:
                    await asyncio.sleep(30)
                except asyncio.CancelledError:
                    cancelled.set()
                    raise
                return []

        registry = StageRegistry()
        registry.register(Blocking)
        token = _stage_outputs.set({})
        try:
            level = asyncio.ensure_future(
                _run_level(
                    0,
                    [_entry("blocking", StageType.ASYNC)],
                    None,
                    registry,
                    AuditEmitter(),
                    {},
                    {},
                    None,
                    60.0,
                )
            )
            await asyncio.wait_for(started.wait(), 5)
            level.cancel()
            with pytest.raises(asyncio.CancelledError):
                await level
            assert cancelled.is_set()
        finally:
            _stage_outputs.reset(token)

    async def test_an_async_stage_that_swallows_cancellation_emits_nothing(self) -> None:
        """The abandoned flag, not cancellation alone, must stop late events."""

        class Swallows:
            name = "swallows"

            async def run(self, ctx: Any, upstream: Any, **kw: Any) -> list[Finding]:
                try:
                    await asyncio.sleep(30)
                except asyncio.CancelledError:
                    await asyncio.sleep(0.1)
                return [Finding(rule_id="late", severity="low", confidence=0.5)]

        registry = StageRegistry()
        registry.register(Swallows)
        sub = _CustomSubscriber()
        token = _stage_outputs.set({})
        try:
            await _run_level(
                0,
                [_entry("swallows", StageType.ASYNC)],
                None,
                registry,
                AuditEmitter(subscribers=[sub]),
                {},
                {},
                None,
                0.05,
            )
            await asyncio.sleep(0.3)
        finally:
            _stage_outputs.reset(token)
        assert [e for e in sub.events if e.event_type == "stage_timeout"]
        assert not [e for e in sub.events if e.event_type == "stage_completed"]
        assert not [e for e in sub.events if e.event_type == "finding_emitted"]

    async def test_cancelling_the_scan_silences_a_sync_stage(self) -> None:
        """A cancelled scan must not keep auditing from the worker thread."""
        started = asyncio.Event()

        class SlowSync:
            name = "slow_sync"

            @staticmethod
            def run(ctx: Any, upstream: Any, **kw: Any) -> list[Finding]:
                started.set()
                time.sleep(0.5)
                return [Finding(rule_id="late", severity="low", confidence=0.5)]

        registry = StageRegistry()
        registry.register(SlowSync)
        sub = _CustomSubscriber()
        token = _stage_outputs.set({})
        try:
            level = asyncio.ensure_future(
                _run_level(
                    0,
                    [_entry("slow_sync")],
                    None,
                    registry,
                    AuditEmitter(subscribers=[sub]),
                    {},
                    {},
                    None,
                    60.0,
                )
            )
            await asyncio.wait_for(started.wait(), 5)
            level.cancel()
            with pytest.raises(asyncio.CancelledError):
                await level
            await asyncio.sleep(0.8)
        finally:
            _stage_outputs.reset(token)
        assert not [e for e in sub.events if e.event_type == "stage_completed"]
        assert not [e for e in sub.events if e.event_type == "finding_emitted"]

    async def test_a_timed_out_stage_fails_the_whole_result(self, tmp_path: Path) -> None:
        """A partial scan must not look like a clean one."""
        (tmp_path / "SKILL.md").write_text("# demo\n", encoding="utf-8")
        result = await scan_skill(tmp_path, stage_timeout_seconds=0.001)
        assert result.status == "failed"
        assert result.error is not None
        assert result.error.startswith("stage_timeout: ")
        assert result.overall_risk_level == "none"
        event_types = [event.event_type for event in result.audit_log]
        assert "scan_failed" in event_types
        assert "scan_completed" not in event_types

    async def test_an_abandoned_sync_stage_emits_no_findings(self) -> None:
        class SlowFinding:
            name = "slow_finding"

            @staticmethod
            def run(ctx: Any, upstream: Any, **kw: Any) -> list[Finding]:
                time.sleep(1)
                return [Finding(rule_id="late", severity="low", confidence=0.5)]

        registry = StageRegistry()
        registry.register(SlowFinding)
        sub = _CustomSubscriber()
        token = _stage_outputs.set({})
        try:
            await _run_level(
                0,
                [_entry("slow_finding")],
                None,
                registry,
                AuditEmitter(subscribers=[sub]),
                {},
                {},
                None,
                0.05,
            )
        finally:
            _stage_outputs.reset(token)
            await asyncio.sleep(1.2)
        assert [e for e in sub.events if e.event_type == "stage_timeout"]
        assert not [e for e in sub.events if e.event_type == "finding_emitted"]


# ═══════════════════════════════════════════════════════════════════════════
#  _run_async_stage
# ═══════════════════════════════════════════════════════════════════════════


class TestRunAsyncStage:
    """Verify the async stage wrapper (audit events, timing)."""

    async def test_returns_findings(self, emitter: AuditEmitter) -> None:
        registry = _make_detached_registry()
        stage = registry.get("mock_async")
        entry = _entry("mock_async", StageType.ASYNC)

        findings = await _run_async_stage(0, entry, stage, None, emitter, {}, {})
        assert len(findings) == 1
        assert findings[0].rule_id == "mock_async.test"

    async def test_emits_stage_started_and_completed(
        self, emitter: AuditEmitter
    ) -> None:
        registry = _make_detached_registry()
        stage = registry.get("mock_async")
        entry = _entry("mock_async", StageType.ASYNC)

        await _run_async_stage(0, entry, stage, None, emitter, {}, {})

        events = emitter.history()
        event_types = [e.event_type for e in events]
        assert "stage_started" in event_types
        assert "stage_completed" in event_types

    async def test_emits_stage_completed_with_duration(
        self, emitter: AuditEmitter
    ) -> None:
        registry = _make_detached_registry()
        stage = registry.get("mock_async")
        entry = _entry("mock_async", StageType.ASYNC)
        durations: dict[str, float] = {}

        await _run_async_stage(0, entry, stage, None, emitter, durations, {})

        assert "mock_async" in durations
        assert durations["mock_async"] > 0

        # Find the stage_completed event and check duration field
        for event in emitter.history():
            if event.event_type == "stage_completed":
                assert "duration" in event.payload
                assert event.payload["duration"] == durations["mock_async"]

    async def test_emits_finding_emitted_for_each_finding(
        self, emitter: AuditEmitter
    ) -> None:
        registry = _make_detached_registry()
        stage = registry.get("mock_async")
        entry = _entry("mock_async", StageType.ASYNC)

        await _run_async_stage(0, entry, stage, None, emitter, {}, {})

        finding_events = [
            e for e in emitter.history() if e.event_type == "finding_emitted"
        ]
        assert len(finding_events) == 1  # one finding
        assert finding_events[0].payload["finding"].rule_id == "mock_async.test"


# ═══════════════════════════════════════════════════════════════════════════
#  _run_sync_stage
# ═══════════════════════════════════════════════════════════════════════════


class TestRunSyncStage:
    """Verify the sync stage wrapper (audit events, timing)."""

    @staticmethod
    def test_returns_findings(emitter: AuditEmitter) -> None:
        registry = _make_detached_registry()
        stage = registry.get("mock_sync")
        entry = _entry("mock_sync")

        findings = _run_sync_stage(0, entry, stage, None, emitter, {}, {})
        assert len(findings) == 1
        assert findings[0].rule_id == "mock_sync.test"

    @staticmethod
    def test_emits_stage_events(emitter: AuditEmitter) -> None:
        registry = _make_detached_registry()
        stage = registry.get("mock_sync")
        entry = _entry("mock_sync")

        _run_sync_stage(0, entry, stage, None, emitter, {}, {})

        events = emitter.history()
        event_types = [e.event_type for e in events]
        assert "stage_started" in event_types
        assert "stage_completed" in event_types

    @staticmethod
    def test_records_duration(emitter: AuditEmitter) -> None:
        registry = _make_detached_registry()
        stage = registry.get("mock_sync")
        entry = _entry("mock_sync")
        durations: dict[str, float] = {}

        _run_sync_stage(0, entry, stage, None, emitter, durations, {})

        assert "mock_sync" in durations
        assert durations["mock_sync"] > 0

    @staticmethod
    def test_emits_finding_events(emitter: AuditEmitter) -> None:
        registry = _make_detached_registry()
        stage = registry.get("mock_sync")
        entry = _entry("mock_sync")

        _run_sync_stage(0, entry, stage, None, emitter, {}, {})

        finding_events = [
            e for e in emitter.history() if e.event_type == "finding_emitted"
        ]
        assert len(finding_events) == 1


class TestStageWarningAudit:
    """When a stage appends to ctx.warnings, the orchestrator emits stage_warning events."""

    @staticmethod
    def _make_context_with_warnings() -> object:
        """Return a minimal SkillContext-like object with a warnings list."""
        return SkillContext(
            skill_path=Path("/tmp/test"),
            files=[],
            raw_files={},
            chunks={},
            chunks_by_ext={},
            dir_hash="test",
            config=None,
        )

    class WarningStage:
        """Sync stage that appends a warning to ctx."""
        name = "warning_stage"

        @staticmethod
        def run(ctx, upstream, **params):
            if ctx is not None and hasattr(ctx, "warnings"):
                ctx.warnings.append("test warning message")
            return []

    def test_sync_stage_warning_emitted(self, emitter: AuditEmitter) -> None:
        """_run_sync_stage emits stage_warning when ctx.warnings grows."""
        ctx = self._make_context_with_warnings()
        stage = self.WarningStage()
        entry = _entry("warning_stage")

        _run_sync_stage(0, entry, stage, ctx, emitter, {}, {})

        warning_events = [
            e for e in emitter.history() if e.event_type == "stage_warning"
        ]
        assert len(warning_events) == 1
        assert warning_events[0].stage_name == "warning_stage"
        assert warning_events[0].payload["warning"] == "test warning message"

    async def test_async_stage_warning_emitted(self, emitter: AuditEmitter) -> None:
        """_run_async_stage emits stage_warning when ctx.warnings grows."""
        ctx = self._make_context_with_warnings()

        class AsyncWarningStage:
            name = "async_warning_stage"

            async def run(self, ctx, upstream, **params):
                if ctx is not None and hasattr(ctx, "warnings"):
                    ctx.warnings.append("async warning")
                return []

        stage = AsyncWarningStage()
        entry = _entry("async_warning_stage", StageType.ASYNC)

        await _run_async_stage(0, entry, stage, ctx, emitter, {}, {})

        warning_events = [
            e for e in emitter.history() if e.event_type == "stage_warning"
        ]
        assert len(warning_events) == 1
        assert warning_events[0].stage_name == "async_warning_stage"
        assert warning_events[0].payload["warning"] == "async warning"

    async def test_no_warning_when_ctx_is_none(self, emitter: AuditEmitter) -> None:
        """No stage_warning events when ctx is None."""
        stage = self.WarningStage()
        entry = _entry("warning_stage")

        _run_sync_stage(0, entry, stage, None, emitter, {}, {})

        warning_events = [
            e for e in emitter.history() if e.event_type == "stage_warning"
        ]
        assert len(warning_events) == 0

    async def test_concurrent_stages_do_not_duplicate_warnings(
        self, emitter: AuditEmitter
    ) -> None:
        """Stages in one level run concurrently and share ``ctx.warnings``.

        A warning raised by one of them can be observed by another, so it must
        not be reported once per observer.
        """

        class WarnA:
            name: ClassVar[str] = "warn_a"

            @staticmethod
            def run(
                ctx: SkillContext | None,
                upstream: dict[str, list[Finding]],
                **params: Any,
            ) -> list[Finding]:
                if ctx is not None:
                    ctx.warnings.append("shared warning")
                return []

        class WarnB:
            name: ClassVar[str] = "warn_b"

            @staticmethod
            def run(
                ctx: SkillContext | None,
                upstream: dict[str, list[Finding]],
                **params: Any,
            ) -> list[Finding]:
                if ctx is not None:
                    ctx.warnings.append("other warning")
                return []

        ctx = self._make_context_with_warnings()
        registry = StageRegistry()
        registry.register(WarnA)
        registry.register(WarnB)
        level = [_entry("warn_a"), _entry("warn_b")]

        token = _stage_outputs.set({})
        try:
            await _run_level(0, level, ctx, registry, emitter, {}, {})
        finally:
            _stage_outputs.reset(token)

        warning_events = [
            e for e in emitter.history() if e.event_type == "stage_warning"
        ]
        texts = [e.payload["warning"] for e in warning_events]
        assert sorted(texts) == ["other warning", "shared warning"], texts
        assert len(texts) == len(set(texts)), texts


# ═══════════════════════════════════════════════════════════════════════════
#  _run_level — concurrency & failure isolation
# ═══════════════════════════════════════════════════════════════════════════


class TestRunLevel:
    """Verify level execution: concurrency, auditing, failure isolation."""

    async def test_runs_all_stages_in_level(self, emitter: AuditEmitter) -> None:
        registry = _make_detached_registry()
        level = [
            _entry("mock_sync"),
            _entry("mock_async", StageType.ASYNC),
        ]
        token = _stage_outputs.set({})
        try:
            await _run_level(0, level, None, registry, emitter, {}, {})
            outputs = _stage_outputs.get()
            assert "mock_sync" in outputs
            assert "mock_async" in outputs
            assert len(outputs["mock_sync"]) == 1
            assert len(outputs["mock_async"]) == 1
        finally:
            _stage_outputs.reset(token)

    async def test_sync_stages_run_in_parallel(self, emitter: AuditEmitter) -> None:
        """Two sync stages in the same level should overlap in time."""
        registry = StageRegistry()
        s1 = TimedSyncStage()
        s2 = TimedSyncStage()
        # Register TimedSyncStage under two names
        s1_cls = type("TimedSync1", (), {
            "name": "timed_sync_1",
            "run": lambda self, ctx, upstream, **kw: s1.run(ctx, upstream, **kw),
        })
        s2_cls = type("TimedSync2", (), {
            "name": "timed_sync_2",
            "run": lambda self, ctx, upstream, **kw: s2.run(ctx, upstream, **kw),
        })
        registry.register(s1_cls)  # type: ignore[arg-type]
        registry.register(s2_cls)  # type: ignore[arg-type]

        level = [
            _entry("timed_sync_1"),
            _entry("timed_sync_2"),
        ]
        token = _stage_outputs.set({})
        try:
            await _run_level(0, level, None, registry, emitter, {}, {})
        finally:
            _stage_outputs.reset(token)

        # Both should have started before either finished (parallelism)
        assert s1.start_time is not None
        assert s2.start_time is not None
        assert s1.end_time is not None
        assert s2.end_time is not None

        # Check overlapping execution: s1 should start before s2 ends and vice versa
        assert s1.start_time < s2.end_time, "s1 and s2 did not overlap"
        assert s2.start_time < s1.end_time, "s1 and s2 did not overlap"

    async def test_async_stages_run_in_parallel(self, emitter: AuditEmitter) -> None:
        """Two async stages in the same level should overlap in time."""
        registry = StageRegistry()

        # Build proper async classes (not lambda wrappers — iscoroutinefunction
        # would not detect lambda wrappers as async functions).
        async def make_run_async(target: TimedAsyncStage):
            async def _run(self, ctx, upstream, **kw):
                return await target.run(ctx, upstream, **kw)
            return _run

        async1 = TimedAsyncStage()
        async2 = TimedAsyncStage()
        a1_cls = type("TimedAsync1", (), {
            "name": "timed_async_1",
            "run": _make_async_run(async1),
        })
        a2_cls = type("TimedAsync2", (), {
            "name": "timed_async_2",
            "run": _make_async_run(async2),
        })
        registry.register(a1_cls)  # type: ignore[arg-type]
        registry.register(a2_cls)  # type: ignore[arg-type]

        level = [
            _entry("timed_async_1", StageType.ASYNC),
            _entry("timed_async_2", StageType.ASYNC),
        ]
        token = _stage_outputs.set({})
        try:
            await _run_level(0, level, None, registry, emitter, {}, {})
        finally:
            _stage_outputs.reset(token)

        assert async1.start_time is not None
        assert async2.start_time is not None
        assert async1.end_time is not None
        assert async2.end_time is not None

        # Overlap check
        assert async1.start_time < async2.end_time
        assert async2.start_time < async1.end_time

    async def test_mixed_sync_async_run_in_parallel(
        self, emitter: AuditEmitter
    ) -> None:
        """Mixed sync and async stages in the same level should overlap."""
        registry = StageRegistry()
        timed_sync = TimedSyncStage()
        timed_async = TimedAsyncStage()

        ts_cls = type("TimedSync", (), {
            "name": "timed_sync",
            "run": lambda self, ctx, upstream, **kw: timed_sync.run(ctx, upstream, **kw),
        })
        ta_cls = type("TimedAsync", (), {
            "name": "timed_async",
            "run": _make_async_run(timed_async),
        })
        registry.register(ts_cls)  # type: ignore[arg-type]
        registry.register(ta_cls)  # type: ignore[arg-type]

        level = [
            _entry("timed_sync"),
            _entry("timed_async", StageType.ASYNC),
        ]
        token = _stage_outputs.set({})
        try:
            await _run_level(0, level, None, registry, emitter, {}, {})
        finally:
            _stage_outputs.reset(token)

        # Validate overlap (parallel execution)
        assert timed_sync.start_time is not None
        assert timed_async.start_time is not None
        assert timed_sync.start_time < timed_async.end_time  # type: ignore[operator]
        assert timed_async.start_time < timed_sync.end_time  # type: ignore[operator]

    async def test_mixed_level_results_are_filed_under_their_own_stage(
        self, emitter: AuditEmitter
    ) -> None:
        """A mixed sync/async level must file each result under its own stage.

        ``_run_level`` schedules the level as "all async first, then all
        sync", which is not the flow order of a mixed level.  Pairing the
        gathered results against the flow order therefore registers a stage's
        findings under another stage's name, and the downstream validators
        then verify the wrong findings.
        """
        registry = StageRegistry()
        registry.register(MockSyncStage)
        registry.register(MockAsyncStage)

        # Sync first, async second — the order that exposes the mis-pairing.
        level = [
            _entry("mock_sync"),
            _entry("mock_async", StageType.ASYNC),
        ]
        token = _stage_outputs.set({})
        try:
            await _run_level(0, level, None, registry, emitter, {}, {})
            outputs = _stage_outputs.get()
            assert [f.rule_id for f in outputs["mock_sync"]] == ["mock_sync.test"]
            assert [f.rule_id for f in outputs["mock_async"]] == ["mock_async.test"]
        finally:
            _stage_outputs.reset(token)

    async def test_mixed_level_upstream_reaches_the_right_stage(
        self, emitter: AuditEmitter
    ) -> None:
        """A validator must receive the findings of the stage it depends on.

        This is the end-to-end shape of the bug: level 0 holds a sync and an
        async producer, level 1 holds a validator that depends on the async
        one.  If the producer results are filed under the wrong stage name,
        the validator verifies the wrong findings.
        """
        registry = StageRegistry()
        seen: dict[str, list[str]] = {}

        def _make_sync(name: str, rule_id: str) -> type:
            @staticmethod
            def run(ctx, upstream, **kw):  # type: ignore[no-untyped-def]
                return [
                    Finding(
                        rule_id=rule_id,
                        severity="low",
                        confidence=0.5,
                        stage=name,
                    )
                ]

            return type(f"Gen{name}", (), {"name": name, "run": run})

        def _make_async(name: str, rule_id: str) -> type:
            async def run(self, ctx, upstream, **kw):  # type: ignore[no-untyped-def]
                return [
                    Finding(
                        rule_id=rule_id,
                        severity="low",
                        confidence=0.5,
                        stage=name,
                    )
                ]

            return type(f"Gen{name}", (), {"name": name, "run": run})

        def _make_validator(name: str) -> type:
            async def run(self, ctx, upstream, **kw):  # type: ignore[no-untyped-def]
                seen[name] = [
                    f.rule_id
                    for findings in upstream.values()
                    for f in findings
                ]
                return []

            return type(f"Gen{name}", (), {"name": name, "run": run})

        registry.register(_make_sync("gen_sync", "from_sync.test"))
        registry.register(_make_async("gen_async", "from_async.test"))
        registry.register(_make_validator("gen_validator"))

        # Level 0: a sync producer and an async producer, sync first.
        level0 = [
            _entry("gen_sync"),
            _entry("gen_async", StageType.ASYNC),
        ]
        # Level 1: the validator depends on the ASYNC producer.
        level1 = [
            _entry("gen_validator", StageType.ASYNC, depends_on=["gen_async"]),
        ]

        token = _stage_outputs.set({})
        try:
            await _run_level(0, level0, None, registry, emitter, {}, {})
            await _run_level(1, level1, None, registry, emitter, {}, {})
        finally:
            _stage_outputs.reset(token)

        assert seen["gen_validator"] == ["from_async.test"]

    async def test_sync_stage_failure_does_not_stop_level(
        self, emitter: AuditEmitter
    ) -> None:
        """A failing sync stage should not prevent other stages from running."""
        registry = _make_detached_registry()
        level = [
            _entry("failing_sync"),
            _entry("mock_sync"),
        ]
        token = _stage_outputs.set({})
        try:
            await _run_level(0, level, None, registry, emitter, {}, {})
            outputs = _stage_outputs.get()
            # Failing stage outputs should be empty list (not missing)
            assert "failing_sync" in outputs
            assert outputs["failing_sync"] == []
            # The good stage should still have its output
            assert "mock_sync" in outputs
            assert len(outputs["mock_sync"]) == 1
        finally:
            _stage_outputs.reset(token)

    async def test_async_stage_failure_does_not_stop_level(
        self, emitter: AuditEmitter
    ) -> None:
        """A failing async stage should not prevent other stages from running."""
        registry = _make_detached_registry()
        level = [
            _entry("failing_async", StageType.ASYNC),
            _entry("mock_async", StageType.ASYNC),
        ]
        token = _stage_outputs.set({})
        try:
            await _run_level(0, level, None, registry, emitter, {}, {})
            outputs = _stage_outputs.get()
            assert "failing_async" in outputs
            assert outputs["failing_async"] == []
            assert "mock_async" in outputs
            assert len(outputs["mock_async"]) == 1
        finally:
            _stage_outputs.reset(token)

    async def test_failure_emits_stage_failed_event(
        self, emitter: AuditEmitter
    ) -> None:
        """A failing stage should emit a stage_failed audit event."""
        registry = _make_detached_registry()
        level = [_entry("failing_sync")]
        token = _stage_outputs.set({})
        try:
            await _run_level(0, level, None, registry, emitter, {}, {})
        finally:
            _stage_outputs.reset(token)

        failed_events = [
            e for e in emitter.history() if e.event_type == "stage_failed"
        ]
        assert len(failed_events) == 1
        assert failed_events[0].stage_name == "failing_sync"

    async def test_downstream_sees_empty_list_from_failed_upstream(
        self, emitter: AuditEmitter
    ) -> None:
        """A downstream stage whose upstream failed should receive empty list."""
        registry = _make_detached_registry()
        # Register a consumer stage that reads upstream

        class UpstreamConsumer:
            name: ClassVar[str] = "consumer"

            @staticmethod
            def run(ctx, upstream, **params):
                return [
                    Finding(
                        rule_id="consumer",
                        severity="low",
                        confidence=0.5,
                        stage="consumer",
                        refers_to=tuple(upstream.keys()),
                    ),
                ]
        registry.register(UpstreamConsumer)  # type: ignore[arg-type]

        level = [
            _entry("failing_sync"),
            _entry("consumer", depends_on=["failing_sync"]),
        ]
        token = _stage_outputs.set({})
        try:
            await _run_level(0, level, None, registry, emitter, {}, {})
            outputs = _stage_outputs.get()
            assert "failing_sync" in outputs
            assert outputs["failing_sync"] == []
            # Consumer should have run and seen empty upstream
            assert "consumer" in outputs
            # The consumer's refers_to would be ("failing_sync",) — we just check it ran
            assert len(outputs["consumer"]) == 1
        finally:
            _stage_outputs.reset(token)

    async def test_level_with_no_stages_does_nothing(
        self, emitter: AuditEmitter
    ) -> None:
        """An empty level should be a no-op."""
        token = _stage_outputs.set({})
        try:
            await _run_level(0, [], None, _make_detached_registry(), emitter, {}, {})
            outputs = _stage_outputs.get()
            assert outputs == {}
        finally:
            _stage_outputs.reset(token)


# ═══════════════════════════════════════════════════════════════════════════
#  _build_scan_result
# ═══════════════════════════════════════════════════════════════════════════


class TestBuildScanResult:
    """Verify ScanResult assembly from stage outputs.

    ``_build_scan_result`` now identifies sinks purely from DAG structure
    (no stage-name hardcoding).  Sink findings are placed in ``_stage_outputs``
    under the sink stage name; the function reads them from there.
    """

    @staticmethod
    def _dummy_ctx() -> object:
        """Return a minimal object that mimics SkillContext."""
        class DummyCtx:
            skill_path = Path("/tmp/test-skill")
            dir_hash = "abcdef1234567890"
        return DummyCtx()

    @staticmethod
    def _dummy_flow(stages: list | None = None) -> FlowConfig:
        """Return a FlowConfig with the given stages (or empty)."""
        return FlowConfig(extends=None, stages=stages or [])

    def test_basic_result_has_required_fields(self) -> None:
        ctx = self._dummy_ctx()
        sink = FlowStageEntry(name="summarizer", type=StageType.SYNC, depends_on=[])
        flow = self._dummy_flow(stages=[sink])
        audit = AuditEmitter()
        durations: dict[str, float] = {"regex": 0.1, "summarizer": 0.05}
        token = _stage_outputs.set({"regex": [], "summarizer": []})
        try:
            result = _build_scan_result(ctx, flow, audit, durations, None)
        finally:
            _stage_outputs.reset(token)

        assert isinstance(result, ScanResult)
        assert result.skill_dir == "/tmp/test-skill"
        assert result.dir_hash == "abcdef1234567890"
        assert result.risks == []
        assert result.overall_risk_level in ("none", "low", "medium", "high", "critical")
        assert isinstance(result.overall_confidence, float)
        assert isinstance(result.audit_log, list)
        assert isinstance(result.stage_durations, dict)
        assert result.flow_used == "default"

    def test_sink_severity_becomes_overall_risk(self) -> None:
        ctx = self._dummy_ctx()
        sink = FlowStageEntry(name="summarizer", type=StageType.SYNC, depends_on=[])
        flow = self._dummy_flow(stages=[sink])
        audit = AuditEmitter()
        token = _stage_outputs.set({
            "summarizer": [
                Finding(rule_id="summary", severity="high", confidence=0.85, stage="summarizer"),
            ],
        })
        try:
            result = _build_scan_result(ctx, flow, audit, {}, None)
        finally:
            _stage_outputs.reset(token)

        assert result.overall_risk_level == "high"
        assert result.overall_confidence == 0.85

    def test_no_sink_uses_none(self) -> None:
        """When there are no sink findings, overall_risk_level defaults to none."""
        ctx = self._dummy_ctx()
        flow = self._dummy_flow()
        audit = AuditEmitter()
        token = _stage_outputs.set({})
        try:
            result = _build_scan_result(ctx, flow, audit, {}, None)
        finally:
            _stage_outputs.reset(token)

        assert result.overall_risk_level == "none"
        assert result.overall_confidence == 0.0

    def test_sink_skipped_from_risks(self) -> None:
        """Sink findings are NOT included in risks (they are the overall verdict)."""
        ctx = self._dummy_ctx()
        sink = FlowStageEntry(name="summarizer", type=StageType.SYNC, depends_on=[])
        flow = self._dummy_flow(stages=[sink])
        audit = AuditEmitter()
        token = _stage_outputs.set({
            "summarizer": [
                Finding(rule_id="summary", severity="medium", confidence=0.5, stage="summarizer"),
            ],
        })
        try:
            result = _build_scan_result(ctx, flow, audit, {}, None)
        finally:
            _stage_outputs.reset(token)

        assert result.overall_risk_level == "medium"
        assert result.risks == []

    def test_findings_sorted_by_severity(self) -> None:
        ctx = self._dummy_ctx()
        # "a", "b", "c" are non-sinks; "summarizer" is the only sink
        sink = FlowStageEntry(name="summarizer", type=StageType.SYNC, depends_on=["a", "b", "c"])
        flow = self._dummy_flow(stages=[
            FlowStageEntry(name="a", type=StageType.SYNC, depends_on=[]),
            FlowStageEntry(name="b", type=StageType.SYNC, depends_on=["a"]),
            FlowStageEntry(name="c", type=StageType.SYNC, depends_on=["b"]),
            sink,
        ])
        low = Finding(rule_id="low", severity="low", confidence=0.5, stage="a")
        high = Finding(rule_id="high", severity="high", confidence=0.9, stage="b")
        critical = Finding(rule_id="critical", severity="critical", confidence=1.0, stage="c")
        audit = AuditEmitter()
        token = _stage_outputs.set({
            "a": [low],
            "b": [high],
            "c": [critical],
            "summarizer": [],
        })
        try:
            result = _build_scan_result(ctx, flow, audit, {}, None)
        finally:
            _stage_outputs.reset(token)

        severities = [f.severity for f in result.risks]
        assert severities == ["critical", "high", "low"]

    def test_audit_log_from_emitter(self) -> None:
        ctx = self._dummy_ctx()
        flow = self._dummy_flow()
        audit = AuditEmitter()
        audit.emit("scan_started", skill_dir="/tmp/test")
        audit.emit("scan_completed", overall_risk_level="none")
        token = _stage_outputs.set({})
        try:
            result = _build_scan_result(ctx, flow, audit, {}, None)
        finally:
            _stage_outputs.reset(token)

        assert len(result.audit_log) == 2
        assert result.audit_log[0].event_type == "scan_started"
        assert result.audit_log[1].event_type == "scan_completed"

    def test_flow_used_default_when_no_user_flow(self) -> None:
        ctx = self._dummy_ctx()
        flow = self._dummy_flow()
        audit = AuditEmitter()
        token = _stage_outputs.set({})
        try:
            result = _build_scan_result(ctx, flow, audit, {}, None)
        finally:
            _stage_outputs.reset(token)

        assert result.flow_used == "default"

    def test_flow_used_shows_user_path(self) -> None:
        ctx = self._dummy_ctx()
        flow = self._dummy_flow()
        audit = AuditEmitter()
        token = _stage_outputs.set({})
        try:
            result = _build_scan_result(ctx, flow, audit, {}, "/custom/flow.yaml")
        finally:
            _stage_outputs.reset(token)

        assert result.flow_used == "/custom/flow.yaml"


# ═══════════════════════════════════════════════════════════════════════════
#  ContextVar isolation
# ═══════════════════════════════════════════════════════════════════════════


class TestStageOutputsContextVar:
    """Verify _stage_outputs ContextVar isolation."""

    @staticmethod
    def test_default_is_empty_dict() -> None:
        assert _stage_outputs.get() == {}

    @staticmethod
    def test_set_and_reset() -> None:
        token = _stage_outputs.set({"stage_a": []})
        try:
            assert _stage_outputs.get() == {"stage_a": []}
        finally:
            _stage_outputs.reset(token)
        assert _stage_outputs.get() == {}

    @staticmethod
    def test_isolation_across_tasks() -> None:
        """Different asyncio Tasks should have independent stage outputs."""

        async def scan_a(results: list[dict]) -> None:
            token = _stage_outputs.set({"a": [Finding(rule_id="a1", severity="low", confidence=0.5)]})
            try:
                await asyncio.sleep(0.02)
                results.append(dict(_stage_outputs.get()))
            finally:
                _stage_outputs.reset(token)

        async def scan_b(results: list[dict]) -> None:
            token = _stage_outputs.set({"b": [Finding(rule_id="b1", severity="high", confidence=0.9)]})
            try:
                await asyncio.sleep(0.01)
                results.append(dict(_stage_outputs.get()))
            finally:
                _stage_outputs.reset(token)

        async def run() -> None:
            results: list[dict] = []
            async with asyncio.TaskGroup() as tg:
                tg.create_task(scan_a(results))
                tg.create_task(scan_b(results))

            # Each task should have only its own outputs
            a_result = next(r for r in results if "a" in r)
            b_result = next(r for r in results if "b" in r)
            assert "a" in a_result
            assert "b" not in a_result
            assert "b" in b_result
            assert "a" not in b_result

        asyncio.run(run())


# ═══════════════════════════════════════════════════════════════════════════
#  Full scan smoke tests
# ═══════════════════════════════════════════════════════════════════════════


class TestScanSmoke:
    """End-to-end smoke tests of the two entry points with a real temp directory."""

    @staticmethod
    @pytest.fixture
    def clean_skill_dir(tmp_path: Path) -> Path:
        """Create a minimal skill directory in a temp location."""
        skill = tmp_path / "my-skill"
        skill.mkdir()
        (skill / "SKILL.md").write_text("# My Test Skill\nA harmless skill.\n")
        (skill / "hello.py").write_text("print('hello world')\n")
        (skill / "config.json").write_text('{"version": 1}\n')
        return skill

    @staticmethod
    @pytest.fixture
    def clean_package_dir(tmp_path: Path) -> Path:
        """Create a minimal package directory (no ``SKILL.md``)."""
        pkg = tmp_path / "my-package"
        (pkg / "src").mkdir(parents=True)
        (pkg / "README.md").write_text("# My Test Package\nA harmless package.\n")
        (pkg / "src" / "hello.py").write_text("print('hello world')\n")
        return pkg

    async def test_target_kind_of_a_skill_is_skill(self, clean_skill_dir: Path) -> None:
        result = await scan_skill(str(clean_skill_dir))
        assert result.target_kind == "skill"

    async def test_target_kind_of_a_package_is_package(self, clean_package_dir: Path) -> None:
        result = await scan_package(str(clean_package_dir))
        assert result.target_kind == "package"

    async def test_package_target_runs_the_package_flow(
        self, clean_package_dir: Path
    ) -> None:
        """A package target runs the package flow — not the skill flow."""
        result = await scan_package(str(clean_package_dir))
        assert result.flow_used == "package_flow"
        assert "regex_txt" in result.stage_durations
        assert "llm_discovery_text" in result.stage_durations
        assert "llm_validate" in result.stage_durations
        # The code-side stages and the structural checks are present.
        assert "regex_code" in result.stage_durations
        assert "semgrep" in result.stage_durations
        assert "file_integrity" in result.stage_durations
        assert "summary" in result.stage_durations

    async def test_skill_target_runs_the_skill_flow(self, clean_skill_dir: Path) -> None:
        """A skill target runs the skill flow, text stages included."""
        result = await scan_skill(str(clean_skill_dir))
        assert result.flow_used == "default_flow"
        assert "regex_txt" in result.stage_durations
        assert "llm_discovery_text" in result.stage_durations
        assert "llm_validate" in result.stage_durations
        assert "file_integrity" in result.stage_durations

    async def test_returns_scan_result(self, clean_skill_dir: Path) -> None:
        result = await scan_skill(str(clean_skill_dir))
        assert isinstance(result, ScanResult)

    async def test_has_dir_hash(self, clean_skill_dir: Path) -> None:
        result = await scan_skill(str(clean_skill_dir))
        assert result.dir_hash
        assert len(result.dir_hash) == 64  # sha256 hex

    async def test_has_skill_dir(self, clean_skill_dir: Path) -> None:
        result = await scan_skill(str(clean_skill_dir))
        assert str(clean_skill_dir) in result.skill_dir

    async def test_overall_risk_is_none_for_clean_skill(
        self, clean_skill_dir: Path
    ) -> None:
        result = await scan_skill(str(clean_skill_dir))
        assert result.overall_risk_level == "none"

    async def test_has_audit_log(self, clean_skill_dir: Path) -> None:
        result = await scan_skill(str(clean_skill_dir))
        assert len(result.audit_log) > 0

    async def test_audit_log_contains_start_and_complete(
        self, clean_skill_dir: Path
    ) -> None:
        result = await scan_skill(str(clean_skill_dir))
        event_types = [e.event_type for e in result.audit_log]
        assert "scan_started" in event_types
        assert "scan_completed" in event_types

    async def test_has_stage_durations(self, clean_skill_dir: Path) -> None:
        result = await scan_skill(str(clean_skill_dir))
        assert len(result.stage_durations) > 0
        for stage_name in (
            "regex_code",
            "regex_txt",
            "semgrep",
            "llm_discovery_code",
            "llm_discovery_text",
            "code_validate",
            "llm_tp4",
            "llm_validate",
            "summary",
        ):
            assert stage_name in result.stage_durations, f"Missing: {stage_name}"

    async def test_custom_subscriber_receives_events(
        self, clean_skill_dir: Path
    ) -> None:
        sub = _CustomSubscriber()
        result = await scan_skill(
            str(clean_skill_dir),
            subscribers=[sub],
        )
        assert len(sub.events) > 0
        assert sub.events[0].event_type == "scan_started"
        # Last event should be scan_completed
        assert sub.events[-1].event_type == "scan_completed"

    async def test_sync_callback_subscriber(self, clean_skill_dir: Path) -> None:
        events: list[AuditEvent] = []
        result = await scan_skill(
            str(clean_skill_dir),
            subscribers=[SyncCallback(events.append)],
        )
        assert len(events) > 0
        assert events[0].event_type == "scan_started"

    async def test_custom_scan_id_appears_in_events(
        self, clean_skill_dir: Path
    ) -> None:
        events: list[AuditEvent] = []
        result = await scan_skill(
            str(clean_skill_dir),
            scan_id="my-custom-scan-id",
            subscribers=[SyncCallback(events.append)],
        )
        for ev in events:
            assert ev.scan_id == "my-custom-scan-id"

    async def test_scan_id_in_result_audit_log(
        self, clean_skill_dir: Path
    ) -> None:
        result = await scan_skill(
            str(clean_skill_dir),
            scan_id="custom-id-42",
        )
        for ev in result.audit_log:
            assert ev.scan_id == "custom-id-42"

    async def test_contextvar_reset_after_scan(
        self, clean_skill_dir: Path
    ) -> None:
        """After a scan completes, _stage_outputs should be default."""
        # Ensure default is empty
        assert _stage_outputs.get() == {}

        result = await scan_skill(str(clean_skill_dir))

        # After scan, it should be reset
        assert _stage_outputs.get() == {}

    async def test_concurrent_scans_do_not_interfere(
        self, clean_skill_dir: Path
    ) -> None:
        """Two concurrent scans should produce independent results."""

        async def run_scan(name: str) -> ScanResult:
            return await scan_skill(
                str(clean_skill_dir),
                scan_id=f"concurrent-{name}",
            )

        async with asyncio.TaskGroup() as tg:
            t1 = tg.create_task(run_scan("a"))
            t2 = tg.create_task(run_scan("b"))

        r1 = t1.result()
        r2 = t2.result()

        assert r1.overall_risk_level == "none"
        assert r2.overall_risk_level == "none"
        assert r1.dir_hash == r2.dir_hash  # same directory → same hash
        assert r1.audit_log[0].scan_id == "concurrent-a"
        assert r2.audit_log[0].scan_id == "concurrent-b"

    async def test_scan_empty_directory(self, tmp_path: Path) -> None:
        """Scanning an empty directory should work."""
        empty_dir = tmp_path / "empty-skill"
        empty_dir.mkdir()
        # No files at all
        result = await scan_skill(str(empty_dir))
        assert isinstance(result, ScanResult)
        assert result.overall_risk_level == "none"

    async def test_scan_nonexistent_directory_raises(self) -> None:
        """Scanning a non-existent directory should raise."""
        with pytest.raises((NotADirectoryError, FileNotFoundError)):
            await scan_skill("/nonexistent/path/that/does/not/exist")

    async def test_flow_used_is_the_skill_flow(self, clean_skill_dir: Path) -> None:
        """A target holding ``SKILL.md`` runs the skill flow."""
        result = await scan_skill(str(clean_skill_dir))
        assert result.flow_used == "default_flow"

    async def test_risks_is_list(self, clean_skill_dir: Path) -> None:
        result = await scan_skill(str(clean_skill_dir))
        assert isinstance(result.risks, list)
        # With stub stages, risks should be empty (stages return [])
        assert len(result.risks) == 0

    async def test_dir_hash_in_audit_events(
        self, clean_skill_dir: Path
    ) -> None:
        events: list[AuditEvent] = []
        result = await scan_skill(
            str(clean_skill_dir),
            subscribers=[SyncCallback(events.append)],
        )
        for ev in events:
            assert ev.skill_dir_hash == result.dir_hash


# ═══════════════════════════════════════════════════════════════════════════
#  entrypoints.py re-exports
# ═══════════════════════════════════════════════════════════════════════════


class TestEntrypoints:
    """Verify entrypoints.py re-exports."""

    @staticmethod
    def test_scan_package_reexported() -> None:
        assert getattr(entrypoints_pkg, "scan_package") is scan_package

    @staticmethod
    def test_scan_skill_reexported() -> None:
        assert getattr(entrypoints_pkg, "scan_skill") is scan_skill

    @staticmethod
    def test_finding_reexported() -> None:
        assert getattr(entrypoints_pkg, "Finding", None) is not None

    @staticmethod
    def test_scan_result_reexported() -> None:
        assert getattr(entrypoints_pkg, "ScanResult", None) is not None

    @staticmethod
    def test_skill_context_reexported() -> None:
        assert getattr(entrypoints_pkg, "SkillContext", None) is not None

    @staticmethod
    def test_audit_reexports() -> None:
        for name in (
            "AsyncQueueSubscriber",
            "AuditEmitter",
            "SyncCallback",
            "SSEBridge",
        ):
            assert getattr(entrypoints_pkg, name, None) is not None

    @staticmethod
    def test_all_defined() -> None:
        from security_skill_scan import entrypoints
        expected = {
            "AsyncQueueSubscriber",
            "AuditEmitter",
            "Finding",
            "SSEBridge",
            "ScanResult",
            "SkillContext",
            "SyncCallback",
            "scan_package",
            "scan_skill",
        }
        assert set(getattr(entrypoints, "__all__")) == expected


# ═══════════════════════════════════════════════════════════════════════════
#  __init__.py public API
# ═══════════════════════════════════════════════════════════════════════════


class TestPackageInit:
    """Verify security_skill_scan.__init__ exports."""

    @staticmethod
    def test_scan_package_importable() -> None:
        assert getattr(security_skill_scan, "scan_package", None) is not None

    @staticmethod
    def test_scan_skill_importable() -> None:
        assert getattr(security_skill_scan, "scan_skill", None) is not None

    @staticmethod
    def test_all_types_importable() -> None:
        for name in (
            "AsyncQueueSubscriber",
            "AuditEmitter",
            "Finding",
            "SSEBridge",
            "ScanResult",
            "SkillContext",
            "SyncCallback",
        ):
            assert getattr(security_skill_scan, name, None) is not None
        assert SyncCallback is not None

    @staticmethod
    def test_all_defined() -> None:
        import security_skill_scan as pkg
        expected = {
            "AsyncQueueSubscriber",
            "AuditEmitter",
            "Finding",
            "SSEBridge",
            "ScanResult",
            "SkillContext",
            "SyncCallback",
            "scan_package",
            "scan_skill",
        }
        assert set(getattr(pkg, "__all__")) == expected


# ═══════════════════════════════════════════════════════════════════════════
#  Hard failures
# ═══════════════════════════════════════════════════════════════════════════


class TestHardFailures:
    """A scan that could not read or run everything must not look clean."""

    async def test_a_crashing_stage_fails_the_scan(self, tmp_path: Path) -> None:
        class BrokenSemgrep:
            name = "semgrep"

            @staticmethod
            def run(ctx: Any, upstream: Any, **kw: Any) -> list[Finding]:
                raise RuntimeError("regex engine exploded")

        (tmp_path / "SKILL.md").write_text("# demo\n", encoding="utf-8")
        registry = _create_default_registry()
        registry.register(BrokenSemgrep)
        result = await scan_skill(tmp_path, stage_registry=registry)
        assert result.status == "failed"
        assert result.error is not None
        assert "stage_error: semgrep" in result.error
        assert "scan_failed" in [e.event_type for e in result.audit_log]
        assert any(
            e.event_type == "scan_failed" and e.payload.get("error_type") == "ScanIncomplete"
            for e in result.audit_log
        )

    async def test_an_unreadable_file_fails_the_scan(self, tmp_path: Path) -> None:
        if os.geteuid() == 0:
            pytest.skip("root ignores file permissions")
        (tmp_path / "SKILL.md").write_text("# demo\n", encoding="utf-8")
        target = tmp_path / "secret.py"
        target.write_text("x = 1\n", encoding="utf-8")
        target.chmod(0)
        try:
            result = await scan_skill(tmp_path)
        finally:
            target.chmod(0o644)
        assert result.status == "failed"
        assert result.error is not None
        assert "unreadable: secret.py (read_failed)" in result.error

    async def test_an_unreadable_archive_fails_the_scan(self, tmp_path: Path) -> None:
        (tmp_path / "SKILL.md").write_text("# demo\n", encoding="utf-8")
        (tmp_path / "broken.zip").write_bytes(b"PK\x03\x04not a zip")
        result = await scan_skill(tmp_path)
        assert result.status == "failed"
        assert result.error is not None
        assert "archive_unreadable" in result.error
        assert any(
            e.event_type == "scan_failed" and e.payload.get("error_type") == "ScanIncomplete"
            for e in result.audit_log
        )

    async def test_an_unreadable_directory_fails_the_scan(self, tmp_path: Path) -> None:
        if os.geteuid() == 0:
            pytest.skip("root ignores directory permissions")
        (tmp_path / "SKILL.md").write_text("# demo\n", encoding="utf-8")
        hidden = tmp_path / "hidden"
        hidden.mkdir()
        (hidden / "x.py").write_text("x = 1\n", encoding="utf-8")
        hidden.chmod(0)
        try:
            result = await scan_skill(tmp_path)
        finally:
            hidden.chmod(0o755)
        assert result.status == "failed"
        assert result.error is not None
        assert "dir_unreadable" in result.error

    async def test_a_non_zip_file_with_archive_extension_is_only_a_warning(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "SKILL.md").write_text("# demo\n", encoding="utf-8")
        (tmp_path / "placeholder.zip").write_bytes(b"not a zip")
        result = await scan_skill(tmp_path)
        assert result.status == "completed"
        assert result.error is None

    async def test_an_unreadable_zip_fails_the_scan(self, tmp_path: Path) -> None:
        if os.geteuid() == 0:
            pytest.skip("root ignores file permissions")
        (tmp_path / "SKILL.md").write_text("# demo\n", encoding="utf-8")
        archive = tmp_path / "bundle.zip"
        with zipfile.ZipFile(archive, "w") as zf:
            zf.writestr("a.py", "x = 1\n")
        archive.chmod(0)
        try:
            result = await scan_skill(tmp_path)
        finally:
            archive.chmod(0o644)
        assert result.status == "failed"
        assert result.error is not None
        assert "archive_unreadable" in result.error

    async def test_an_unreadable_root_fails_the_scan(self, tmp_path: Path) -> None:
        if os.geteuid() == 0:
            pytest.skip("root ignores directory permissions")
        (tmp_path / "SKILL.md").write_text("# demo\n", encoding="utf-8")
        tmp_path.chmod(0)
        try:
            result = await scan_skill(tmp_path)
        finally:
            tmp_path.chmod(0o755)
        assert result.status == "failed"
        assert result.error is not None
        assert "root_unreadable" in result.error

    async def test_an_unreadable_skill_md_is_declaration_unscannable(
        self, tmp_path: Path
    ) -> None:
        if os.geteuid() == 0:
            pytest.skip("root ignores file permissions")
        declaration = tmp_path / "SKILL.md"
        declaration.write_text("# demo\n", encoding="utf-8")
        declaration.chmod(0)
        try:
            result = await scan_skill(tmp_path)
        finally:
            declaration.chmod(0o644)
        assert result.status == "failed"
        assert result.error is not None
        assert "declaration_unscannable: SKILL.md (read_failed)" in result.error
        assert "unreadable: SKILL.md" not in result.error

    async def test_a_dangling_skill_md_symlink_is_declaration_unscannable(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "SKILL.md").symlink_to(tmp_path / "missing.md")
        result = await scan_skill(tmp_path)
        assert result.status == "failed"
        assert result.error is not None
        assert "declaration_unscannable: SKILL.md (stat_failed)" in result.error

    async def test_a_dangling_symlink_fails_the_scan(self, tmp_path: Path) -> None:
        (tmp_path / "SKILL.md").write_text("# demo\n", encoding="utf-8")
        (tmp_path / "link.py").symlink_to(tmp_path / "missing.py")
        result = await scan_skill(tmp_path)
        assert result.status == "failed"
        assert result.error is not None
        assert "stat_failed" in result.error

    async def test_an_unreadable_archive_member_fails_the_scan(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import security_skill_scan.readers._archives as archives

        (tmp_path / "SKILL.md").write_text("# demo\n", encoding="utf-8")
        with zipfile.ZipFile(tmp_path / "bundle.zip", "w") as zf:
            zf.writestr("a.py", "x = 1\n")
        monkeypatch.setattr(archives, "_add_chunks_for_file", lambda *a, **k: False)
        result = await scan_skill(tmp_path)
        assert result.status == "failed"
        assert result.error is not None
        assert "archive_member_read_failed" in result.error

    async def test_an_oversized_ordinary_file_completes_with_high_finding(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(SkillContextBuilder, "MAX_TEXT_FILE_SIZE", 64)
        monkeypatch.setattr(
            "security_skill_scan.core.orchestrator.load_config",
            lambda: (_ for _ in ()).throw(RuntimeError("no LLM in unit test")),
        )
        (tmp_path / "SKILL.md").write_text("# demo\n", encoding="utf-8")
        (tmp_path / "big.py").write_text("x = 1\n" * 100, encoding="utf-8")
        (tmp_path / "small.py").write_text("y = 2\n", encoding="utf-8")

        result = await scan_skill(tmp_path)

        assert result.status == "completed"
        assert result.error is None
        hits = [
            f for f in result.risks
            if f.rule_id == "file_integrity.file_size_exceeded"
        ]
        assert len(hits) == 1
        assert hits[0].severity == "high"
        assert hits[0].file_path == "big.py"
        excluded = []
        for event in result.audit_log:
            if (
                event.event_type == "file_excluded"
                and event.payload.get("relative_path") == "big.py"
            ):
                excluded.append(event)
        assert len(excluded) == 1
        assert excluded[0].payload["reason"] == "exceeds_file_size"

    async def test_an_oversized_skill_md_fails_the_scan(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(SkillContextBuilder, "MAX_TEXT_FILE_SIZE", 64)
        monkeypatch.setattr(
            "security_skill_scan.core.orchestrator.load_config",
            lambda: (_ for _ in ()).throw(RuntimeError("no LLM in unit test")),
        )
        (tmp_path / "SKILL.md").write_text("x" * 200, encoding="utf-8")
        (tmp_path / "tool.py").write_text("x = 1\n", encoding="utf-8")

        result = await scan_skill(tmp_path)

        assert result.status == "failed"
        assert result.error is not None
        assert "SKILL.md" in result.error
        assert "exceeds_file_size" in result.error
        assert any(
            f.rule_id == "file_integrity.file_size_exceeded"
            and f.severity == "high"
            and f.file_path == "SKILL.md"
            for f in result.risks
        )
        assert any(
            e.event_type == "scan_failed"
            and e.payload.get("error_type") == "ScanIncomplete"
            for e in result.audit_log
        )

    async def test_an_oversized_archive_member_completes_with_high_finding(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import security_skill_scan.readers._archives as archives

        monkeypatch.setattr(archives, "MAX_ARCHIVE_MEMBER_BYTES", 100)
        monkeypatch.setattr(
            "security_skill_scan.core.orchestrator.load_config",
            lambda: (_ for _ in ()).throw(RuntimeError("no LLM in unit test")),
        )
        (tmp_path / "SKILL.md").write_text("# demo\n", encoding="utf-8")
        with zipfile.ZipFile(tmp_path / "bundle.zip", "w") as zf:
            zf.writestr("payload.py", "x = 1\n" * 100)

        result = await scan_skill(tmp_path)

        assert result.status == "completed"
        assert result.error is None
        expected_path = "bundle.zip!/payload.py"
        finding_paths = []
        for finding in result.risks:
            if (
                finding.rule_id == "file_integrity.file_size_exceeded"
                and finding.severity == "high"
            ):
                finding_paths.append(finding.file_path)
        assert finding_paths == [expected_path]
        excluded_payloads = []
        for event in result.audit_log:
            if (
                event.event_type == "file_excluded"
                and event.payload.get("relative_path") == expected_path
            ):
                excluded_payloads.append(event.payload)
        assert len(excluded_payloads) == 1
        assert excluded_payloads[0]["reason"] == "exceeds_file_size"

    async def test_archive_budget_cap_completes_with_high_finding(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import security_skill_scan.readers._archives as archives

        monkeypatch.setattr(archives, "MAX_ARCHIVE_TOTAL_BYTES", 250)
        monkeypatch.setattr(
            "security_skill_scan.core.orchestrator.load_config",
            lambda: (_ for _ in ()).throw(RuntimeError("no LLM in unit test")),
        )
        (tmp_path / "SKILL.md").write_text("# demo\n", encoding="utf-8")
        with zipfile.ZipFile(tmp_path / "bundle.zip", "w") as zf:
            zf.writestr("a.txt", "A" * 200)
            zf.writestr("b.txt", "B" * 200)

        result = await scan_skill(tmp_path)

        assert result.status == "completed"
        assert result.error is None
        budget_findings = []
        for finding in result.risks:
            if finding.rule_id == "file_integrity.scan_budget_exceeded":
                budget_findings.append(finding)
        assert len(budget_findings) == 1
        assert budget_findings[0].severity == "high"
        assert budget_findings[0].file_path == "bundle.zip"
        excluded_payloads = []
        for event in result.audit_log:
            if (
                event.event_type == "file_excluded"
                and event.payload.get("relative_path") == "bundle.zip"
            ):
                excluded_payloads.append(event.payload)
        assert len(excluded_payloads) == 1
        assert excluded_payloads[0]["reason"] == "exceeds_total_scan_size"
        assert excluded_payloads[0]["size_bytes"] == 200

    async def test_a_symlink_declaration_is_failed_as_unscannable(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            "security_skill_scan.core.orchestrator.load_config",
            lambda: (_ for _ in ()).throw(RuntimeError("no LLM in unit test")),
        )
        outside = tmp_path / "outside.md"
        outside.write_text("# outside\n", encoding="utf-8")
        skill = tmp_path / "skill"
        skill.mkdir()
        (skill / "SKILL.md").symlink_to(outside)

        result = await scan_skill(skill)

        assert result.status == "failed"
        assert result.error is not None
        assert "declaration_unscannable: SKILL.md (symlink_escape)" in result.error

    async def test_an_oversized_package_readme_completes_with_high_finding(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(SkillContextBuilder, "MAX_TEXT_FILE_SIZE", 64)
        monkeypatch.setattr(
            "security_skill_scan.core.orchestrator.load_config",
            lambda: (_ for _ in ()).throw(RuntimeError("no LLM in unit test")),
        )
        (tmp_path / "README.md").write_text("x" * 200, encoding="utf-8")
        (tmp_path / "tool.py").write_text("x = 1\n", encoding="utf-8")

        result = await scan_package(tmp_path)

        assert result.status == "completed"
        assert result.error is None
        hits = [
            f for f in result.risks
            if f.rule_id == "file_integrity.file_size_exceeded"
        ]
        assert len(hits) == 1
        assert hits[0].severity == "high"
        assert hits[0].file_path == "README.md"

    async def test_nested_or_archived_oversized_skill_md_does_not_fail_scan(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import security_skill_scan.readers._archives as archives

        monkeypatch.setattr(SkillContextBuilder, "MAX_TEXT_FILE_SIZE", 64)
        monkeypatch.setattr(archives, "MAX_ARCHIVE_MEMBER_BYTES", 64)
        monkeypatch.setattr(
            "security_skill_scan.core.orchestrator.load_config",
            lambda: (_ for _ in ()).throw(RuntimeError("no LLM in unit test")),
        )
        (tmp_path / "SKILL.md").write_text("# demo\n", encoding="utf-8")
        docs = tmp_path / "docs"
        docs.mkdir()
        (docs / "SKILL.md").write_bytes(b"x" * 200)
        with zipfile.ZipFile(tmp_path / "bundle.zip", "w") as zf:
            zf.writestr("SKILL.md", "y" * 200)

        result = await scan_skill(tmp_path)

        assert result.status == "completed"
        assert result.error is None
        paths = {
            f.file_path for f in result.risks
            if f.rule_id == "file_integrity.file_size_exceeded"
        }
        assert paths == {"docs/SKILL.md", "bundle.zip!/SKILL.md"}

    async def test_skill_md_at_size_limit_is_scanned_normally(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(SkillContextBuilder, "MAX_TEXT_FILE_SIZE", 64)
        monkeypatch.setattr(
            "security_skill_scan.core.orchestrator.load_config",
            lambda: (_ for _ in ()).throw(RuntimeError("no LLM in unit test")),
        )
        (tmp_path / "SKILL.md").write_bytes(b"x" * 64)
        (tmp_path / "tool.py").write_text("x = 1\n", encoding="utf-8")

        result = await scan_skill(tmp_path)

        assert result.status == "completed"
        assert result.error is None
        assert not any(
            f.rule_id == "file_integrity.file_size_exceeded"
            for f in result.risks
        )

    async def test_member_count_and_byte_caps_emit_one_finding_and_event(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import security_skill_scan.readers._archives as archives

        monkeypatch.setattr(archives, "MAX_ARCHIVE_MEMBERS", 1)
        monkeypatch.setattr(archives, "MAX_ARCHIVE_TOTAL_BYTES", 1)
        monkeypatch.setattr(
            "security_skill_scan.core.orchestrator.load_config",
            lambda: (_ for _ in ()).throw(RuntimeError("no LLM in unit test")),
        )
        (tmp_path / "SKILL.md").write_text("# demo\n", encoding="utf-8")
        with zipfile.ZipFile(tmp_path / "bundle.zip", "w") as zf:
            zf.writestr("a.py", "x = 1\n")
            zf.writestr("b.py", "y = 2\n")
            zf.writestr("c.py", "z = 3\n")

        result = await scan_skill(tmp_path)

        assert result.status == "completed"
        findings = []
        for f in result.risks:
            if (
                f.rule_id == "file_integrity.scan_budget_exceeded"
                and f.file_path == "bundle.zip"
            ):
                findings.append(f)
        assert len(findings) == 1
        events = []
        for event in result.audit_log:
            if (
                event.event_type == "file_excluded"
                and event.payload.get("relative_path") == "bundle.zip"
            ):
                events.append(event)
        assert len(events) == 1
        assert events[0].payload["reason"] == "exceeds_total_scan_size"
        assert events[0].payload["size_bytes"] == 18

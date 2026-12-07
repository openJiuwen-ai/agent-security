# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""A cancelled ``create`` must not leave the daemon or its descriptors behind.

``create`` hands ``subprocess.Popen`` to a worker thread. That thread cannot be
interrupted, so ``CancelledError`` used to arrive while the fork was still in
flight: the ``except Exception`` cleanup never ran (``CancelledError`` is a
``BaseException``), and a daemon that *did* get spawned was never registered in
``_processes``, leaving it invisible to ``stop`` and ``shutdown_all_sandboxes``.

These tests pin the pieces that close that hole without spawning anything: the
shielded-spawn join, the untracked-daemon reaper, and the off-loop cleanup
runner that keeps the cancellation path from freezing the event loop.
"""

from __future__ import annotations

import asyncio
import signal
import threading
import time

import pytest

from jiuwenbox.server.runtime import errors as runtime_errors
from jiuwenbox.server.runtime.process import ProcessRuntime

_SIGKILL = getattr(signal, "SIGKILL", signal.SIGTERM)


def _call(owner: object, name: str, *args, **kwargs):
    """Call a helper the production code keeps unexported."""
    return getattr(owner, name)(*args, **kwargs)


def _attr(owner: object, name: str):
    """Read a private attribute the production code does not export."""
    return getattr(owner, name)


class _FakePopen:
    """Records termination without forking a real process."""

    def __init__(self, alive: bool = True) -> None:
        self.pid = 43210
        self.returncode = 0
        self.killed = False
        self.waited = False
        self.alive = alive

    def poll(self):
        return None if self.alive else 0

    def kill(self) -> None:
        self.killed = True
        self.alive = False

    def wait(self, timeout=None):
        self.waited = True
        self.alive = False
        return 0


@pytest.mark.asyncio
async def test_settle_spawn_returns_process_that_already_forked():
    """A spawn that finished before the cancellation is returned to the caller."""
    runtime = ProcessRuntime()
    process = _FakePopen()
    done = asyncio.get_running_loop().create_future()
    done.set_result(process)

    assert await _call(runtime, "_settle_shielded_spawn", done, "sbx") is process


@pytest.mark.asyncio
async def test_settle_spawn_waits_for_a_spawn_still_running():
    """Shielding defers the cancellation; the join must still see the process."""
    runtime = ProcessRuntime()
    process = _FakePopen()

    async def spawn():
        await asyncio.sleep(0.05)
        return process

    assert await _call(
        runtime, "_settle_shielded_spawn", asyncio.ensure_future(spawn()), "sbx",
    ) is process


@pytest.mark.asyncio
async def test_settle_spawn_swallows_a_failed_spawn():
    """A spawn error must not mask the cancellation being unwound."""
    runtime = ProcessRuntime()
    failed = asyncio.get_running_loop().create_future()
    failed.set_exception(RuntimeError("fork failed"))

    assert await _call(runtime, "_settle_shielded_spawn", failed, "sbx") is None


@pytest.mark.asyncio
async def test_settle_spawn_tolerates_a_missing_task():
    """Nothing to join when the spawn was never started."""
    runtime = ProcessRuntime()

    assert await _call(runtime, "_settle_shielded_spawn", None, "sbx") is None


@pytest.mark.asyncio
async def test_reaper_leaves_an_already_exited_daemon_alone():
    runtime = ProcessRuntime()
    process = _FakePopen(alive=False)

    await _call(runtime, "_reap_daemon_outside_lifecycle", "sbx", process)

    assert not process.killed
    assert not process.waited


@pytest.mark.asyncio
async def test_reaper_terminates_a_live_daemon(monkeypatch):
    """The daemon is a session leader, so the whole group has to go."""
    runtime = ProcessRuntime()
    process = _FakePopen(alive=True)
    signalled = []

    def fake_killpg(pid, sig):
        signalled.append((pid, sig))
        process.kill()

    monkeypatch.setattr("os.killpg", fake_killpg, raising=False)
    await _call(runtime, "_reap_daemon_outside_lifecycle", "sbx", process)

    assert signalled == [(process.pid, _SIGKILL)]
    assert process.killed
    assert process.waited


@pytest.mark.asyncio
async def test_reaper_falls_back_to_kill_without_killpg(monkeypatch):
    """Hosts without ``killpg`` still have to reap the launcher."""
    runtime = ProcessRuntime()
    process = _FakePopen(alive=True)

    monkeypatch.delattr("os.killpg", raising=False)
    await _call(runtime, "_reap_daemon_outside_lifecycle", "sbx", process)

    assert process.killed
    assert process.waited


@pytest.mark.asyncio
async def test_reaper_waits_off_the_event_loop(monkeypatch):
    """Reaping a dying daemon must not stall every other sandbox in the process.

    ``create`` reaches the reaper only while unwinding a cancellation, so a
    synchronous join here freezes the loop for as long as the daemon takes to
    die. Prove it by joining a ``wait`` that blocks for 300ms and checking that
    a concurrently scheduled ticker kept running, and that the blocking wait
    happened on a worker thread rather than on the loop thread.
    """
    runtime = ProcessRuntime()
    ticks = []

    class _SlowExitPopen(_FakePopen):
        def __init__(self, alive: bool = True) -> None:
            super().__init__(alive)
            self.wait_thread: threading.Thread | None = None

        def wait(self, timeout=None):
            self.wait_thread = threading.current_thread()
            time.sleep(0.3)
            return super().wait(timeout)

    process = _SlowExitPopen(alive=True)
    # The pid is fake, so the real ``killpg`` would raise ``ProcessLookupError``
    # and skip the wait this test is about.
    monkeypatch.setattr("os.killpg", lambda pid, sig: None, raising=False)

    async def ticker():
        for _ in range(10):
            await asyncio.sleep(0.01)
            ticks.append(time.monotonic())

    ticker_task = asyncio.ensure_future(ticker())
    try:
        await _call(runtime, "_reap_daemon_outside_lifecycle", "sbx", process)
    finally:
        ticker_task.cancel()

    assert process.waited
    # A 300ms blocking wait leaves room for ~30 ticks; requiring a handful
    # tolerates a loaded CI box while still catching a synchronous join.
    assert len(ticks) >= 5, f"the event loop was blocked for the whole reap: {len(ticks)} ticks"
    assert process.wait_thread is not None
    assert process.wait_thread is not threading.main_thread()


@pytest.mark.asyncio
async def test_verify_daemon_alive_propagates_a_dead_daemon():
    """A daemon that dies during startup must abort ``create``, not be swallowed.

    Routing this through ``_offload_cleanup`` used to eat the
    ``SandboxCreateError`` it raises, so ``_wait_daemon_ready`` polled a corpse
    until ``DAEMON_READY_TIMEOUT`` and reported a bare timeout with the
    daemon's captured stdout/stderr discarded.
    """
    runtime = ProcessRuntime()
    process = _FakePopen(alive=False)

    with pytest.raises(runtime_errors.SandboxCreateError):
        await _call(runtime, "_verify_daemon_alive", "sbx", process, None, None)


@pytest.mark.asyncio
async def test_verify_daemon_alive_lets_cancellation_through(monkeypatch):
    """Cancelling while the readiness poll is verifying must unwind ``create``.

    A swallow here left the poll loop running after the caller had gone away,
    so a sandbox could be returned for an abandoned request.
    """
    runtime = ProcessRuntime()
    process = _FakePopen(alive=False)
    entered = threading.Event()

    def slow_verify(*_args, **_kwargs):
        entered.set()
        time.sleep(0.2)

    monkeypatch.setattr(runtime, "_verify_daemon_alive_sync", slow_verify)

    task = asyncio.ensure_future(
        _call(runtime, "_verify_daemon_alive", "sbx", process, None, None)
    )
    while not entered.is_set():
        await asyncio.sleep(0.005)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


@pytest.mark.asyncio
async def test_offload_cleanup_runs_the_work_and_swallows_failures():
    """Cleanup must run to completion and must not mask the original error."""
    runtime = ProcessRuntime()
    seen = []

    def boom():
        seen.append("ran")
        raise RuntimeError("teardown failed")

    await _call(runtime, "_offload_cleanup", boom, "sbx", "tear down")

    assert seen == ["ran"]


@pytest.mark.asyncio
async def test_abandon_unready_daemon_kills_and_unregisters():
    """The readiness teardown is reachable from a coroutine and offloads its work."""
    runtime = ProcessRuntime()
    process = _FakePopen(alive=True)
    processes = _attr(runtime, "_processes")
    processes["sbx"] = process

    await _call(runtime, "_abandon_unready_daemon", "sbx", process, None)

    assert process.killed
    assert process.waited
    assert "sbx" not in processes

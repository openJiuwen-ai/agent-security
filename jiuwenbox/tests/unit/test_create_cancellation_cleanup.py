# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""A cancelled ``create`` must not leave the daemon or its descriptors behind.

``create`` hands ``subprocess.Popen`` to a worker thread. That thread cannot be
interrupted, so ``CancelledError`` used to arrive while the fork was still in
flight: the ``except Exception`` cleanup never ran (``CancelledError`` is a
``BaseException``), and a daemon that *did* get spawned was never registered in
``_processes``, leaving it invisible to ``stop`` and ``shutdown_all_sandboxes``.

These tests pin the two pieces that close that hole without spawning anything:
the shielded-spawn join and the untracked-daemon reaper.
"""

from __future__ import annotations

import asyncio
import signal

import pytest

from jiuwenbox.server.runtime.process import ProcessRuntime

_SIGKILL = getattr(signal, "SIGKILL", signal.SIGTERM)


def _call(owner: object, name: str, *args, **kwargs):
    """Call a helper the production code keeps unexported."""
    return getattr(owner, name)(*args, **kwargs)


class _FakePopen:
    """Records termination without forking a real process."""

    def __init__(self, alive: bool = True) -> None:
        self.pid = 43210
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

    assert await _call(runtime, "_settle_shielded_spawn",
                               asyncio.ensure_future(spawn()), "sbx") is process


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


def test_reaper_leaves_an_already_exited_daemon_alone():
    runtime = ProcessRuntime()
    process = _FakePopen(alive=False)

    _call(runtime, "_reap_daemon_outside_lifecycle", "sbx", process)

    assert not process.killed
    assert not process.waited


def test_reaper_terminates_a_live_daemon(monkeypatch):
    """The daemon is a session leader, so the whole group has to go."""
    runtime = ProcessRuntime()
    process = _FakePopen(alive=True)
    signalled = []

    def fake_killpg(pid, sig):
        signalled.append((pid, sig))
        process.kill()

    monkeypatch.setattr("os.killpg", fake_killpg, raising=False)
    _call(runtime, "_reap_daemon_outside_lifecycle", "sbx", process)

    assert signalled == [(process.pid, _SIGKILL)]
    assert process.killed
    assert process.waited


def test_reaper_falls_back_to_kill_without_killpg(monkeypatch):
    """Hosts without ``killpg`` still have to reap the launcher."""
    runtime = ProcessRuntime()
    process = _FakePopen(alive=True)

    monkeypatch.delattr("os.killpg", raising=False)
    _call(runtime, "_reap_daemon_outside_lifecycle", "sbx", process)

    assert process.killed
    assert process.waited

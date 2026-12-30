# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Background exec timeout_seconds is enforced by killing the job."""
# pylint: disable=protected-access

from __future__ import annotations

import asyncio
from unittest.mock import Mock

import httpx
import pytest
from fastapi import FastAPI
from pydantic import ValidationError

from jiuwenbox.models.sandbox import (
    BackgroundExecRequest,
    BackgroundExecResult,
    KillBackgroundJobResult,
    SandboxSpec,
)
from jiuwenbox.server.auth import BearerTokenAuthMiddleware
from jiuwenbox.server.policy_engine import PolicyEngine
from jiuwenbox.server.routes import sandbox as sandbox_routes
from jiuwenbox.server.runtime.errors import SandboxStateError
from jiuwenbox.server.sandbox_manager import (
    SandboxBackgroundExecRequest,
    SandboxManager,
)


class FakeRuntime:
    def __init__(self) -> None:
        self.killed: list[tuple[str, int]] = []
        self.kill_event = asyncio.Event()

    async def create(self, **_kwargs) -> int:
        return 1

    async def is_running(self, _sandbox_id: str) -> bool:
        return True

    async def cleanup(self, _sandbox_id: str) -> None:
        return None

    async def list_background_jobs(self, _sandbox_id: str, **_kwargs):
        return []

    async def exec_background(self, sandbox_id: str, request) -> BackgroundExecResult:
        return BackgroundExecResult(
            started=True,
            job_id=request.job_id,
            command=list(request.command),
            running=True,
        )

    async def kill_background_job(self, sandbox_id: str, job_id: str, signum: int = 15):
        self.killed.append((job_id, signum))
        self.kill_event.set()
        if signum != 9:
            return KillBackgroundJobResult(
                job_id=job_id,
                killed=False,
                reason="permission_denied",
            )
        return KillBackgroundJobResult(
            job_id=job_id,
            killed=True,
            reason="killed",
        )


class FakeConchRuntime(FakeRuntime):
    def __init__(self) -> None:
        super().__init__()
        self.recreated: list[str] = []

    async def recreate(self, *, sandbox_id: str, policy_path, env) -> int:
        self.recreated.append(sandbox_id)
        return 2

    async def get_sandbox_ip_address(self, _sandbox_id: str) -> str | None:
        return None


class SignaledRuntime(FakeRuntime):
    async def kill_background_job(self, sandbox_id: str, job_id: str, signum: int = 15):
        self.killed.append((job_id, signum))
        if signum == 9:
            self.kill_event.set()
            return KillBackgroundJobResult(job_id=job_id, killed=True, reason="killed")
        return KillBackgroundJobResult(job_id=job_id, killed=True, reason="signaled")


class ExitConfirmedRuntime(SignaledRuntime):
    async def kill_background_job(self, sandbox_id: str, job_id: str, signum: int = 15):
        if signum == 9:
            return await super().kill_background_job(sandbox_id, job_id, signum)
        self.killed.append((job_id, signum))
        return KillBackgroundJobResult(
            job_id=job_id,
            killed=True,
            reason="signaled",
            exit_code=-15,
        )


class StopFailingRuntime(FakeRuntime):
    async def stop(self, _sandbox_id: str) -> None:
        raise RuntimeError("stop failed")


class CleanupFailingRuntime(FakeRuntime):
    async def cleanup(self, _sandbox_id: str) -> None:
        raise RuntimeError("cleanup failed")


async def _manager(tmp_path, runtime: FakeRuntime) -> SandboxManager:
    manager = SandboxManager(
        runtime=runtime,
        policy_engine=PolicyEngine(policies_dir=tmp_path / "policies"),
        audit_logger=Mock(),
        state_dir=tmp_path / "state",
    )
    ref = await manager.create_sandbox(SandboxSpec(sandbox_id="timeout-sb"))
    assert ref.phase.value == "ready"
    return manager


@pytest.mark.asyncio
async def test_background_timeout_kills_job_with_sigkill(tmp_path):
    runtime = FakeRuntime()
    manager = await _manager(tmp_path, runtime)
    result = await manager.exec_background_in_sandbox(
        "timeout-sb",
        SandboxBackgroundExecRequest(
            command=["sleep", "60"], job_id="slow-job", timeout_seconds=0.05,
        ),
    )
    assert result.started is True
    await asyncio.wait_for(runtime.kill_event.wait(), timeout=1.0)
    assert runtime.killed == [("slow-job", 9)]
    await asyncio.sleep(0.02)


@pytest.mark.asyncio
async def test_background_without_timeout_is_not_killed(tmp_path):
    runtime = FakeRuntime()
    manager = await _manager(tmp_path, runtime)
    await manager.exec_background_in_sandbox(
        "timeout-sb", SandboxBackgroundExecRequest(command=["sleep", "60"], job_id="keep-job"),
    )
    await asyncio.sleep(0.1)
    assert runtime.killed == []


@pytest.mark.asyncio
async def test_explicit_kill_cancels_timeout_and_delete_cleans_task(tmp_path):
    runtime = FakeRuntime()
    manager = await _manager(tmp_path, runtime)
    await manager.exec_background_in_sandbox(
        "timeout-sb",
        SandboxBackgroundExecRequest(
            command=["sleep", "60"], job_id="manual-job", timeout_seconds=0.2,
        ),
    )
    await manager.kill_background_job_in_sandbox("timeout-sb", "manual-job", signal=15)
    await asyncio.sleep(0.25)
    # A failed explicit kill must NOT cancel the timeout guard; timeout retries.
    assert runtime.killed == [("manual-job", 15), ("manual-job", 9)]

    runtime.kill_event.clear()
    await manager.exec_background_in_sandbox(
        "timeout-sb",
        SandboxBackgroundExecRequest(
            command=["sleep", "60"], job_id="delete-job", timeout_seconds=0.2,
        ),
    )
    await manager.delete_sandbox("timeout-sb")
    await asyncio.sleep(0.25)
    assert runtime.killed == [("manual-job", 15), ("manual-job", 9)]


@pytest.mark.asyncio
async def test_conch_restart_cancels_background_timeouts(tmp_path):
    runtime = FakeConchRuntime()
    manager = SandboxManager(
        runtime=FakeRuntime(),
        policy_engine=PolicyEngine(policies_dir=tmp_path / "policies"),
        audit_logger=Mock(),
        state_dir=tmp_path / "state",
    )
    setattr(manager, "_conch_runtime", runtime)
    ref = await manager.create_sandbox(
        SandboxSpec(sandbox_id="conch-timeout", sandbox_runtime="conch"),
    )
    assert ref.phase.value == "ready"
    await manager.exec_background_in_sandbox(
        "conch-timeout",
        SandboxBackgroundExecRequest(
            command=["sleep", "60"], job_id="restart-job", timeout_seconds=0.2,
        ),
    )
    restarted = await manager.restart_sandbox("conch-timeout")
    assert restarted.phase.value == "ready"
    assert runtime.recreated == ["conch-timeout"]
    await asyncio.sleep(0.25)
    assert runtime.killed == []


def test_background_timeout_must_be_positive():
    with pytest.raises(ValidationError):
        BackgroundExecRequest(command=["true"], timeout_seconds=0)
    with pytest.raises(ValidationError):
        BackgroundExecRequest(command=["true"], timeout_seconds=-1)


@pytest.mark.asyncio
async def test_signaled_but_running_kill_keeps_timeout_guard(tmp_path):
    runtime = SignaledRuntime()
    manager = await _manager(tmp_path, runtime)
    await manager.exec_background_in_sandbox(
        "timeout-sb",
        SandboxBackgroundExecRequest(
            command=["sleep", "60"], job_id="soft-job", timeout_seconds=0.2,
        ),
    )
    result = await manager.kill_background_job_in_sandbox(
        "timeout-sb", "soft-job", signal=15,
    )
    assert result.killed is True
    assert result.exit_code is None
    await asyncio.wait_for(runtime.kill_event.wait(), timeout=1.0)
    assert runtime.killed == [("soft-job", 15), ("soft-job", 9)]


@pytest.mark.asyncio
async def test_confirmed_exit_kill_cancels_timeout_guard(tmp_path):
    runtime = ExitConfirmedRuntime()
    manager = await _manager(tmp_path, runtime)
    await manager.exec_background_in_sandbox(
        "timeout-sb",
        SandboxBackgroundExecRequest(
            command=["sleep", "60"], job_id="exited-job", timeout_seconds=0.2,
        ),
    )
    result = await manager.kill_background_job_in_sandbox(
        "timeout-sb", "exited-job", signal=15,
    )
    assert result.exit_code == -15
    await asyncio.sleep(0.25)
    assert runtime.killed == [("exited-job", 15)]


@pytest.mark.asyncio
async def test_stop_failure_keeps_timeout_guard(tmp_path):
    runtime = StopFailingRuntime()
    manager = await _manager(tmp_path, runtime)
    await manager.exec_background_in_sandbox(
        "timeout-sb",
        SandboxBackgroundExecRequest(
            command=["sleep", "60"], job_id="stop-job", timeout_seconds=0.2,
        ),
    )
    with pytest.raises(RuntimeError, match="stop failed"):
        await manager.stop_sandbox("timeout-sb")
    await asyncio.wait_for(runtime.kill_event.wait(), timeout=1.0)
    assert runtime.killed == [("stop-job", 9)]


@pytest.mark.asyncio
async def test_delete_cleanup_failure_keeps_timeout_guard(tmp_path):
    runtime = CleanupFailingRuntime()
    manager = await _manager(tmp_path, runtime)
    await manager.exec_background_in_sandbox(
        "timeout-sb",
        SandboxBackgroundExecRequest(
            command=["sleep", "60"], job_id="delete-job", timeout_seconds=0.2,
        ),
    )
    with pytest.raises(RuntimeError, match="cleanup failed"):
        await manager.delete_sandbox("timeout-sb")
    await asyncio.wait_for(runtime.kill_event.wait(), timeout=1.0)
    assert runtime.killed == [("delete-job", 9)]


@pytest.mark.asyncio
async def test_conch_restart_prepare_failure_keeps_timeout_guard(tmp_path, monkeypatch):
    runtime = FakeConchRuntime()
    manager = SandboxManager(
        runtime=FakeRuntime(),
        policy_engine=PolicyEngine(policies_dir=tmp_path / "policies"),
        audit_logger=Mock(),
        state_dir=tmp_path / "state",
    )
    setattr(manager, "_conch_runtime", runtime)
    await manager.create_sandbox(
        SandboxSpec(sandbox_id="conch-timeout", sandbox_runtime="conch"),
    )
    await manager.exec_background_in_sandbox(
        "conch-timeout",
        SandboxBackgroundExecRequest(
            command=["sleep", "60"], job_id="prepare-job", timeout_seconds=0.2,
        ),
    )
    manager._policies.pop("conch-timeout", None)
    monkeypatch.setattr(
        manager.policy_engine,
        "get_sandbox_policy_path",
        lambda _sandbox_id: None,
    )
    with pytest.raises(SandboxStateError, match="No policy found"):
        await manager.restart_sandbox("conch-timeout")
    await asyncio.wait_for(runtime.kill_event.wait(), timeout=1.0)
    assert runtime.killed == [("prepare-job", 9)]


@pytest.mark.asyncio
async def test_replaced_timeout_task_keeps_new_registration(tmp_path):
    runtime = FakeRuntime()
    manager = await _manager(tmp_path, runtime)
    key = ("timeout-sb", "reuse-job")
    manager._schedule_background_timeout("timeout-sb", "reuse-job", 5.0, runtime)
    old_task = manager._background_timeout_tasks[key]
    manager._schedule_background_timeout("timeout-sb", "reuse-job", 5.0, runtime)
    new_task = manager._background_timeout_tasks[key]
    assert new_task is not old_task
    await asyncio.sleep(0)
    await asyncio.sleep(0)
    assert manager._background_timeout_tasks.get(key) is new_task
    manager._cancel_background_timeouts("timeout-sb", "reuse-job")
    await asyncio.gather(old_task, new_task, return_exceptions=True)
    assert key not in manager._background_timeout_tasks
    assert old_task.done()
    assert new_task.done()


@pytest.mark.asyncio
async def test_request_model_has_no_timeout_side_effect(tmp_path):
    runtime = FakeRuntime()
    manager = await _manager(tmp_path, runtime)
    BackgroundExecRequest(
        command=["sleep", "60"],
        job_id="independent-job",
        timeout_seconds=1,
    )
    await manager.exec_background_in_sandbox(
        "timeout-sb",
        SandboxBackgroundExecRequest(
            command=["sleep", "60"], job_id="independent-job",
        ),
    )
    assert ("timeout-sb", "independent-job") not in manager._background_timeout_tasks
    await asyncio.sleep(0.05)
    assert runtime.killed == []


@pytest.mark.asyncio
async def test_http_route_forwards_timeout_to_manager(tmp_path, monkeypatch):
    runtime = FakeRuntime()
    manager = await _manager(tmp_path, runtime)
    monkeypatch.setattr(sandbox_routes, "_mgr", lambda: manager)
    app = FastAPI()
    app.add_middleware(BearerTokenAuthMiddleware)
    app.include_router(sandbox_routes.router, prefix="/api/v1")

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/api/v1/sandboxes/timeout-sb/exec_background",
            json={
                "command": ["sleep", "60"],
                "job_id": "route-job",
                "timeout_seconds": 1,
            },
        )
        no_timeout_response = await client.post(
            "/api/v1/sandboxes/timeout-sb/exec_background",
            json={
                "command": ["sleep", "60"],
                "job_id": "no-timeout-job",
            },
        )

    assert response.status_code == 200
    assert response.json()["job_id"] == "route-job"
    assert no_timeout_response.status_code == 200
    assert no_timeout_response.json()["job_id"] == "no-timeout-job"
    await asyncio.wait_for(runtime.kill_event.wait(), timeout=2.0)
    await asyncio.sleep(0.05)
    assert runtime.killed == [("route-job", 9)]

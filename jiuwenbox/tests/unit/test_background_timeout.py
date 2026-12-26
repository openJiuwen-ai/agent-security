# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Background exec timeout_seconds is enforced by killing the job."""

from __future__ import annotations

import asyncio
from unittest.mock import Mock

import pytest
from pydantic import ValidationError

from jiuwenbox.models.sandbox import (
    BackgroundExecRequest,
    BackgroundExecResult,
    KillBackgroundJobResult,
    SandboxSpec,
)
from jiuwenbox.server.policy_engine import PolicyEngine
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

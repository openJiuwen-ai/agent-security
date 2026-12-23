# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Lite engine must not raise when the host env allowlist is invalid."""

import sys
from types import SimpleNamespace

import pytest

from jiuwenbox.enclio import (
    CommandRequest,
    Deployment,
    LiteSandboxEngine,
    Mount,
    RunResult,
    SandboxPolicy,
)
from jiuwenbox.server.environment import ENV_ALLOWLIST


@pytest.fixture
def engine(monkeypatch):
    import jiuwenbox.enclio._engine as module

    engine = LiteSandboxEngine(Deployment(
        runtime_mounts=(Mount("/usr", "/usr", mode="ro"),), python=sys.executable, max_concurrent=1,
    ))
    monkeypatch.setattr(module, "platform", SimpleNamespace(system=lambda: "Linux", machine=lambda: "test"))
    monkeypatch.setattr(engine, "_compile", lambda *_: "")
    return engine


@pytest.mark.asyncio
async def test_invalid_env_allowlist_does_not_break_lite_entry(engine, monkeypatch):
    monkeypatch.setenv(ENV_ALLOWLIST, "invalid-json")
    monkeypatch.setenv("HOME", "/home/tester")
    seen = {}

    async def execute(payload, data, stop):
        seen.update(payload["environment"])
        return RunResult(payload["id"], "exited", exit_code=0)

    monkeypatch.setattr(engine, "_execute", execute)
    result = await engine.run(
        SandboxPolicy(environment={"KEEP": "policy"}),
        CommandRequest(("/bin/true",)),
    )

    assert (result.status, result.exit_code) == ("exited", 0)
    assert seen["HOME"] == "/home/tester"
    assert seen["KEEP"] == "policy"
    assert ENV_ALLOWLIST not in seen


@pytest.mark.asyncio
async def test_policy_home_is_not_overridden_by_host_home(engine, monkeypatch):
    monkeypatch.setenv(ENV_ALLOWLIST, "invalid-json")
    monkeypatch.setenv("HOME", "/home/tester")
    seen = {}

    async def execute(payload, data, stop):
        seen.update(payload["environment"])
        return RunResult(payload["id"], "exited", exit_code=0)

    monkeypatch.setattr(engine, "_execute", execute)
    result = await engine.run(
        SandboxPolicy(environment={"HOME": "/policy-home"}),
        CommandRequest(("/bin/true",)),
    )

    assert (result.status, result.exit_code) == ("exited", 0)
    assert seen["HOME"] == "/policy-home"

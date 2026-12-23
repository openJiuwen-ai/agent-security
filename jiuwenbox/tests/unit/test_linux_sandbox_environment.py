# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Regression tests for the Linux sandbox environment boundary."""

from __future__ import annotations

import json

from jiuwenbox.server.environment import ENV_ALLOWLIST
from jiuwenbox.server.runtime.process import _sandbox_process_env


def test_sandbox_process_env_uses_host_allowlist(monkeypatch) -> None:
    monkeypatch.setenv(ENV_ALLOWLIST, '["TOOL_ALLOWED"]')
    monkeypatch.setenv("TOOL_ALLOWED", "allowed")
    monkeypatch.setenv("UNDECLARED_SECRET", "host-secret")
    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")
    monkeypatch.setenv("PYTHONPATH", "/tmp/evil")
    monkeypatch.setenv("HOME", "/home/service")
    monkeypatch.setenv("JIUWENBOX_API_TOKEN", "service-token")

    env = _sandbox_process_env()

    assert env["TOOL_ALLOWED"] == "allowed"
    assert env["HOME"] == "/home/service"
    assert "UNDECLARED_SECRET" not in env
    assert "LD_PRELOAD" not in env
    assert "PYTHONPATH" not in env
    assert "JIUWENBOX_API_TOKEN" not in env


def test_sandbox_process_env_override_still_strips_credentials(monkeypatch) -> None:
    monkeypatch.delenv(ENV_ALLOWLIST, raising=False)
    nested = json.dumps({"JIUWENBOX_API_TOKEN": "nested-secret", "KEEP": "1"})
    env = _sandbox_process_env({
        "HOME": "/request-home",
        "JIUWENBOX_API_TOKEN": "request-secret",
        "JIUWENBOX_INJECT_ENV": nested,
    })

    assert env["HOME"] == "/request-home"
    assert "JIUWENBOX_API_TOKEN" not in env
    assert json.loads(env["JIUWENBOX_INJECT_ENV"]) == {"KEEP": "1"}


def test_sandbox_process_env_preserves_fastpath_controls(monkeypatch) -> None:
    monkeypatch.delenv(ENV_ALLOWLIST, raising=False)
    monkeypatch.setenv("JIUWENBOX_PYTHON_FASTPATH", "0")
    monkeypatch.setenv("JIUWENBOX_PYTHON_FASTPATH_WORKERS", "1")
    monkeypatch.setenv("JIUWENBOX_PYTHON_FASTPATH_IDLE_TIMEOUT", "45")
    monkeypatch.setenv("JIUWENBOX_PYTHON_FASTPATH_SCRIPT", "0")
    monkeypatch.setenv("JIUWENBOX_UPSTREAM_PROXY", "http://proxy.invalid")

    env = _sandbox_process_env()

    assert env["JIUWENBOX_PYTHON_FASTPATH"] == "0"
    assert env["JIUWENBOX_PYTHON_FASTPATH_WORKERS"] == "1"
    assert env["JIUWENBOX_PYTHON_FASTPATH_IDLE_TIMEOUT"] == "45"
    assert env["JIUWENBOX_PYTHON_FASTPATH_SCRIPT"] == "0"
    assert "JIUWENBOX_UPSTREAM_PROXY" not in env

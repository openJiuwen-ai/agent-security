# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Unit tests for the runtime capability probe (``GET /api/v1/capabilities``)."""

from __future__ import annotations

import sys

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from jiuwenbox.server.routes import capabilities as caps_route
from jiuwenbox.server.runtime.capabilities import RuntimeCapabilities
from jiuwenbox.server.runtime.registry import runtime_names

CAPABILITY_FLAGS = (
    "local_pid",
    "background_jobs",
    "fast_file_io",
    "recursive_search",
    "live_policy_update",
    "network_identity",
    "filesystem_acl",
    "process_tree_containment",
    "egress_filter",
    "soft_delete",
)


class _StubAdapter:
    runtime_name = "bubblewrap"

    @staticmethod
    def capabilities() -> RuntimeCapabilities:
        return RuntimeCapabilities(
            runtime_name="bubblewrap",
            local_pid=True,
            filesystem_acl=True,
            notes=("stub",),
        )


def _make_client() -> TestClient:
    app = FastAPI()
    app.include_router(caps_route.router, prefix="/api/v1")
    return TestClient(app)


def test_capabilities_reports_available_and_unavailable_runtimes(monkeypatch):
    monkeypatch.setattr(caps_route, "runtime_names", lambda: ("bubblewrap", "conch"))
    monkeypatch.setattr(caps_route, "platform_default_runtime", lambda: "bubblewrap")
    monkeypatch.setattr(caps_route, "verify_runtime_available", lambda name: name == "bubblewrap")
    monkeypatch.setattr(caps_route, "get_runtime", lambda name: _StubAdapter())

    resp = _make_client().get("/api/v1/capabilities")
    assert resp.status_code == 200
    body = resp.json()
    assert body["default_runtime"] == "bubblewrap"
    assert [item["name"] for item in body["runtimes"]] == ["bubblewrap", "conch"]
    available, missing = body["runtimes"]
    assert available["available"] is True
    flags = available["capabilities"]
    assert flags["runtime_name"] == "bubblewrap"
    assert flags["local_pid"] is True
    assert flags["filesystem_acl"] is True
    assert flags["soft_delete"] is False
    assert flags["notes"] == ["stub"]
    assert set(CAPABILITY_FLAGS) <= set(flags)
    assert missing == {"name": "conch", "available": False, "capabilities": None}


def test_capabilities_probe_failure_is_reported(monkeypatch):
    def _boom(name):
        raise RuntimeError("adapter init failed")

    monkeypatch.setattr(caps_route, "runtime_names", lambda: ("lite",))
    monkeypatch.setattr(caps_route, "platform_default_runtime", lambda: "bubblewrap")
    monkeypatch.setattr(caps_route, "verify_runtime_available", lambda name: True)
    monkeypatch.setattr(caps_route, "get_runtime", _boom)

    body = _make_client().get("/api/v1/capabilities").json()
    entry = body["runtimes"][0]
    assert entry["name"] == "lite"
    assert entry["available"] is False
    assert entry["capabilities"] is None
    assert "adapter init failed" in entry["error"]


def test_runtime_names_lists_registry_entries():
    names = runtime_names()
    assert {"bubblewrap", "windows", "lite", "conch"} <= set(names)


@pytest.mark.skipif(sys.platform == "win32", reason="bubblewrap adapter imports POSIX modules")
def test_bubblewrap_runtime_declares_capabilities():
    from jiuwenbox.server.runtime.process import ProcessRuntime

    caps = ProcessRuntime().capabilities()
    assert caps.runtime_name == "bubblewrap"
    assert caps.local_pid is True
    assert caps.background_jobs is True
    assert caps.fast_file_io is True
    assert caps.recursive_search is True
    assert caps.network_identity is True
    assert caps.filesystem_acl is True
    assert caps.process_tree_containment is True
    assert caps.egress_filter is True
    assert caps.soft_delete is False
    assert caps.live_policy_update is False


@pytest.mark.skipif(sys.platform == "win32", reason="lite adapter targets Linux hosts")
def test_lite_runtime_declares_capabilities():
    from jiuwenbox.server.runtime.lite import LiteRuntime

    caps = LiteRuntime().capabilities()
    assert caps.runtime_name == "lite"
    assert caps.recursive_search is True
    assert caps.filesystem_acl is True
    assert caps.egress_filter is True
    assert caps.background_jobs is False
    assert caps.local_pid is False
    assert caps.soft_delete is False


@pytest.mark.skipif(sys.platform == "win32", reason="bubblewrap adapter imports POSIX modules")
def test_capabilities_endpoint_on_real_registry():
    from jiuwenbox.server.runtime.registry import platform_default_runtime, reset_registry

    reset_registry()
    try:
        body = _make_client().get("/api/v1/capabilities").json()
    finally:
        reset_registry()
    default = platform_default_runtime()
    assert body["default_runtime"] == default
    by_name = {item["name"]: item for item in body["runtimes"]}
    assert by_name[default]["available"] is True
    assert by_name[default]["capabilities"]["runtime_name"] == default

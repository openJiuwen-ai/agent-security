import json
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from unittest.mock import Mock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from jiuwenbox.server.routes.sandbox import router
from jiuwenbox.server.sandbox_manager import PolicyValidationError, SandboxManager

if sys.platform != "linux":
    pytest.skip("Linux-only tests", allow_module_level=True)

from jiuwenbox.server.runtime.process import ProcessRuntime


def _runtime(stderr=""):
    rt = object.__new__(ProcessRuntime)
    rt.exec = rt._exec_via_daemon

    rt._control_socket_host_path = Mock(return_value=Path("/tmp/test.sock"))
    rt._daemon_ipc_available = Mock(return_value=True)
    rt._cgroup_oom_kill_count = Mock(return_value=0)
    rt._connect_daemon_socket = Mock(return_value=Mock())
    rt._use_python_fastpath = Mock(return_value=True)
    rt._send_request_blob = Mock()

    if stderr:
        rt._read_response_blob = Mock(
            return_value={
                "stdout": "abc",
                "stderr": stderr,
                "exit_code": 3,
                "stdout_dropped_bytes": 13,
                "stderr_dropped_bytes": 0,
            }
        )
    else:
        rt._read_response_blob = Mock(
            return_value={
                "stdout": "abc",
                "stderr": "",
                "exit_code": 3,
            }
        )

    return rt


@pytest.fixture
def make_client(monkeypatch):
    def _make(runtime_name="process", stderr=""):
        app = FastAPI()
        app.include_router(router)
        rt = _runtime(stderr)
        mgr = object.__new__(SandboxManager)
        mgr._is_sandbox_ready_for_restart = Mock(return_value=True)

        @asynccontextmanager
        async def _track(sid, *a, **kw):
            yield None, rt, runtime_name

        mgr._track_active_op = _track
        mgr.audit = Mock()
        monkeypatch.setattr("jiuwenbox.server.routes.sandbox._mgr", lambda: mgr)
        return TestClient(app), rt, mgr

    return _make


URL = "/sandboxes/s1/exec"
PAYLOAD = {"command": ["echo", "hi"], "stdin": "in"}


def test_exec_with_output_tail_bytes(make_client):
    client, rt, _ = make_client(stderr="daemon IPC unavailable")
    response = client.post(URL, json={**PAYLOAD, "output_tail_bytes": 1024})

    assert response.status_code == 200
    header = json.loads(rt._send_request_blob.call_args.args[1])
    assert header.get("output_tail_bytes") == 1024
    assert "python_fastpath" not in header
    assert rt._send_request_blob.call_args.args[2] == b"in"
    assert rt._send_request_blob.call_count == 1

    body = response.json()
    assert body["stdout_dropped_bytes"] == 13
    assert body["stderr_dropped_bytes"] == 0


def test_exec_default_python_fastpath(make_client):
    client, rt, _ = make_client(stderr="")
    response = client.post(URL, json=PAYLOAD)

    assert response.status_code == 200
    header = json.loads(rt._send_request_blob.call_args.args[1])
    assert header.get("python_fastpath") is True
    assert "output_tail_bytes" not in header
    assert rt._send_request_blob.call_count == 1

    body = response.json()
    assert "stdout_dropped_bytes" not in body
    assert "stderr_dropped_bytes" not in body


@pytest.mark.parametrize("value", [0, True, "123", 4194305])
def test_exec_invalid_output_tail_bytes(make_client, value):
    client, rt, _ = make_client(stderr="")
    response = client.post(URL, json={**PAYLOAD, "output_tail_bytes": value})

    assert response.status_code == 422
    rt._send_request_blob.assert_not_called()


def test_exec_lite_runtime_rejected(make_client):
    client, rt, _ = make_client(runtime_name="lite")
    with pytest.raises(PolicyValidationError):
        client.post(URL, json={**PAYLOAD, "output_tail_bytes": 1024})
    rt._send_request_blob.assert_not_called()

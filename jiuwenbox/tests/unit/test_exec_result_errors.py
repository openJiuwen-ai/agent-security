# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Structured ExecResult error fields distinguish command failures from sandbox faults."""

from __future__ import annotations

import os
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from jiuwenbox.enclio import RunResult
from jiuwenbox.models.sandbox import (
    EXEC_ERROR_IPC_TIMEOUT,
    EXEC_ERROR_IPC_TRANSPORT,
    EXEC_ERROR_OUTPUT_TOO_LARGE,
    EXEC_ERROR_TIMEOUT,
    ExecResult,
)
from jiuwenbox.server import sandbox_manager as manager_mod
from jiuwenbox.server.runtime import process as process_mod
from jiuwenbox.server.runtime.base import RuntimeExecRequest, RuntimeFileOpResult
from jiuwenbox.server.runtime.errors import SandboxStateError
from jiuwenbox.server.runtime.lite import (
    _map_file_error,
    _map_list_result,
    _map_write_error,
    to_exec_result,
)
from jiuwenbox.server.runtime.process import FrameTooLargeError, ProcessRuntime
from jiuwenbox.server.runtime.windows.runtime import WindowsRuntime
from jiuwenbox.supervisor import sandbox_daemon as daemon_mod
from jiuwenbox.supervisor import win_exec as win_exec_mod


class _FakeSocket:
    @staticmethod
    def settimeout(_timeout):
        return None

    @staticmethod
    def shutdown(_how):
        return None

    @staticmethod
    def close():
        return None


def _blocking_process_exec(monkeypatch, response: dict) -> ExecResult:
    runtime = ProcessRuntime()
    monkeypatch.setattr(runtime, "_use_python_fastpath", lambda *_args: False)
    monkeypatch.setattr(runtime, "_connect_daemon_socket", lambda _path: _FakeSocket())
    monkeypatch.setattr(runtime, "_send_request_blob", lambda *_args: None)
    monkeypatch.setattr(runtime, "_read_response_blob", lambda _sock: dict(response))
    call_cls = getattr(process_mod, "_DaemonExecCall")
    call = call_cls(
        socket_path=Path("/tmp/unused.sock"),
        sandbox_id="sb-1",
        command=["true"],
        env=None,
        workdir=None,
        stdin_bytes=None,
        timeout=None,
    )
    return getattr(runtime, "_exec_via_daemon_blocking")(call)


def test_exec_result_defaults_and_serialization():
    result = ExecResult(exit_code=1, stderr="boom")
    assert result.error is None
    assert result.timed_out is False
    payload = result.model_dump()
    assert payload["error"] is None
    assert payload["timed_out"] is False


@pytest.mark.parametrize(
    "response,expected_error,expected_timed_out",
    [
        ({"exit_code": 0, "stdout": "ok", "stderr": ""}, None, False),
        (
            {"exit_code": 124, "stdout": "", "stderr": "Command timed out", "error": "timeout"},
            "timeout",
            True,
        ),
        (
            {"exit_code": 127, "stdout": "", "stderr": "failed to spawn", "error": "spawn_failed"},
            "spawn_failed",
            False,
        ),
    ],
)
def test_daemon_response_error_is_propagated(monkeypatch, response, expected_error, expected_timed_out):
    result = _blocking_process_exec(monkeypatch, response)
    assert result.error == expected_error
    assert result.timed_out is expected_timed_out


@pytest.mark.asyncio
async def test_daemon_unavailable_has_structured_error(monkeypatch):
    runtime = ProcessRuntime()
    monkeypatch.setattr(runtime, "_control_socket_host_path", lambda _sid: None)
    result = await runtime.exec("sb-1", RuntimeExecRequest(command=["true"]))
    assert result.exit_code == 1
    assert result.error == "ipc_unavailable"
    assert result.timed_out is False


def test_ipc_retry_predicate_uses_structured_error():
    predicate = getattr(manager_mod, "_is_daemon_ipc_exec_failure")
    assert predicate(ExecResult(exit_code=1, error="ipc_unavailable")) is True
    assert predicate(ExecResult(exit_code=124, error="ipc_timeout")) is True
    assert predicate(ExecResult(exit_code=1, error="ipc_transport_error")) is False
    assert predicate(ExecResult(exit_code=1, stderr="daemon IPC timeout")) is False


def test_lite_timeout_and_spawn_failure_are_structured():
    timed_out = to_exec_result(RunResult("r", "timed_out"))
    assert (timed_out.exit_code, timed_out.error, timed_out.timed_out) == (124, "timeout", True)

    spawn = to_exec_result(
        RunResult(
            "r",
            "setup_error",
            error_stage="cwd",
            error_code="workdir_not_found",
            command_started=False,
            cleanup_complete=True,
        )
    )
    assert (spawn.exit_code, spawn.error, spawn.timed_out) == (127, "spawn_failed", False)


def test_lite_output_limit_preserves_partial_output_and_classifies():
    result = to_exec_result(
        RunResult(
            "r",
            "resource_limit",
            exit_code=0,
            stdout=b"partial-out",
            stderr=b"partial-err",
            limit_reason="output",
            cleanup_complete=True,
        )
    )
    assert result.exit_code == 0
    assert result.stdout == "partial-out"
    assert result.stderr == "partial-err"
    assert result.error == EXEC_ERROR_OUTPUT_TOO_LARGE
    assert result.timed_out is False


@pytest.mark.parametrize(
    "result",
    [
        RunResult(
            "r",
            "resource_limit",
            stdout=b"partial",
            limit_reason="oom",
            cleanup_complete=True,
        ),
        RunResult(
            "r",
            "resource_limit",
            stdout=b"partial",
            limit_reason="output",
            cleanup_complete=False,
        ),
    ],
)
def test_lite_non_output_or_unconfirmed_resource_limit_still_raises(result):
    with pytest.raises(SandboxStateError):
        to_exec_result(result)


def _load_worker_namespace() -> dict:
    namespace = {"__name__": "test_worker"}
    exec(compile(daemon_mod.FORKSERVER_WORKER_SOURCE, "<worker>", "exec"), namespace)
    return namespace


@pytest.mark.skipif(sys.platform != "linux", reason="fork-based worker test")
def test_worker_run_child_returns_real_timeout_flag():
    run_child = _load_worker_namespace()["_run_child"]

    timeout_code = "import time\ntime.sleep(5)\n"
    rc, _out, err, timed_out = run_child(timeout_code, b"", None, {}, 0.1, -1, None)
    assert (rc, timed_out) == (124, True)
    assert b"Command timed out" in err

    self_exit = "import os; os.write(2, b'Command timed out' + bytes([10])); os._exit(124)"
    rc, _out, err, timed_out = run_child(self_exit, b"", None, {}, 2.0, -1, None)
    assert (rc, timed_out) == (124, False)
    assert b"Command timed out" in err


@pytest.mark.skipif(sys.platform != "linux", reason="fork-based worker test")
def test_worker_run_child_workdir_valid_and_missing(tmp_path):
    namespace = _load_worker_namespace()
    run_child = namespace["_run_child"]
    marker = tmp_path / "cwd.txt"
    code = (
        "import os\n"
        "from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text(os.getcwd())\n"
    )
    rc, out, err, timed_out = run_child(code, b"", str(tmp_path), {}, 2.0, -1, None)
    assert (rc, out, err, timed_out) == (0, b"", b"", False)
    assert marker.read_text() == str(tmp_path)

    missing_marker = tmp_path / "spawned.txt"
    failing_code = f"from pathlib import Path; Path({str(missing_marker)!r}).write_text('ran')"
    rc, out, err, timed_out = run_child(
        failing_code, b"", str(tmp_path / "missing"), {}, 2.0, -1, None
    )
    assert rc == 127
    assert out == b""
    assert timed_out is False
    assert b"failed to spawn command" in err
    assert not missing_marker.exists()


@pytest.mark.skipif(sys.platform != "linux", reason="fork-based worker test")
def test_fork_worker_missing_workdir_returns_spawn_failed_without_execution(tmp_path, monkeypatch):
    monkeypatch.setenv("JIUWENBOX_PYTHON_FASTPATH_WORKERS", "1")
    getattr(daemon_mod, "_load_deferred_modules")()
    pool = daemon_mod.ForkServerPool()
    request_cls = getattr(daemon_mod, "_FastPathRequest")
    marker = tmp_path / "ran.txt"
    try:
        missing_response = pool.submit(request_cls(
            code=f"from pathlib import Path; Path({str(marker)!r}).write_text('ran')",
            stdin_bytes=None,
            workdir=str(tmp_path / "missing"),
            env_overrides=None,
            timeout=2.0,
            plan=None,
        ))
        assert missing_response.get("error") == "spawn_failed"
        assert missing_response.get("exit_code") == 127
        assert not marker.exists()

        cwd_marker = tmp_path / "cwd.txt"
        valid_response = pool.submit(request_cls(
            code=(
                "import os; from pathlib import Path; "
                "Path('cwd.txt').write_text(os.getcwd())"
            ),
            stdin_bytes=None,
            workdir=str(tmp_path),
            env_overrides=None,
            timeout=2.0,
            plan=None,
        ))
        assert valid_response.get("exit_code") == 0
        assert cwd_marker.read_text() == str(tmp_path)

        inherited_response = pool.submit(request_cls(
            code="import os; print(os.getcwd(), end='')",
            stdin_bytes=None,
            workdir=None,
            env_overrides=None,
            timeout=2.0,
            plan=None,
        ))
        assert inherited_response.get("exit_code") == 0
        assert inherited_response.get("stdout") == os.getcwd()
    finally:
        pool.shutdown()


@pytest.mark.skipif(sys.platform != "linux", reason="fork-based worker test")
def test_fork_worker_restore_cwd_failure_retires_worker(tmp_path, monkeypatch):
    base = tmp_path / "base"
    work = tmp_path / "work"
    moved = tmp_path / "base-moved"
    base.mkdir()
    work.mkdir()
    monkeypatch.chdir(base)
    monkeypatch.setenv("JIUWENBOX_PYTHON_FASTPATH_WORKERS", "1")
    getattr(daemon_mod, "_load_deferred_modules")()
    pool = daemon_mod.ForkServerPool()
    request_cls = getattr(daemon_mod, "_FastPathRequest")
    try:
        first = pool.submit(request_cls(
            code=(
                "import os; "
                f"os.rename({str(base)!r}, {str(moved)!r}); "
                "print(os.getcwd(), end='')"
            ),
            stdin_bytes=None,
            workdir=str(work),
            env_overrides=None,
            timeout=2.0,
            plan=None,
        ))
        assert first.get("exit_code") == 0
        assert first.get("stdout") == str(work)
        assert getattr(pool, "_workers") == []
        os.rename(moved, base)

        second = pool.submit(request_cls(
            code="import os; print(os.getcwd(), end='')",
            stdin_bytes=None,
            workdir=None,
            env_overrides=None,
            timeout=2.0,
            plan=None,
        ))
        assert second.get("exit_code") == 0
        assert second.get("stdout") == str(base)
    finally:
        if moved.exists() and not base.exists():
            os.rename(moved, base)
        pool.shutdown()


@pytest.mark.skipif(sys.platform != "linux", reason="fork-based worker test")
def test_fork_worker_retire_does_not_break_concurrent_response_read(tmp_path, monkeypatch):
    base = tmp_path / "base"
    work = tmp_path / "work"
    moved = tmp_path / "base-moved"
    marker = tmp_path / "executed.txt"
    base.mkdir()
    work.mkdir()
    monkeypatch.chdir(base)
    monkeypatch.setenv("JIUWENBOX_PYTHON_FASTPATH_WORKERS", "1")
    getattr(daemon_mod, "_load_deferred_modules")()
    pool = daemon_mod.ForkServerPool()
    request_cls = getattr(daemon_mod, "_FastPathRequest")
    original_recv_frame = getattr(daemon_mod, "_recv_frame")
    first_header_read = threading.Event()
    allow_body_read = threading.Event()
    recv_calls = 0
    recv_lock = threading.Lock()

    def controlled_recv_frame(sock, max_size):
        nonlocal recv_calls
        with recv_lock:
            recv_calls += 1
            call_index = recv_calls
        if call_index != 1:
            return original_recv_frame(sock, max_size)
        header = getattr(daemon_mod, "_recv_exact")(sock, 4)
        (size,) = struct.unpack(">I", header)
        if size > max_size:
            raise getattr(daemon_mod, "_FrameTooLargeError")(
                f"incoming frame size {size} exceeds limit {max_size}",
            )
        first_header_read.set()
        assert allow_body_read.wait(timeout=5.0)
        return getattr(daemon_mod, "_recv_exact")(sock, size)

    monkeypatch.setattr(daemon_mod, "_recv_frame", controlled_recv_frame)
    first_result = {}
    first_error = {}

    def run_first():
        try:
            first_result["response"] = pool.submit(request_cls(
                code=(
                    "import os; "
                    f"open({str(marker)!r}, 'a').write('x'); "
                    f"os.rename({str(base)!r}, {str(moved)!r}); "
                    "print(os.getcwd(), end='')"
                ),
                stdin_bytes=None,
                workdir=str(work),
                env_overrides=None,
                timeout=2.0,
                plan=None,
            ))
        except Exception as exc:  # pragma: no cover - failure diagnostics
            first_error["exc"] = exc

    first_thread = threading.Thread(target=run_first)
    first_thread.start()
    try:
        assert first_header_read.wait(timeout=5.0)
        workers = getattr(pool, "_workers")
        assert len(workers) == 1
        dead_proc = workers[0][0]
        deadline = time.monotonic() + 5.0
        while dead_proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.005)
        assert dead_proc.poll() is not None
        os.rename(moved, base)

        second = pool.submit(request_cls(
            code="import os; print(os.getcwd(), end='')",
            stdin_bytes=None,
            workdir=None,
            env_overrides=None,
            timeout=2.0,
            plan=None,
        ))
        assert second.get("exit_code") == 0
        assert second.get("stdout") == str(base)
        allow_body_read.set()
        first_thread.join(timeout=5.0)
        assert not first_thread.is_alive()
        assert "exc" not in first_error, first_error.get("exc")
        first = first_result.get("response")
        assert first is not None
        assert first.get("exit_code") == 0
        assert first.get("stdout") == str(work)
        assert marker.read_text() == "x"
    finally:
        allow_body_read.set()
        first_thread.join(timeout=5.0)
        if moved.exists() and not base.exists():
            os.rename(moved, base)
        pool.shutdown()


@pytest.mark.skipif(sys.platform != "linux", reason="fork-based worker test")
def test_fork_worker_idle_recycle_defers_retiring_response(tmp_path, monkeypatch):
    base = tmp_path / "base"
    work = tmp_path / "work"
    moved = tmp_path / "base-moved"
    marker = tmp_path / "executed.txt"
    base.mkdir()
    work.mkdir()
    monkeypatch.chdir(base)
    monkeypatch.setenv("JIUWENBOX_PYTHON_FASTPATH_WORKERS", "1")
    getattr(daemon_mod, "_load_deferred_modules")()
    pool = daemon_mod.ForkServerPool()
    request_cls = getattr(daemon_mod, "_FastPathRequest")
    original_recv_frame = getattr(daemon_mod, "_recv_frame")
    first_header_read = threading.Event()
    allow_body_read = threading.Event()
    recv_calls = 0
    recv_lock = threading.Lock()

    def controlled_recv_frame(sock, max_size):
        nonlocal recv_calls
        with recv_lock:
            recv_calls += 1
            call_index = recv_calls
        if call_index != 1:
            return original_recv_frame(sock, max_size)
        header = getattr(daemon_mod, "_recv_exact")(sock, 4)
        (size,) = struct.unpack(">I", header)
        if size > max_size:
            raise getattr(daemon_mod, "_FrameTooLargeError")(
                f"incoming frame size {size} exceeds limit {max_size}",
            )
        first_header_read.set()
        assert allow_body_read.wait(timeout=5.0)
        return getattr(daemon_mod, "_recv_exact")(sock, size)

    monkeypatch.setattr(daemon_mod, "_recv_frame", controlled_recv_frame)
    first_result = {}
    first_error = {}

    def run_first():
        try:
            first_result["response"] = pool.submit(request_cls(
                code=(
                    "import os; "
                    f"open({str(marker)!r}, 'a').write('x'); "
                    f"os.rename({str(base)!r}, {str(moved)!r}); "
                    "print(os.getcwd(), end='')"
                ),
                stdin_bytes=None,
                workdir=str(work),
                env_overrides=None,
                timeout=2.0,
                plan=None,
            ))
        except Exception as exc:  # pragma: no cover - failure diagnostics
            first_error["exc"] = exc

    first_thread = threading.Thread(target=run_first)
    first_thread.start()
    try:
        assert first_header_read.wait(timeout=5.0)
        workers = getattr(pool, "_workers")
        assert len(workers) == 1
        dead_proc = workers[0][0]
        deadline = time.monotonic() + 5.0
        while dead_proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.005)
        assert dead_proc.poll() is not None

        getattr(pool, "_recycle_idle")(3600.0)
        assert len(getattr(pool, "_workers")) == 1
        os.rename(moved, base)
        allow_body_read.set()
        first_thread.join(timeout=5.0)
        assert not first_thread.is_alive()
        assert "exc" not in first_error, first_error.get("exc")
        first = first_result.get("response")
        assert first is not None
        assert first.get("exit_code") == 0
        assert first.get("stdout") == str(work)
        assert marker.read_text() == "x"
    finally:
        allow_body_read.set()
        first_thread.join(timeout=5.0)
        if moved.exists() and not base.exists():
            os.rename(moved, base)
        pool.shutdown()


def test_fastpath_plan_accepts_valid_and_rejects_missing_workdir(tmp_path):
    fastpath_plan = getattr(daemon_mod, "_fastpath_plan")
    command = ["python3", "-c", "print('ok')"]
    assert fastpath_plan(command, {}) == {"mode": "code", "code": "print('ok')"}
    assert fastpath_plan(command, {"workdir": str(tmp_path)}) == {
        "mode": "code",
        "code": "print('ok')",
    }
    assert fastpath_plan(
        command, {"workdir": str(tmp_path / "missing")}
    ) is None


def test_fastpath_exec_falls_back_when_workdir_missing(monkeypatch, tmp_path):
    fork_pool = getattr(daemon_mod, "_FORK_POOL")
    submitted = []
    reasons = []
    monkeypatch.setattr(fork_pool, "submit", lambda request: submitted.append(request))
    monkeypatch.setattr(
        fork_pool.stats, "record_fallback", lambda reason: reasons.append(reason),
    )
    try_fastpath_exec = getattr(daemon_mod, "_try_fastpath_exec")
    handled = try_fastpath_exec(
        None,
        ["python3", "-c", "print(1)"],
        {"workdir": str(tmp_path / "missing")},
        b"",
    )
    assert handled is False
    assert submitted == []
    assert reasons == ["not_eligible"]


def test_fastpath_worker_spawn_failure_preserves_structured_error_without_replay(monkeypatch):
    sent = []
    reasons = []
    fork_pool = getattr(daemon_mod, "_FORK_POOL")
    monkeypatch.setattr(
        fork_pool,
        "submit",
        lambda _request: {
            "exit_code": 127,
            "stdout": "",
            "stderr": "failed to spawn command: missing workdir",
            "error": "spawn_failed",
        },
    )
    monkeypatch.setattr(
        fork_pool.stats, "record_fallback", lambda reason: reasons.append(reason),
    )
    monkeypatch.setattr(
        daemon_mod,
        "_send_response",
        lambda _conn, response: sent.append(response),
    )
    try_fastpath_exec = getattr(daemon_mod, "_try_fastpath_exec")
    handled = try_fastpath_exec(None, ["python3", "-c", "print(1)"], {}, b"")
    assert handled is True
    assert len(sent) == 1
    assert sent[0]["error"] == "spawn_failed"
    assert sent[0]["exit_code"] == 127
    assert sent[0]["ok"] is False
    assert "missing workdir" in sent[0]["stderr"]
    assert reasons == ["spawn_failed"]


def test_fastpath_worker_timeout_preserves_structured_fields(monkeypatch):
    sent = []
    fork_pool = getattr(daemon_mod, "_FORK_POOL")
    monkeypatch.setattr(
        fork_pool,
        "submit",
        lambda _request: {
            "exit_code": 124,
            "stdout": "",
            "stderr": "Command timed out",
            "error": EXEC_ERROR_TIMEOUT,
            "timed_out": True,
        },
    )
    monkeypatch.setattr(
        daemon_mod,
        "_send_response",
        lambda _conn, response: sent.append(response),
    )
    try_fastpath_exec = getattr(daemon_mod, "_try_fastpath_exec")
    handled = try_fastpath_exec(
        None, ["python3", "-c", "print(1)"], {"timeout": 1}, b"",
    )
    assert handled is True
    assert len(sent) == 1
    assert sent[0]["exit_code"] == 124
    assert sent[0]["error"] == EXEC_ERROR_TIMEOUT
    assert sent[0]["timed_out"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "response,expected_error,expected_timed_out",
    [
        (
            {
                "ok": True, "exit_code": 1, "stdout": "", "stderr": "",
                "killed": True, "timed_out": True, "error": EXEC_ERROR_TIMEOUT,
            },
            EXEC_ERROR_TIMEOUT,
            True,
        ),
        (
            {
                "ok": True, "exit_code": 1, "stdout": "", "stderr": "",
                "killed": True, "timed_out": False,
            },
            None,
            False,
        ),
        (
            {"ok": True, "exit_code": 1, "stdout": "", "stderr": "", "killed": True},
            None,
            False,
        ),
    ],
)
async def test_windows_runner_timeout_fields_are_preserved(
    monkeypatch, response, expected_error, expected_timed_out,
):
    runtime = WindowsRuntime.__new__(WindowsRuntime)
    setattr(runtime, "_win_runners", {"sb-1": {"control_port": 1}})
    setattr(runtime, "_win_exec_sem", None)
    setattr(runtime, "_exec_concurrency_limit", 1)
    monkeypatch.setattr(runtime, "_ensure_platform", lambda: None)

    async def fake_roundtrip(*_args, **_kwargs):
        return dict(response)

    monkeypatch.setattr(runtime, "_win_runner_roundtrip", fake_roundtrip)
    result = await runtime.exec("sb-1", RuntimeExecRequest(command=["sleep"]))
    assert result.error == expected_error
    assert result.timed_out is expected_timed_out


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "exc,expected_error,retryable",
    [
        (TimeoutError("read timeout"), EXEC_ERROR_IPC_TIMEOUT, True),
        (ConnectionError("connection reset"), EXEC_ERROR_IPC_TRANSPORT, False),
    ],
)
async def test_process_runtime_ipc_failures_use_shared_retry_codes(
    monkeypatch, exc, expected_error, retryable,
):
    runtime = ProcessRuntime()
    monkeypatch.setattr(runtime, "_control_socket_host_path", lambda _sid: Path("/tmp/unused.sock"))
    monkeypatch.setattr(runtime, "_daemon_ipc_available", lambda _sid: True)

    def _raise(_call):
        raise exc

    monkeypatch.setattr(runtime, "_exec_via_daemon_blocking", _raise)
    result = await runtime.exec("sb-1", RuntimeExecRequest(command=["true"]))
    assert result.error == expected_error
    predicate = getattr(manager_mod, "_is_daemon_ipc_exec_failure")
    assert predicate(result) is retryable


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "exc,expected_error",
    [
        (TimeoutError("read timed out"), EXEC_ERROR_IPC_TIMEOUT),
        (ConnectionError("connection reset"), EXEC_ERROR_IPC_TRANSPORT),
    ],
)
async def test_windows_roundtrip_timeout_and_transport_are_distinct(
    monkeypatch, exc, expected_error,
):
    runtime = WindowsRuntime.__new__(WindowsRuntime)
    setattr(runtime, "_win_runners", {"sb-1": {"control_port": 1}})
    setattr(runtime, "_win_exec_sem", None)
    setattr(runtime, "_exec_concurrency_limit", 1)
    monkeypatch.setattr(runtime, "_ensure_platform", lambda: None)

    def _raise(*_args, **_kwargs):
        raise exc

    monkeypatch.setattr(runtime, "_win_roundtrip_blocking", _raise)
    result = await runtime.exec("sb-1", RuntimeExecRequest(command=["sleep"]))
    assert result.error == expected_error


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "response,expected_error,expected_stderr,expected_stdout,expected_timed_out",
    [
        (
            {
                "ok": False, "exit_code": 127, "error": "spawn_failed",
                "stderr": "failed to spawn command: spawn boom",
            },
            "spawn_failed",
            "failed to spawn command: spawn boom",
            "",
            False,
        ),
        (
            {"ok": False, "error": "io_error", "detail": "disk failure"},
            "io_error",
            "disk failure",
            "",
            False,
        ),
        (
            {
                "ok": True, "exit_code": 0, "stdout": "partial", "stderr": "",
                "error": "output_too_large",
            },
            "output_too_large",
            "",
            "partial",
            False,
        ),
    ],
)
async def test_windows_exec_maps_spawn_io_and_truncation_responses(
    monkeypatch, response, expected_error, expected_stderr, expected_stdout,
    expected_timed_out,
):
    runtime = WindowsRuntime.__new__(WindowsRuntime)
    setattr(runtime, "_win_runners", {"sb-1": {"control_port": 1}})
    setattr(runtime, "_win_exec_sem", None)
    setattr(runtime, "_exec_concurrency_limit", 1)
    monkeypatch.setattr(runtime, "_ensure_platform", lambda: None)

    async def fake_roundtrip(*_args, **_kwargs):
        return dict(response)

    monkeypatch.setattr(runtime, "_win_runner_roundtrip", fake_roundtrip)
    result = await runtime.exec("sb-1", RuntimeExecRequest(command=["cmd"]))
    assert result.error == expected_error
    assert result.stderr == expected_stderr
    assert result.stdout == expected_stdout
    assert result.timed_out is expected_timed_out


def test_windows_runner_process_creation_failure_returns_spawn_failed(monkeypatch):
    import ctypes
    from ctypes import wintypes

    from jiuwenbox.supervisor import win_job

    def fake_create_pipe(read_ref, write_ref, _sa, _size):
        ctypes.cast(read_ref, ctypes.POINTER(wintypes.HANDLE)).contents.value = 101
        ctypes.cast(write_ref, ctypes.POINTER(wintypes.HANDLE)).contents.value = 102

    def fake_close_handle(_handle):
        return True

    fake_kernel32 = SimpleNamespace(
        CreatePipe=fake_create_pipe,
        CloseHandle=fake_close_handle,
    )
    sent: list[dict] = []
    monkeypatch.setattr(win_exec_mod, "get_kernel32", lambda: fake_kernel32)
    monkeypatch.setattr(win_exec_mod, "prepare_windows_shell_command", lambda cmd: cmd)
    monkeypatch.setattr(win_exec_mod, "_clear_inherit", lambda _handle: None)
    monkeypatch.setattr(win_exec_mod, "_exec_peer_disconnected", lambda _stream: False)
    monkeypatch.setattr(win_exec_mod, "_get_runner_primary_token", lambda: 55)
    monkeypatch.setattr(
        win_exec_mod,
        "_create_process_as_user",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("spawn boom")),
    )
    monkeypatch.setattr(win_exec_mod, "_push_log", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        win_exec_mod, "_send_response", lambda _stream, payload: sent.append(payload),
    )
    monkeypatch.setattr(win_job, "create_exec_job", lambda: 123)
    monkeypatch.setattr(win_job, "close_job", lambda _handle: None)
    handle_exec = getattr(win_exec_mod, "_handle_exec_request")
    handle_exec(None, {"command": ["cmd"]}, 99, "/tmp", None)
    assert sent == [{
        "ok": False,
        "exit_code": 127,
        "error": "spawn_failed",
        "stderr": "failed to spawn command: spawn boom",
    }]


def test_windows_stdout_drain_continues_past_limit_with_real_subprocess():
    drain_pipe = getattr(win_exec_mod, "_drain_stdout_pipe")
    build_response = getattr(win_exec_mod, "_build_exec_response")
    limit = 1024
    size = 1024 * 1024
    proc = subprocess.Popen(
        [
            sys.executable,
            "-c",
            f"import sys; sys.stdout.buffer.write(b'x' * {size})",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        out_buf = bytearray()
        truncated = drain_pipe(proc.stdout.fileno(), out_buf, limit=limit)
        proc.stdout.close()
        returncode = proc.wait(timeout=10)
        proc.stderr.close()
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    assert returncode == 0
    assert truncated is True
    assert len(out_buf) == limit
    response = build_response(
        exit_code=returncode,
        stdout=bytes(out_buf).decode("ascii"),
        killed=False,
        timed_out=False,
        output_truncated=truncated,
    )
    assert response["error"] == "output_too_large"
    assert response["exit_code"] == 0
    assert len(response["stdout"]) == limit


def test_windows_stdout_truncation_boundary_sets_output_too_large():
    append_chunk = getattr(win_exec_mod, "_append_stdout_chunk")
    build_response = getattr(win_exec_mod, "_build_exec_response")

    exact_buf = bytearray()
    assert append_chunk(exact_buf, b"abcd", limit=4) is False
    exact = build_response(
        exit_code=0, stdout=bytes(exact_buf).decode(), killed=False,
        timed_out=False, output_truncated=False,
    )
    assert exact.get("error") is None
    assert exact["stdout"] == "abcd"

    over_buf = bytearray()
    assert append_chunk(over_buf, b"abcde", limit=4) is True
    over = build_response(
        exit_code=0, stdout=bytes(over_buf).decode(), killed=False,
        timed_out=False, output_truncated=True,
    )
    assert over["error"] == EXEC_ERROR_OUTPUT_TOO_LARGE
    assert over["stdout"] == "abcd"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "operation,args",
    [
        ("write_file", ("/tmp/out", b"data")),
        ("read_file", ("/tmp/out",)),
        ("list_dir", ("/tmp",)),
    ],
)
async def test_windows_file_ops_timeout_keep_transport_fallback(
    monkeypatch, operation, args,
):
    runtime = WindowsRuntime.__new__(WindowsRuntime)
    setattr(runtime, "_win_runners", {"sb-1": {"control_port": 1}})
    monkeypatch.setattr(runtime, "_ensure_platform", lambda: None)

    def _raise(*_call_args, **_kwargs):
        raise TimeoutError("read timed out")

    monkeypatch.setattr(runtime, "_win_roundtrip_blocking", _raise)
    result = await getattr(runtime, operation)("sb-1", *args)
    assert result.ok is False
    assert result.error == "daemon_unavailable"


@pytest.mark.asyncio
async def test_process_runtime_output_too_large_is_structured(monkeypatch):
    runtime = ProcessRuntime()
    monkeypatch.setattr(runtime, "_control_socket_host_path", lambda _sid: Path("/tmp/unused.sock"))
    monkeypatch.setattr(runtime, "_daemon_ipc_available", lambda _sid: True)

    def _raise(_call):
        raise FrameTooLargeError("incoming frame size 257 exceeds limit 256")

    monkeypatch.setattr(runtime, "_exec_via_daemon_blocking", _raise)
    result = await runtime.exec("sb-1", RuntimeExecRequest(command=["true"]))
    assert result.error == EXEC_ERROR_OUTPUT_TOO_LARGE
    assert "exceeds limit" in result.stderr


def test_ipc_file_op_fallback_predicate_excludes_output_too_large():
    predicate = getattr(manager_mod, "_is_daemon_ipc_file_op_failure")
    assert predicate(RuntimeFileOpResult(ok=False, error="output_too_large")) is False
    assert predicate(RuntimeFileOpResult(ok=False, error="transport_failure")) is True


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["write_file", "read_file", "list_dir"])
async def test_process_runtime_file_ops_map_frame_too_large_to_output_too_large(
    monkeypatch, operation,
):
    runtime = ProcessRuntime()
    setattr(runtime, "_daemon_socket_ready", {"sb-1": True})
    monkeypatch.setattr(runtime, "_control_socket_host_path", lambda _sid: Path("/tmp/unused.sock"))
    monkeypatch.setattr(runtime, "_daemon_ipc_available", lambda _sid: True)

    def _raise(*_args, **_kwargs):
        raise FrameTooLargeError("incoming frame size 257 exceeds limit 256")

    blocking = {
        "write_file": "_write_file_via_daemon_blocking",
        "read_file": "_read_file_via_daemon_blocking",
        "list_dir": "_list_dir_via_daemon_blocking",
    }[operation]
    monkeypatch.setattr(runtime, blocking, _raise)
    if operation == "write_file":
        result = await runtime.write_file("sb-1", "/tmp/out", b"data")
    elif operation == "read_file":
        result = await runtime.read_file("sb-1", "/tmp/out")
    else:
        result = await runtime.list_dir("sb-1", "/tmp")
    assert result.error == EXEC_ERROR_OUTPUT_TOO_LARGE
    assert "exceeds limit" in result.detail
    assert getattr(runtime, "_daemon_socket_ready")["sb-1"] is True


def test_read_response_blob_rejects_oversized_frame():
    left, right = socket.socketpair()
    try:
        right.sendall(struct.pack(">I", process_mod.DAEMON_MAX_RESPONSE_BYTES + 1))
        read_response_blob = getattr(ProcessRuntime, "_read_response_blob")
        with pytest.raises(FrameTooLargeError, match="exceeds limit"):
            read_response_blob(left)
    finally:
        left.close()
        right.close()


def test_blocking_exec_maps_frame_too_large_to_output_too_large(monkeypatch):
    runtime = ProcessRuntime()
    monkeypatch.setattr(runtime, "_use_python_fastpath", lambda *_args: False)
    monkeypatch.setattr(runtime, "_connect_daemon_socket", lambda _path: _FakeSocket())
    monkeypatch.setattr(runtime, "_send_request_blob", lambda *_args: None)

    def _raise(_sock):
        raise FrameTooLargeError("incoming frame size 257 exceeds limit 256")

    monkeypatch.setattr(runtime, "_read_response_blob", _raise)
    call_cls = getattr(process_mod, "_DaemonExecCall")
    call = call_cls(
        socket_path=Path("/tmp/unused.sock"),
        sandbox_id="sb-1",
        command=["true"],
        env=None,
        workdir=None,
        stdin_bytes=None,
        timeout=None,
    )
    result = getattr(runtime, "_exec_via_daemon_blocking")(call)
    assert result.error == EXEC_ERROR_OUTPUT_TOO_LARGE
    assert "exceeds limit" in result.stderr


def test_lite_file_mappings_treat_structured_output_limit_as_failure():
    limited = ExecResult(exit_code=0, stdout="cGFydGlhbA==", error=EXEC_ERROR_OUTPUT_TOO_LARGE)
    assert _map_file_error(limited).ok is False
    assert _map_file_error(limited).error == "too_large"
    assert _map_write_error(limited).ok is False
    assert _map_write_error(limited).error == "too_large"
    assert _map_list_result(limited).ok is False
    assert _map_list_result(limited).error == "too_large"
    # Ordinary exec keeps its partial output and structured limit code.
    exec_result = to_exec_result(RunResult(
        "r", "resource_limit", exit_code=0, stdout=b"partial",
        limit_reason="output", cleanup_complete=True,
    ))
    assert exec_result.error == EXEC_ERROR_OUTPUT_TOO_LARGE
    assert exec_result.stdout == "partial"


def test_fastpath_frame_too_large_maps_to_output_too_large_without_replay(monkeypatch):
    sent = []
    stats_reasons = []
    fork_pool = getattr(daemon_mod, "_FORK_POOL")
    monkeypatch.setattr(
        fork_pool,
        "submit",
        lambda _request: (_ for _ in ()).throw(
            daemon_mod.FastPathExecUncertain("frame_too_large")
        ),
    )
    monkeypatch.setattr(
        fork_pool.stats,
        "record_fallback",
        lambda reason: stats_reasons.append(reason),
    )
    monkeypatch.setattr(
        daemon_mod,
        "_send_response",
        lambda _conn, response: sent.append(response),
    )
    try_fastpath_exec = getattr(daemon_mod, "_try_fastpath_exec")
    handled = try_fastpath_exec(
        None, ["python3", "-c", "print(1)"], {}, b"",
    )
    assert handled is True
    assert len(sent) == 1
    assert sent[0]["error"] == EXEC_ERROR_OUTPUT_TOO_LARGE
    assert sent[0]["ok"] is False
    assert "not re-run" in sent[0]["stderr"]
    assert stats_reasons == ["frame_too_large"]


def test_fastpath_generic_post_dispatch_failure_stays_uncertain(monkeypatch):
    sent = []
    fork_pool = getattr(daemon_mod, "_FORK_POOL")
    monkeypatch.setattr(
        fork_pool,
        "submit",
        lambda _request: (_ for _ in ()).throw(
            daemon_mod.FastPathExecUncertain("post_dispatch_failure")
        ),
    )
    monkeypatch.setattr(fork_pool.stats, "record_fallback", lambda _reason: None)
    monkeypatch.setattr(
        daemon_mod,
        "_send_response",
        lambda _conn, response: sent.append(response),
    )
    try_fastpath_exec = getattr(daemon_mod, "_try_fastpath_exec")
    assert try_fastpath_exec(None, ["python3", "-c", "print(1)"], {}, b"") is True
    assert sent[0]["error"] == "fastpath_exec_uncertain"


@pytest.mark.asyncio
async def test_windows_exec_frame_too_large_maps_to_output_too_large(monkeypatch):
    runtime = WindowsRuntime.__new__(WindowsRuntime)
    setattr(runtime, "_win_runners", {"sb-1": {"control_port": 1}})
    setattr(runtime, "_win_exec_sem", None)
    setattr(runtime, "_exec_concurrency_limit", 1)
    monkeypatch.setattr(runtime, "_ensure_platform", lambda: None)

    def _raise(*_args, **_kwargs):
        raise FrameTooLargeError("incoming frame size 257 exceeds limit 256")

    monkeypatch.setattr(runtime, "_win_roundtrip_blocking", _raise)
    result = await runtime.exec("sb-1", RuntimeExecRequest(command=["sleep"]))
    assert result.error == EXEC_ERROR_OUTPUT_TOO_LARGE
    assert "exceeds limit" in result.stderr


@pytest.mark.asyncio
@pytest.mark.parametrize("operation,args", [
    ("write_file", ("/tmp/out", b"data")),
    ("read_file", ("/tmp/out",)),
    ("list_dir", ("/tmp",)),
])
async def test_windows_file_ops_keep_existing_fallback_on_frame_too_large(
    monkeypatch, operation, args,
):
    runtime = WindowsRuntime.__new__(WindowsRuntime)
    setattr(runtime, "_win_runners", {"sb-1": {"control_port": 1}})
    monkeypatch.setattr(runtime, "_ensure_platform", lambda: None)

    def _raise(*_args, **_kwargs):
        raise FrameTooLargeError("incoming frame size 257 exceeds limit 256")

    monkeypatch.setattr(runtime, "_win_roundtrip_blocking", _raise)
    result = await getattr(runtime, operation)("sb-1", *args)
    assert result.ok is False
    assert result.error == "daemon_unavailable"


def test_daemon_ipc_recv_frame_raises_shared_frame_too_large():
    from jiuwenbox.supervisor import daemon_ipc as ipc_mod
    left, right = socket.socketpair()
    try:
        right.sendall(struct.pack(">I", 257))
        with pytest.raises(ipc_mod.FrameTooLargeError, match="exceeds limit"):
            ipc_mod.recv_frame(left, 256)
    finally:
        left.close()
        right.close()

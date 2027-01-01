import platform
import sys
import time
import tracemalloc

import pytest

if platform.system() != "Linux":
    pytest.skip("Linux-only tests", allow_module_level=True)

from jiuwenbox.supervisor import sandbox_daemon as daemon
from jiuwenbox.supervisor.sandbox_daemon import (
    _handle_exec,
    _load_deferred_modules,
)


@pytest.fixture(scope="module", autouse=True)
def _load_deferred():
    _saved = (
        daemon.shutil,
        daemon.subprocess,
        daemon._DEFERRED_MODULES_LOADED,
    )
    _load_deferred_modules()
    try:
        yield
    finally:
        (
            daemon.shutil,
            daemon.subprocess,
            daemon._DEFERRED_MODULES_LOADED,
        ) = _saved


@pytest.fixture(autouse=True)
def _no_fastpath(monkeypatch):
    monkeypatch.setattr(
        daemon,
        "_try_fastpath_exec",
        lambda *a, **kw: pytest.fail("_try_fastpath_exec must not be called"),
    )


def _header(command, timeout=10, stdin_size=0, output_tail_bytes=None):
    return {
        "command": list(command),
        "timeout": timeout,
        "stdin_size": stdin_size,
        "output_tail_bytes": output_tail_bytes,
        "python_fastpath": bool(output_tail_bytes),
    }


def _run(monkeypatch, header, stdin_data=b""):
    monkeypatch.setattr(daemon, "_recv_exact", lambda _c, n: stdin_data[:n])
    captured = {}
    monkeypatch.setattr(daemon, "_send_response", lambda _c, resp: captured.update(resp))
    _handle_exec(None, header, None)
    return captured


def test_default_no_tail_returns_original(monkeypatch):
    code = "import sys; sys.stdout.write('hello'); sys.stderr.write('world'); sys.exit(3)"
    resp = _run(monkeypatch, _header([sys.executable, "-c", code]))
    assert resp["exit_code"] == 3
    assert resp["stdout"] == "hello"
    assert resp["stderr"] == "world"
    assert "stdout_dropped_bytes" not in resp
    assert "stderr_dropped_bytes" not in resp


def test_large_streams_stdin_and_tail(monkeypatch, tmp_path):
    marker = tmp_path / "executed.marker"
    stdin_data = b"0123456789" * 10000  # 100000 bytes
    script = (
        "import sys\n"
        "with open(sys.argv[1], 'ab') as f:\n"
        "    f.write(b'run')\n"
        "sys.stdout.buffer.write(b'x' * 200000)\n"
        "sys.stderr.buffer.write(b'y' * 200000)\n"
        "sys.stdout.buffer.flush()\n"
        "sys.stderr.buffer.flush()\n"
        "data = sys.stdin.buffer.read(100000)\n"
        "if data != b'0123456789' * 10000:\n"
        "    sys.stdout.buffer.write(b'STDIN_MISMATCH')\n"
        "    sys.stdout.buffer.flush()\n"
        "    sys.exit(3)\n"
        "sys.stderr.buffer.write(b'ERROR_END')\n"
        "sys.stderr.buffer.flush()\n"
    )
    header = _header(
        [sys.executable, "-c", script, str(marker)],
        timeout=30,
        stdin_size=len(stdin_data),
        output_tail_bytes=50000,
    )
    captured = _run(monkeypatch, header, stdin_data=stdin_data)

    assert captured["exit_code"] == 0
    assert len(captured["stdout"]) == 25000
    assert len(captured["stderr"]) == 25000
    assert captured["stdout"] == "x" * 25000
    assert captured["stderr"] == "y" * 24991 + "ERROR_END"
    assert captured["stdout_dropped_bytes"] == 175000
    assert captured["stderr_dropped_bytes"] == 175009
    assert marker.read_bytes() == b"run"


def test_tail_memory_bounded(monkeypatch):
    if tracemalloc.is_tracing():
        pytest.skip("tracemalloc already tracing")

    def run(total):
        n = total // 8192
        code = f"import os\nchunk=b'x'*4096\nn={n}\nfor _ in range(n):\n os.write(1,chunk)\n os.write(2,chunk)"
        return _run(monkeypatch, _header([sys.executable, "-c", code], output_tail_bytes=8192))

    peaks, drops = [], []
    tracemalloc.start()
    try:
        for total in (512 * 1024, 12 * 1024 * 1024):
            resp = run(total)
            assert resp["exit_code"] == 0
            drops.append(resp["stdout_dropped_bytes"] + resp["stderr_dropped_bytes"])
            peaks.append(tracemalloc.get_traced_memory()[1])
            tracemalloc.stop()
            tracemalloc.start()
        assert drops[0] == 512 * 1024 - 8192
        assert drops[1] == 12 * 1024 * 1024 - 8192
        assert peaks[1] <= peaks[0] + 2 * 1024 * 1024
    finally:
        tracemalloc.stop()


def test_single_side_borrow_unused_budget(monkeypatch):
    budget = 64 * 1024
    raw = 1024 * 1024
    code = f"import sys; sys.stdout.buffer.write(b'o' * {raw}); sys.stderr.write('err\\n')"
    resp = _run(
        monkeypatch,
        _header([sys.executable, "-c", code], output_tail_bytes=budget),
    )
    assert resp["exit_code"] == 0
    assert resp["stderr"] == "err\n"
    assert resp["stderr_dropped_bytes"] == 0
    retained = raw - resp["stdout_dropped_bytes"]
    assert len(resp["stdout"].encode()) == retained
    assert retained > budget - 1024
    assert retained + len(resp["stderr"].encode()) <= budget


def test_utf8_truncation_no_replacement_char(monkeypatch):
    script = (
        "import sys\n"
        "sys.stdout.buffer.write(('a' + '中' * 100).encode())\n"
        "sys.stdout.buffer.flush()\n"
    )
    header = _header(
        [sys.executable, "-c", script],
        output_tail_bytes=4,
    )
    captured = _run(monkeypatch, header)

    assert captured["exit_code"] == 0
    assert captured["stdout"] == "中"
    assert "�" not in captured["stdout"]
    assert captured["stdout_dropped_bytes"] == 298
    assert captured["stderr"] == ""
    assert captured["stderr_dropped_bytes"] == 0


def test_timeout_with_tail(monkeypatch):
    header = _header(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        timeout=0.25,
        output_tail_bytes=64,
    )
    captured = _run(monkeypatch, header)

    assert captured["exit_code"] == 124
    assert "Command timed out" in captured["stderr"]


def test_daemon_os_write_retries_blocking_io(monkeypatch):
    payload = b"tail-echo-payload"
    real_os = daemon.os

    class Proxy:
        def __init__(self, real):
            self._real = real
            self.write_calls = 0
            self.blocking = []

        def __getattr__(self, name):
            return getattr(self._real, name)

        def write(self, fd, data):
            self.write_calls += 1
            if self.write_calls == 1:
                self.blocking.append(self._real.get_blocking(fd))
                raise BlockingIOError
            return self._real.write(fd, data)

    proxy = Proxy(real_os)
    monkeypatch.setattr(daemon, "os", proxy)
    cmd = [sys.executable, "-c", "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"]
    header = _header(cmd, timeout=10, stdin_size=len(payload), output_tail_bytes=64)
    result = _run(monkeypatch, header, payload)
    assert result["exit_code"] == 0
    assert result["stderr"] == ""
    assert result["stdout"] == payload.decode()
    assert proxy.write_calls >= 2
    assert proxy.blocking == [False]


def test_partial_stdin_timeout(monkeypatch):
    stdin_data = b"x" * (1024 * 1024)
    header = _header(
        [sys.executable, "-c", "import os, time; os.read(0, 1000); time.sleep(10)"],
        timeout=0.5, stdin_size=len(stdin_data), output_tail_bytes=64,
    )
    real_communicate_tail = daemon._communicate_tail
    seen = []

    def _communicate_tail(proc, data, timeout, budget):
        seen.append(proc)
        result = real_communicate_tail(proc, data, timeout, budget)
        assert proc.returncode is not None
        assert all(stream.closed for stream in (proc.stdin, proc.stdout, proc.stderr))
        return result

    monkeypatch.setattr(daemon, "_communicate_tail", _communicate_tail)
    start = time.monotonic()
    captured = _run(monkeypatch, header, stdin_data)
    elapsed = time.monotonic() - start
    assert len(seen) == 1
    assert captured["exit_code"] == 124
    assert elapsed < 3

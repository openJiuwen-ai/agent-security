# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""The launcher must apply UDS permissions before uvicorn starts accepting."""

import os
import socket
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import uvicorn

from jiuwenbox.server import launcher


@pytest.mark.skipif(os.name != "posix", reason="POSIX socket permissions")
@pytest.mark.parametrize(
    ("mode", "expected"),
    [(None, 0o600), ("0660", 0o660), ("0666", 0o666), ("invalid", 0o600), ("1777", 0o600)],
)
def test_uds_mode_before_listen(tmp_path, monkeypatch, mode, expected):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv(launcher.ENV_UDS_MODE, raising=False)
    if mode is not None:
        monkeypatch.setenv(launcher.ENV_UDS_MODE, mode)
    path = "test.sock"
    seen = []

    def run(app, *, fd, log_level):
        with socket.fromfd(fd, socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            assert sock.getsockname() == path
            assert not sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
            sock.listen()
            seen.append(stat.S_IMODE(os.stat(path).st_mode))

    monkeypatch.setattr(uvicorn, "run", run)
    assert launcher._run_server({"uds": path, "log_level": "info"}) == 0
    assert seen == [expected]


def test_http_does_not_create_uds(monkeypatch):
    seen = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kwargs: seen.append(kwargs))
    assert launcher._run_server({"host": "localhost", "port": 8321}) == 0
    assert seen == [{"host": "localhost", "port": 8321}]


@pytest.mark.skipif(sys.platform != "linux", reason="Linux AF_UNIX bind permissions")
def test_bind_without_nofollow_chmod_restores_umask(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(launcher.ENV_UDS_MODE, "0660")

    def unsupported(*args, **kwargs):
        raise NotImplementedError("chmod: follow_symlinks unavailable on this platform")

    monkeypatch.setattr(os, "chmod", unsupported)
    monkeypatch.setattr(uvicorn, "run", lambda *args, **kwargs: None)
    previous = os.umask(0o077)
    try:
        assert launcher._run_server({"uds": "test.sock"}) == 0
        assert os.umask(0o077) == 0o077
        assert stat.S_IMODE(os.lstat("test.sock").st_mode) == 0o660
        with pytest.raises(OSError):
            launcher._run_server({"uds": "nonexistent/test.sock"})
        assert os.umask(0o077) == 0o077
    finally:
        os.umask(previous)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux Docker launcher")
@pytest.mark.parametrize("mode", [None, "0660"])
def test_docker_launcher_passes_only_explicit_uds_mode(tmp_path, mode):
    script = Path(__file__).resolve().parents[2] / "scripts" / "run_docker.sh"
    env = {"PATH": os.defpath, "JIUWENBOX_UDS_HOST_DIR": str(tmp_path)}
    if mode:
        env["JIUWENBOX_LISTEN"] = "unix:///run/jiuwenbox/box.sock"
        env["JIUWENBOX_UDS_MODE"] = mode
    result = subprocess.run(
        ["bash", "-s"], cwd=tmp_path, env=env, check=True, text=True, capture_output=True,
        input='docker() { printf "%s\\n" "$@"; }\n' + script.read_text(encoding="utf-8"),
    )
    args = result.stdout.splitlines()
    assert "run" in args
    assert f"JIUWENBOX_LISTEN={env.get('JIUWENBOX_LISTEN', 'http://0.0.0.0:8321')}" in args
    modes = [arg for arg in args if arg.startswith("JIUWENBOX_UDS_MODE=")]
    assert modes == (["JIUWENBOX_UDS_MODE=0660"] if mode else [])

# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Exercise the standalone DNS Guard using the actual Windows DLL and Job."""

import asyncio
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from jiuwenbox.models.policy import NetworkRulePolicy
from jiuwenbox.supervisor import win_exec, win_job, win_softdelete
from jiuwenbox.supervisor.win_acl import _current_process_user_sid, _sid_dedup_key
from jiuwenbox.supervisor.win_dns_guard import DnsGuard, DnsGuardPolicy

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows DNS hooks and Job")

_CHECK_DNS = """
import ctypes
import socket
from ctypes import wintypes
assert socket.getaddrinfo("localhost", 80)
try:
    socket.getaddrinfo("unlisted-jiuwenbox.invalid", 80)
except OSError as exc:
    assert exc.errno == 10013, exc
else:
    raise AssertionError("DNS policy was not enforced")
query = ctypes.WinDLL("dnsapi").DnsQuery_W
query.argtypes = (wintypes.LPCWSTR, wintypes.WORD, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)
assert query("unlisted-jiuwenbox.invalid", 1, 0, None, None, None) == 5
"""


@pytest.mark.asyncio
@pytest.mark.parametrize("recovery", [False, True])
@pytest.mark.parametrize("via_bash", [False, True])
async def test_dns_guard_preserves_mode_and_protects_descendants(tmp_path, recovery, via_bash):
    dll_package = pytest.importorskip("agent_security_dll")
    if not dll_package.guard_library().is_file():
        pytest.skip("Build the foundation DLL first")
    win32process = pytest.importorskip("win32process")
    import win32con

    exe = Path(sys.base_prefix) / "python.exe"
    descendant = [str(exe), "-c", _CHECK_DNS]
    if via_bash:
        git = shutil.which("git")
        bash = Path(git).resolve().parent.parent / "bin/bash.exe" if git else None
        if not bash or not bash.is_file():
            pytest.skip("Git Bash is not installed")
        descendant = [str(bash), "--noprofile", "--norc", "-c", 'exec "$1" -c "$2"',
                      "bash", exe.as_posix(), _CHECK_DNS]
    pid_sid = _sid_dedup_key(_current_process_user_sid())
    job = win_job.create_job()
    guard = None
    process = thread = None
    target = tmp_path / "protected.txt"
    target.write_text("contents", encoding="utf-8")
    try:
        guard = DnsGuard(job, pid_sid, pid_sid, DnsGuardPolicy(
            NetworkRulePolicy(default="deny", allowed_domains=["localhost"]), "native-test",
        ))
        script = _CHECK_DNS + f"""
import os, subprocess
subprocess.run({descendant!r}, check=True, timeout=10)
try:
    os.unlink({str(target)!r})
except PermissionError:
    assert {recovery!r}
else:
    assert not {recovery!r}
"""
        env = {key: value for key, value in os.environ.items() if not key.startswith("JIUWENBOX_SOFT_DELETE")}
        if recovery:
            env.update({
                win_softdelete.ENV_ENABLED: "1",
                win_softdelete.ENV_ARCHIVE: str(tmp_path / "archive"),
                win_softdelete.ENV_RECYCLE_PORT: "0",
            })
        process, thread, pid, _tid = win32process.CreateProcess(
            str(exe), subprocess.list2cmdline([str(exe), "-c", script]), None, None, False,
            win32con.CREATE_SUSPENDED | subprocess.CREATE_NO_WINDOW, env, None, win32process.STARTUPINFO(),
        )
        win_job.assign_process(job, int(process))
        guard.bind_runner(pid)
        win_softdelete.inject_suspended(int(process), dns_pipe=guard.name, recovery=recovery)
        win_job.resume_process(int(thread))

        async def wait():
            code = win_exec.poll_runner_exit(int(process))
            while code is None:
                await asyncio.sleep(0.025)
                code = win_exec.poll_runner_exit(int(process))
            return code

        assert await asyncio.wait_for(wait(), 20) == 0
        assert guard.ready
        assert target.exists() is recovery
    finally:
        if guard is not None:
            guard.close()
        win_job.teardown(job)
        for handle in (thread, process):
            if handle is not None:
                handle.Close()

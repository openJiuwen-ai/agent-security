# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Windows runtime tests, including a standalone runner on a loopback port.

The runner test uses the test process account and a temporary workspace.
"""

from __future__ import annotations

import asyncio
import ctypes
import hashlib
import json
import os
import socket
import sys
from unittest.mock import Mock

import pytest

from jiuwenbox.iptext import cidr, ipv4
from jiuwenbox.models.policy import NetworkRulePolicy
from jiuwenbox.models.sandbox import BackgroundJobStatus, ExecResult
from jiuwenbox.server.runtime.base import RuntimeExecRequest
from jiuwenbox.server.runtime.errors import RuntimeUnavailableError
from jiuwenbox.server.runtime.windows.runtime import (
    BackgroundJob,
    WindowsRuntime,
    _alloc_loopback_port,
    _summarize_command,
)
from jiuwenbox.supervisor import win_exec
from jiuwenbox.supervisor.sandbox_daemon import file_snapshot_operation
from jiuwenbox.supervisor.win_dns_guard import DnsGuardPolicy
from jiuwenbox.supervisor.win_proxy import EgressFilter


class TestPlatformGuard:
    @staticmethod
    def test_runtime_requires_windows(monkeypatch):
        if sys.platform == "win32":
            pytest.skip("runs on non-win32 hosts only")
        monkeypatch.setattr("jiuwenbox.server.runtime.windows.runtime.sys.platform", "linux")
        with pytest.raises(RuntimeUnavailableError):
            WindowsRuntime().ensure_platform()

    @staticmethod
    def test_runtime_name_and_supported_platforms():
        runtime = WindowsRuntime()
        assert runtime.runtime_name == "windows"
        assert runtime.supported_platforms == ("win32",)


class TestCapabilities:
    @staticmethod
    def test_soft_delete_is_available():
        caps = WindowsRuntime().capabilities()
        assert caps.runtime_name == "windows"
        assert caps.soft_delete is True
        assert caps.filesystem_acl is True
        assert caps.process_tree_containment is True
        assert caps.egress_filter is True
        assert caps.local_pid is True
        assert caps.fast_file_io is True
        assert caps.network_identity is False


class TestLoopbackPort:
    @staticmethod
    def test_allocates_ephemeral_port():
        port = _alloc_loopback_port()
        assert 1024 <= port <= 65535

    @staticmethod
    def test_allocated_ports_differ():
        ports = {_alloc_loopback_port() for _ in range(8)}
        assert len(ports) > 1


class TestSummarizeCommand:
    @staticmethod
    def test_short_command_is_verbatim():
        assert _summarize_command(["echo", "hi"]) == '["echo", "hi"]'

    @staticmethod
    def test_long_command_is_truncated():
        summary = _summarize_command(["python", "-c", "x" * 300])
        assert summary.endswith(" chars)")


class TestBackgroundJobModel:
    @staticmethod
    def test_job_defaults_running():
        job = BackgroundJob(
            job_id="job-1", sandbox_id="sb-1", command=["echo"], pid=42, workdir=None,
        )
        assert job.exit_code is None
        assert job.finished_at is None

    @staticmethod
    def test_status_maps_fields():
        job = BackgroundJob(
            job_id="job-1", sandbox_id="sb-1", command=["echo"], pid=42,
            workdir="C:\\ws", exit_code=0,
        )
        status = WindowsRuntime.job_status(job)
        assert isinstance(status, BackgroundJobStatus)
        assert status.job_id == "job-1"
        assert status.sandbox_id == "sb-1"
        assert status.running is False
        assert status.exit_code == 0


class TestFileOpHelpers:
    @staticmethod
    def test_unavailable_result():
        result = WindowsRuntime.file_op_unavailable("sb-1")
        assert result.ok is False
        assert result.error == "daemon_unavailable"

    @staticmethod
    def test_result_from_response_ok():
        result = WindowsRuntime.file_op_result_from_response({"ok": True})
        assert result.ok is True

    @staticmethod
    def test_result_from_response_errno():
        result = WindowsRuntime.file_op_result_from_response(
            {"ok": False, "error": "io_error", "errno": 2, "stderr": "nope"},
        )
        assert result.ok is False
        assert result.errno == 2
        assert result.error == "io_error"


@pytest.mark.asyncio
@pytest.mark.skipif(sys.platform != "win32", reason="Windows runner and NTFS")
async def test_file_snapshot_roundtrips_through_windows_runner(tmp_path):
    runtime = WindowsRuntime()
    path = str(tmp_path.resolve() / "snapshot.json")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    token = b"snapshot-test-token"
    runtime.bind_exec_state({"sb-1": {"control_port": port, "control_token": token.decode("ascii")}})
    runner = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "jiuwenbox.supervisor.win_exec", win_exec.RUNNER_SUBCOMMAND,
        "--sandbox-id", "sb-1", "--workspace", str(tmp_path), "--control-port", str(port),
        stdin=asyncio.subprocess.PIPE,
        env={**os.environ, "USERPROFILE": str(tmp_path), "JIUWENBOX_SOFT_DELETE": "0"},
    )

    try:
        runner.stdin.write(len(token).to_bytes(4, "big") + token)
        await runner.stdin.drain()
        runner.stdin.close()
        async with asyncio.timeout(8):
            while not await asyncio.to_thread(win_exec.probe_runner_listen, port):
                assert runner.returncode is None, "Windows runner exited before opening its control port"
                await asyncio.sleep(0.05)

        async def exchange(operation, options, content=b""):
            payload = {"operation": operation, "path": path, "options": options}
            return await runtime.file_snapshot("sb-1", payload, content)

        missing, raw = await exchange("read", {"missing_ok": True})
        assert missing["ok"] and not missing["exists"] and raw == b""
        expected = {"expected_exists": False, "expected_content_sha256": missing["content_sha256"]}
        contents = (b'{"status":"pending"}', b'{"status":"in_progress"}')
        results = await asyncio.gather(*(exchange("compare_replace", expected, data) for data in contents))
        assert sum(response["ok"] for response, _ in results) == 1
        for response, _ in results:
            if not response["ok"]:
                assert response["error"] == "conflict"
        winner = next(data for data, (response, _) in zip(contents, results) if response["ok"])

        snapshot, raw = await exchange("read", {})
        assert snapshot["ok"] and snapshot["exists"] and raw == winner
        assert snapshot["content_sha256"] == hashlib.sha256(winner).hexdigest()
        expected = {"expected_exists": True, "expected_content_sha256": snapshot["content_sha256"]}
        updated, _ = await exchange("compare_replace", expected, b"")
        assert updated["ok"] and updated["atomic_replace"]
        empty, raw = await exchange("read", {})
        assert empty["ok"] and empty["exists"] and raw == b""
    finally:
        if runner.returncode is None:
            runner.kill()
            await runner.wait()


@pytest.mark.asyncio
@pytest.mark.skipif(sys.platform != "win32", reason="Windows runtime")
@pytest.mark.parametrize("payload", [{}, {"operation": "unknown"}])
async def test_file_snapshot_rejects_invalid_operation_before_ipc(payload):
    runtime = WindowsRuntime()
    runtime.bind_exec_state({"sb-1": {}})

    result, raw = await runtime.file_snapshot("sb-1", payload)

    assert not result["ok"] and result["error"] == "bad_request"
    assert raw == b""


@pytest.mark.skipif(sys.platform != "win32", reason="Windows security descriptors")
def test_existing_snapshot_does_not_reapply_matching_windows_security(tmp_path, monkeypatch):
    target = tmp_path.resolve() / "snapshot.json"
    target.write_bytes(b"initial")
    load_library = ctypes.WinDLL
    advapi = load_library("advapi32", use_last_error=True)
    set_named = Mock(return_value=5)

    def deny_set_security(*args):
        ctypes.set_last_error(5)
        return 0

    set_legacy = Mock(side_effect=deny_set_security)
    monkeypatch.setattr(advapi, "SetNamedSecurityInfoW", set_named)
    monkeypatch.setattr(advapi, "SetFileSecurityW", set_legacy)

    def load_with_denied_security_write(name, *args, **kwargs):
        if name == "advapi32":
            return advapi
        return load_library(name, *args, **kwargs)

    monkeypatch.setattr(ctypes, "WinDLL", load_with_denied_security_write)
    result, _ = file_snapshot_operation({
        "operation": "compare_replace",
        "path": str(target),
        "options": {
            "expected_exists": True,
            "expected_content_sha256": hashlib.sha256(b"initial").hexdigest(),
        },
    }, b"updated")

    assert result["ok"] and result["atomic_replace"]
    assert target.read_bytes() == b"updated"
    set_named.assert_not_called()
    set_legacy.assert_not_called()


@pytest.mark.parametrize("use_policy", [True, False])
def test_core_bash_alias_prefers_policy_then_path(tmp_path, monkeypatch, use_policy):
    policy_bash = tmp_path / "policy-bash.exe"
    path_bash = tmp_path / "bash.exe"
    policy_bash.touch()
    path_bash.touch()
    monkeypatch.setattr(win_exec, "_BASH_GONE_CACHE", {})
    monkeypatch.setattr(win_exec.shutil, "which", lambda name: str(path_bash) if name == "bash" else None)
    configured_bash = policy_bash if use_policy else tmp_path / "missing-bash.exe"
    monkeypatch.setenv("JIUWENBOX_BASH_PATH", str(configured_bash))

    args = win_exec.prepare_windows_shell_command(["/bin/bash", "-lc", "whoami"])

    assert args == [str(policy_bash if use_policy else path_bash), "-lc", "whoami"]


@pytest.mark.parametrize(("entry", "script", "prefix"), [
    ("/bin/bash", "whoami", ["cmd", "/c"]),
    ("/bin/bash", "Get-ChildItem", ["powershell", "-Command"]),
    ("bash", "whoami", ["cmd", "/c"]),
    ("/opt/tools/bash", "whoami", ["/opt/tools/bash", "-lc"]),
])
@pytest.mark.parametrize("wsl_only", [False, True])
def test_windows_shell_fallback_without_native_bash(tmp_path, monkeypatch, entry, script, prefix, wsl_only):
    monkeypatch.delenv("JIUWENBOX_BASH_PATH", raising=False)
    monkeypatch.setattr(win_exec, "_BASH_GONE_CACHE", {})
    wsl = None
    if wsl_only:
        wsl = tmp_path / "System32" / "bash.exe"
        wsl.parent.mkdir()
        wsl.touch()
        monkeypatch.setenv("JIUWENBOX_BASH_PATH", str(wsl))
    monkeypatch.setattr(win_exec.shutil, "which", lambda name: str(wsl) if wsl and name == "bash" else None)

    assert win_exec.prepare_windows_shell_command([entry, "-lc", script]) == [*prefix, script]


class TestEgressFilter:
    @staticmethod
    def _filter(egress: NetworkRulePolicy) -> EgressFilter:
        return EgressFilter(egress, ingress=None)

    def test_default_deny_rejects_without_rules(self):
        f = self._filter(NetworkRulePolicy(default="deny"))
        assert f.allow("example.com", 443) == (False, "default deny (no allow rules)")

    @pytest.mark.parametrize("allow_rule", [
        {"allowed_ips": [cidr(ipv4(192, 0, 2, 0), 24)]},
        {"allowed_ports": [443]},
    ])
    def test_address_rules_do_not_authorize_dns(self, monkeypatch, allow_rule):
        resolver = Mock(side_effect=AssertionError("unexpected DNS resolution"))
        monkeypatch.setattr(socket, "getaddrinfo", resolver)
        f = self._filter(NetworkRulePolicy(default="deny", **allow_rule))

        assert f.check_destination("unlisted.example", 443) == (
            False, "domain resolution not allowed under default deny", [],
        )
        assert f.check_destination(ipv4(192, 0, 2, 10), 443)[0]
        resolver.assert_not_called()

    def test_proxy_dns_budget_counts_new_wildcard_names_only(self, monkeypatch):
        from jiuwenbox.supervisor import win_dns_limits

        monkeypatch.setattr(win_dns_limits, "MAX_NAMES", 1)
        record = (socket.AF_INET, socket.SOCK_STREAM, 0, "", (ipv4(192, 0, 2, 10), 0))
        resolver = Mock(return_value=[record])
        monkeypatch.setattr(socket, "getaddrinfo", resolver)
        f = self._filter(NetworkRulePolicy(default="deny", allowed_domains=["*.example.test", "exact.example.test"]))

        assert f.check_destination("one.example.test", 443)[0]
        assert f.check_destination("ONE.example.test.", 443)[0]
        assert f.check_destination("exact.example.test", 443)[0]
        assert f.check_destination("two.example.test", 443) == (False, "distinct DNS name limit", [])
        assert [call.args[0] for call in resolver.call_args_list] == [
            "one.example.test", "one.example.test", "exact.example.test",
        ]

    def test_default_allow_does_not_share_a_dns_budget_for_unmatched_names(self, monkeypatch):
        from jiuwenbox.supervisor import win_dns_limits

        monkeypatch.setattr(win_dns_limits, "MAX_NAMES", 1)
        record = (socket.AF_INET, socket.SOCK_STREAM, 0, "", (ipv4(192, 0, 2, 10), 0))
        resolver = Mock(return_value=[record])
        monkeypatch.setattr(socket, "getaddrinfo", resolver)
        policy = NetworkRulePolicy(default="allow", allowed_domains=["*.allowed.test"])
        proxy = self._filter(policy)
        guard = DnsGuardPolicy(policy, "test")

        for name in ("first.example.test", "second.example.test", "first.allowed.test"):
            assert proxy.check_destination(name, 443)[0]
            assert guard.allows(name)
        assert proxy.check_destination("second.allowed.test", 443) == (False, "distinct DNS name limit", [])
        assert not guard.allows("second.allowed.test")
        assert resolver.call_count == 3

    def test_default_allow_passes_without_rules(self):
        f = self._filter(NetworkRulePolicy(default="allow"))
        assert f.allow("example.com", 443)[0] is True

    def test_blocked_domain_wins_over_default_allow(self):
        f = self._filter(NetworkRulePolicy(
            default="allow", blocked_domains=["evil.com"],
        ))
        allowed, reason = f.allow("evil.com", 443)
        assert allowed is False
        assert "blocked" in reason

    def test_wildcard_domain_matches_subdomains(self, monkeypatch):
        record = (socket.AF_INET, socket.SOCK_STREAM, 0, "", (ipv4(192, 0, 2, 10), 0))
        monkeypatch.setattr(socket, "getaddrinfo", lambda *_args: [record])
        f = self._filter(NetworkRulePolicy(
            default="deny", allowed_domains=["*.example.com"],
        ))
        assert f.allow("a.example.com", 443)[0] is True
        assert f.allow("example.com", 443)[0] is True
        assert f.allow("b.a.example.com", 443)[0] is True
        assert f.allow("example.org", 443)[0] is False

    def test_allowed_ip_cidr(self):
        f = self._filter(NetworkRulePolicy(
            default="deny", allowed_ips=[cidr(ipv4(10, 0, 0, 0), 8)],
        ))
        assert f.allow(ipv4(10, 1, 2, 3), 443)[0] is True
        assert f.allow(ipv4(192, 168, 1, 1), 443)[0] is False

    def test_blocked_ip_wins_over_allowed(self):
        f = self._filter(NetworkRulePolicy(
            default="deny",
            allowed_ips=[cidr(ipv4(0, 0, 0, 0), 0)],
            blocked_ips=[cidr(ipv4(169, 254, 169, 254), 32)],
        ))
        assert f.allow(ipv4(169, 254, 169, 254), 80)[0] is False
        assert f.allow(ipv4(8, 8, 8, 8), 80)[0] is True

    def test_blocked_port(self):
        f = self._filter(NetworkRulePolicy(
            default="allow", blocked_ports=[22],
        ))
        assert f.allow("example.com", 22)[0] is False
        assert f.allow("example.com", 443)[0] is True

    def test_disable_all_short_circuits(self):
        f = self._filter(NetworkRulePolicy(default="allow"))
        f.disable_all = True
        assert f.allow("example.com", 443) == (False, "network disabled (disable_all)")


@pytest.mark.parametrize("tool", ["node", "npm.cmd", "npx", "python"])
def test_configured_runtime_uses_declared_files_and_preserves_args(tmp_path, monkeypatch, tool):
    root = tmp_path.resolve()
    monkeypatch.setenv(win_exec.MANAGED_NODE_DIR_ENV, str(root))
    monkeypatch.setenv(win_exec.MANAGED_PYTHON_DIR_ENV, str(root))
    program = root / ("python.exe" if tool == "python" else "node.exe")
    program.touch()
    npm_bin = root / "node_modules/npm/bin"
    npm_bin.mkdir(parents=True)
    prefix = [str(program)]
    if tool in {"npm.cmd", "npx"}:
        cli = npm_bin / f"{tool.removesuffix('.cmd')}-cli.js"
        cli.touch()
        prefix.append(str(cli))
    args = ["some directory", "quoted argument"]
    assert win_exec.resolve_managed_command([tool, *args]) == (str(program), [*prefix, *args])

    monkeypatch.setenv(win_exec.MANAGED_WRITABLE_DIRS_ENV, json.dumps([str(root)]))
    with pytest.raises(PermissionError, match="sandbox-writable"):
        win_exec.resolve_managed_command([tool, *args])


@pytest.mark.skipif(sys.platform != "win32", reason="uses Win32 sharing flags")
def test_windows_write_preserves_sharing_error_with_bounded_retries(tmp_path, monkeypatch):
    win32file = pytest.importorskip("win32file")
    import win32con

    path = tmp_path / "document.txt"
    path.write_bytes(b"existing")
    delays = []
    monkeypatch.setattr(win_exec.time, "sleep", delays.append)
    reader = win32file.CreateFile(str(path), win32con.GENERIC_READ, win32con.FILE_SHARE_READ,
                                 None, win32con.OPEN_EXISTING, 0, None)
    try:
        with pytest.raises(OSError) as error:
            win_exec.open_runner_write_stream(str(path))
    finally:
        reader.Close()
    assert error.value.winerror == 32
    assert len(delays) == 3
    assert path.read_bytes() == b"existing"
    with win_exec.open_runner_write_stream(str(path)) as file:
        file.write(b"new")
    assert path.read_bytes() == b"new"


class TestExecDowngradeToSync:
    @pytest.mark.asyncio
    async def test_exec_background_records_finished_job(self):
        runtime = WindowsRuntime.__new__(WindowsRuntime)
        runtime.bind_exec_state(
            {"sb-1": {"control_port": 1, "control_token": "t", "pid": 1}},
        )

        async def fake_exec(sandbox_id, request):
            return ExecResult(exit_code=0, stdout="ok")

        runtime.exec = fake_exec
        from jiuwenbox.server.runtime.base import RuntimeBackgroundExecRequest

        result = await runtime.exec_background(
            "sb-1", RuntimeBackgroundExecRequest(command=["echo", "ok"], job_id="job-1"),
        )
        assert result.job_id == "job-1"
        assert result.running is False
        assert result.exit_code == 0
        stored = runtime.background_job("sb-1", "job-1")
        assert stored.exit_code == 0


class TestExecUnavailable:
    @pytest.mark.asyncio
    async def test_exec_reports_unavailable_runner(self):
        runtime = WindowsRuntime.__new__(WindowsRuntime)
        runtime.bind_exec_state({})

        result = await runtime.exec("sb-1", RuntimeExecRequest(command=["echo"]))
        assert result.exit_code == 1
        assert "不可用" in result.stderr

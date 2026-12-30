# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Regression coverage for the Windows runner and shared ACL backports."""

import asyncio
import json
import os
import socket
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from jiuwenbox.models.common import AuditEventType
from jiuwenbox.models.policy import SecurityPolicy
from jiuwenbox.models.sandbox import SandboxPhase, SandboxRef
from jiuwenbox.server import runner_python
from jiuwenbox.server.runtime.windows.runtime import WindowsRuntime
from jiuwenbox.server.sandbox_manager import SandboxManager
from jiuwenbox.supervisor import (
    win_acl,
    win_constants,
    win_exec,
    win_job,
    win_setup,
    win_softdelete,
)
from jiuwenbox.supervisor.daemon_ipc import (
    MAX_SEARCH_RESPONSE_BYTES,
    REQUEST_TYPE_SEARCH_FILES,
    recv_frame,
)
from jiuwenbox.supervisor.win_acl import _acl_entries, _set_ace_no_propagate
from jiuwenbox.supervisor.win_acl_ownership import (
    AclOwner,
    WindowsAclCleanupError,
    WindowsAclOwnershipConflict,
)
from jiuwenbox.supervisor.win_exec import _handle_exec_request, _handle_search_files_request
from jiuwenbox.supervisor.win_junction_acl import _parse_acl_entries, sync_junction_delete
from jiuwenbox.supervisor.win_setup import _preinstall_read_acl

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows runner and NTFS")


class _RuntimeHarness(WindowsRuntime):
    def seed_search_runner(self, sandbox_id, items):
        self._win_runners[sandbox_id] = {"control_port": 12345}
        self._win_runner_roundtrip = AsyncMock(return_value={"ok": True, "items": items})
        return self._win_runner_roundtrip

    def seed_acl_owners(self, existing, compatible, root, lease):
        sandbox_id = existing.sandbox_id
        self._win_acl_owners = {sandbox_id: existing, compatible.sandbox_id: compatible}
        self._win_acl_paths[sandbox_id] = [str(root)]
        self._win_sandbox_sids[sandbox_id] = existing.sid
        self._win_acl_leases[sandbox_id] = lease

    def has_acl_owner(self, sandbox_id):
        return sandbox_id in self._win_acl_owners


def test_runner_selection_uses_an_importable_cpython(tmp_path, monkeypatch):
    candidates = []
    for name in ("broken", "working"):
        directory = tmp_path / name
        directory.mkdir()
        exe = directory / "python.exe"
        exe.touch()
        (directory / "python312.dll").touch()
        candidates.append(exe)
    run = Mock(side_effect=[
        SimpleNamespace(returncode=1, stderr="ModuleNotFoundError"),
        SimpleNamespace(returncode=0, stderr=""),
    ])
    monkeypatch.delenv(runner_python.RUNNER_PYTHON, raising=False)
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setattr(runner_python, "_candidates", lambda: iter(candidates))
    monkeypatch.setattr(runner_python.subprocess, "run", run)
    settings = runner_python.standalone_runner_settings()
    assert settings[runner_python.RUNNER_PYTHON] == str(candidates[1].resolve())
    with runner_python.runner_environment(settings):
        assert str(candidates[1].parent.resolve()) in runner_python.runner_read_roots()
    assert run.call_args.args[0][1:3] == ["-P", "-c"]
    assert run.call_args.kwargs["env"]["USERPROFILE"] == str(tmp_path)


def _aces(path):
    security = pytest.importorskip("win32security")
    sd = security.GetFileSecurity(str(path), security.DACL_SECURITY_INFORMATION)
    return _acl_entries(sd.GetSecurityDescriptorDacl())


def test_dll_traverse_preserves_runner_reads_and_denies(tmp_path, monkeypatch):
    sid = "S-1-5-7"
    lib = tmp_path / "AppData" / "Python" / "Lib"
    site = lib / "site-packages"
    binaries = site / "agent_security_dll" / "bin"
    libraries = (binaries / "x64" / "guard.dll", binaries / "x86" / "guard.dll")
    for dll in libraries:
        dll.parent.mkdir(parents=True)
        dll.touch()
    desktop = tmp_path / "Desktop"
    desktop.mkdir()
    profile = os.path.normcase(tmp_path.resolve())
    monkeypatch.setattr(win_acl, "_user_profile_stop_keys", lambda: {profile})
    monkeypatch.setattr(win_setup, "get_sandbox_user_sid", lambda: sid)
    monkeypatch.setattr(win_softdelete, "validated_dns_guard_libraries", lambda: libraries)
    monkeypatch.setattr(win_softdelete, "sandbox_can_load_dll", lambda *_: True)
    rx = win_constants.ALLOW_READ_EXECUTE_RIGHTS
    for directory in (lib, site, tmp_path, desktop):
        _set_ace_no_propagate(str(directory), sid, rights=rx, mode="ALLOW", inheritable=True)
        _set_ace_no_propagate(str(directory), sid, rights=win_constants.FILE_WRITE_DATA,
                              mode="DENY", inheritable=False)
    win_softdelete.prepare_dll_for_sandbox_user(dns_guard=True)
    first = _aces(lib), _aces(site)
    win_softdelete.prepare_dll_for_sandbox_user(dns_guard=True)
    assert first == (_aces(lib), _aces(site))
    for dll in libraries:
        assert (0, 0, win_constants.FILE_GENERIC_EXECUTE, sid) in _aces(dll.parent)
    for directory in (lib, site, tmp_path, desktop):
        entries = _aces(directory)
        assert (1, 0, win_constants.FILE_WRITE_DATA, sid) in entries
        has_read = (0, win_constants.RECURSIVE_ACE_FLAGS, rx, sid) in entries
        assert has_read == (directory in (lib, site))
    assert (1, 0, win_constants.FILE_LIST_DIRECTORY, sid) in _aces(tmp_path)
    deny = (1, win_constants.RECURSIVE_ACE_FLAGS, win_constants.FILE_GENERIC_READ, sid)
    assert deny in _aces(desktop)


@pytest.mark.parametrize("source", ["site-packages", "src"])
def test_runner_search_only_lists_import_directories(tmp_path, monkeypatch, source):
    sid = "S-1-5-7"
    lib = tmp_path / "Python" / "Lib"
    lib.mkdir(parents=True)
    site = tmp_path / ".venv" / "Lib" / source
    package = site / "jiuwenbox"
    package.mkdir(parents=True)
    module = package / "__init__.py"
    module.touch()
    existing = site / "existing.py"
    existing.touch()
    monkeypatch.setattr(runner_python, "__file__", str(package / "server" / "runner_python.py"))
    monkeypatch.setenv(runner_python.RUNNER_PYTHON, str(lib.parent / "python.exe"))
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    preinstall = win_setup.collect_preinstall_paths(SecurityPolicy())
    assert str(package) in preinstall
    assert str(site) not in preinstall
    before = _aces(site.parent), _aces(tmp_path), _aces(existing)
    monkeypatch.setattr(win_setup, "reg_get_str", lambda _key: None)
    monkeypatch.setattr(win_setup, "_reg_set_str", Mock())
    _preinstall_read_acl([str(package)], sid)
    for path in runner_python.runner_search_dirs():
        win_acl.grant_runner_search(path, sid, filesystem_policy={"deny_read": [str(lib)]})
    assert not any(ace[-1] == sid for ace in _aces(lib))
    assert any(ace[-1] == sid for ace in _aces(site))
    for path in runner_python.runner_search_dirs():
        win_acl.grant_runner_search(path, sid, filesystem_policy={})
    for path in (lib, site):
        grants = [ace for ace in _aces(path) if ace[-1] == sid]
        rights = win_constants.FILE_GENERIC_EXECUTE | win_constants.FILE_LIST_DIRECTORY
        assert grants == [(0, 0, rights, sid)]
    sibling = site / "other_package"
    sibling.mkdir()
    assert not any(ace[-1] == sid for ace in _aces(sibling))
    assert before == (_aces(site.parent), _aces(tmp_path), _aces(existing))
    assert any(
        kind == win_constants.ACCESS_ALLOWED_ACE_TYPE and key == sid
        and mask & win_constants.FILE_READ_DATA
        for kind, _, mask, key in _aces(module)
    )


def test_runner_search_respects_profile_junction_and_existing_aces(tmp_path, monkeypatch):
    import _winapi

    sid = "S-1-5-7"
    site = tmp_path / "site-packages"
    site.mkdir()
    profile = os.path.normcase(tmp_path.resolve())
    monkeypatch.setattr(win_acl, "_user_profile_stop_keys", lambda: {profile})
    before = _aces(tmp_path), _aces(site)
    win_acl.grant_runner_search(site / "..", sid, filesystem_policy={})
    link = tmp_path / "link"
    _winapi.CreateJunction(str(site), str(link))
    try:
        win_acl.grant_runner_search(link, sid, filesystem_policy={})
        assert before == (_aces(tmp_path), _aces(site))
    finally:
        link.rmdir()
    for mode, mask in (("ALLOW", win_constants.FILE_GENERIC_READ),
                       ("DENY", win_constants.FILE_LIST_DIRECTORY)):
        _set_ace_no_propagate(str(site), sid, rights=mask, mode=mode, inheritable=False)
    existing = _aces(site)
    win_acl.grant_runner_search(site, sid, filesystem_policy={})
    assert set(existing) <= set(_aces(site))


def test_failed_exec_returns_output_without_workspace_log(tmp_path, monkeypatch):
    monkeypatch.setattr(win_exec, "get_sandbox_profile_dir", lambda: str(tmp_path))
    push = Mock()
    monkeypatch.setattr(win_exec, "_push_log", push)
    output = "failure" + "x" * 512 + "end-of-output"
    command = [os.environ["COMSPEC"], "/d", "/c", f"echo {output} & exit /b 7"]
    host, runner = socket.socketpair()
    with host, runner:
        host.settimeout(5)
        _handle_exec_request(
            runner, {"command": command, "workdir": str(tmp_path), "timeout": 5}, None, str(tmp_path), b"",
        )
        response = json.loads(recv_frame(host, MAX_SEARCH_RESPONSE_BYTES))
    assert response["ok"], response
    assert response["exit_code"] == 7
    assert response["stdout"].strip() == output
    assert any(
        call.args[0] == "WARNING" and f"stdout_preview={output[:512]!r}" in call.args[1]
        for call in push.call_args_list
    )
    assert not (tmp_path / ".exec_failed.log").exists()


def test_search_runner_filters_matches_and_skips_junctions(tmp_path):
    import _winapi

    root = tmp_path / "workspace"
    root.mkdir()
    (root / "keep.txt").touch()
    (root / "skip.txt").touch()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "linked.txt").touch()
    _winapi.CreateJunction(str(outside), str(root / "link"))
    try:
        host, runner = socket.socketpair()
        with host, runner:
            host.settimeout(3)
            _handle_search_files_request(
                runner, {"path": ".", "pattern": "*.txt", "exclude_patterns": ["skip*"]}, str(root),
            )
            response = json.loads(recv_frame(host, MAX_SEARCH_RESPONSE_BYTES))
        assert response["ok"]
        assert [item["path"] for item in response["items"]] == ["keep.txt"]
    finally:
        (root / "link").rmdir()


@pytest.mark.asyncio
@pytest.mark.parametrize("sandbox_runtime", ["process", "windows"])
async def test_windows_search_uses_runner_ipc_and_audits_success(tmp_path, monkeypatch, sandbox_runtime):
    runtime = _RuntimeHarness()
    items = [{"name": "file.txt"}]
    roundtrip = runtime.seed_search_runner("sandbox", items)
    audit = Mock()
    manager = SandboxManager(
        runtime=runtime, audit_logger=audit, state_dir=tmp_path,
        policy_engine=Mock(), policy_reader=SimpleNamespace(load_policy=SecurityPolicy),
    )
    monkeypatch.setattr(manager, "_sandboxes", {
        "sandbox": SandboxRef(id="sandbox", phase=SandboxPhase.READY, runtime=sandbox_runtime),
    })
    monkeypatch.setattr(manager, "_runtime_for", lambda _ref: runtime)
    monkeypatch.setattr(manager, "_enforce_path_policy", AsyncMock())
    assert await manager.search_files_in_sandbox("sandbox", "project", "*.txt") == items
    assert roundtrip.call_args.args[2:4] == (
        REQUEST_TYPE_SEARCH_FILES, {"path": "project", "pattern": "*.txt", "exclude_patterns": []},
    )
    audit.log.assert_called_once_with(
        AuditEventType.FILE_SEARCH, "sandbox", path="project", pattern="*.txt", ok=True, result_count=1,
    )


def _owner(sandbox_id, root, *, deny_read=()):
    return AclOwner.capture(sandbox_id, "S-1-5-7", str(root), [str(root)], [str(root)], [],
                            list(deny_read), [str(root)], set())


@pytest.mark.asyncio
async def test_shared_acl_compares_descendant_rules_and_retains_retry_state(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    existing = _owner("first", root)
    compatible = _owner("second", root / "child")
    compatible.validate([existing])
    with pytest.raises(WindowsAclOwnershipConflict):
        _owner("other", root, deny_read=[str(root / "private")]).validate([existing])

    runtime = _RuntimeHarness()
    lease = Mock()
    runtime.seed_acl_owners(existing, compatible, root, lease)
    revoke = Mock(side_effect=[WindowsAclCleanupError("blocked"), None])
    monkeypatch.setattr(win_acl, "revoke_sandbox_acl", revoke)
    with pytest.raises(WindowsAclCleanupError, match="blocked"):
        await runtime.stop("first")
    assert runtime.has_acl_owner("first")
    lease.close.assert_not_called()
    await runtime.stop("first")
    assert revoke.call_count == 2
    for call in revoke.call_args_list:
        assert call.args == ([str(root)],)
        assert call.kwargs["preserve_roots"] == compatible.roots
    assert not runtime.has_acl_owner("first")
    lease.close.assert_called_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("stage", ["create_job", "spawn", "cancel_spawn"])
async def test_startup_rollback_preserves_original_failure_and_acl_retry(tmp_path, monkeypatch, stage):
    workspace = tmp_path / "workspace"
    policy_path = tmp_path / "policy.yaml"
    policy = SecurityPolicy()
    policy.windows.network.mode = "disabled"
    policy_path.write_text(policy.model_dump_json(), encoding="utf-8")
    monkeypatch.setattr(WindowsRuntime, "_win_workspace_for", staticmethod(lambda _sid: str(workspace)))
    monkeypatch.setenv("JIUWENBOX_SOFT_DELETE", "0")
    monkeypatch.setattr(win_setup, "get_sandbox_user_sid", lambda: None)
    monkeypatch.setattr(win_setup, "get_sandbox_user_password", lambda: "test-password")
    monkeypatch.setattr(win_setup, "ensure_sandbox_user_can_logon", Mock())
    monkeypatch.setattr(win_setup, "get_preinstalled_read_paths", set)
    monkeypatch.setattr(win_setup, "ensure_acl_policy_paths_authorized", Mock())
    monkeypatch.setattr(win_setup, "record_applied_acl_paths", Mock())
    lease = Mock()
    monkeypatch.setattr(win_setup, "hold_active_acl_roots", Mock(return_value=lease))
    monkeypatch.setattr(win_acl, "apply_sandbox_acl", Mock(return_value=[str(workspace)]))
    revoke = Mock(side_effect=[WindowsAclCleanupError("ACL still held"), None])
    monkeypatch.setattr(win_acl, "revoke_sandbox_acl", revoke)
    failure = OSError("startup failed")
    job = Mock(side_effect=failure) if stage == "create_job" else Mock(return_value=123)
    monkeypatch.setattr(win_job, "create_job", job)
    monkeypatch.setattr(win_job, "teardown", Mock())

    loop = asyncio.get_running_loop()

    def spawn(*_args, **_kwargs):
        if stage == "cancel_spawn":
            loop.call_soon_threadsafe(start_task.cancel)
        raise failure

    monkeypatch.setattr(win_exec, "two_hop_spawn_and_authorize", spawn)
    runtime = _RuntimeHarness()
    start_task = asyncio.create_task(runtime.create("sandbox", policy_path))
    if stage == "cancel_spawn":
        with pytest.raises(asyncio.CancelledError):
            await start_task
    else:
        with pytest.raises(type(failure), match="startup failed") as caught:
            await start_task
        assert caught.value is failure

    assert runtime.has_acl_owner("sandbox")
    lease.close.assert_not_called()
    await runtime.stop("sandbox")
    assert revoke.call_count == 2
    lease.close.assert_called_once()


def test_stale_cleanup_preserves_active_parent_and_child_paths(tmp_path, monkeypatch):
    pytest.importorskip("win32file")
    path = tmp_path / "applied_acl_paths.json"
    monkeypatch.setattr(win_setup, "_applied_acl_paths_file", lambda: path)
    active = tmp_path / "parent" / "child"
    old = tmp_path / "stale"
    path.write_text(json.dumps([str(active.parent), str(old), str(active / "leaf")]), encoding="utf-8")
    revoke = Mock()
    monkeypatch.setattr(win_acl, "revoke_sandbox_acl", revoke)
    with win_setup.hold_active_acl_roots([str(active)]):
        with pytest.raises(WindowsAclOwnershipConflict):
            win_setup.hold_active_acl_roots([str(active.parent)])
        assert win_setup.revoke_stale_acl([], sandbox_user_sid="S-1-5-7") == [str(old)]
    revoke.assert_called_once_with([str(old)], sandbox_user_sid="S-1-5-7", strict=True)


def test_revoke_keeps_live_acl_and_removes_unowned_acl(tmp_path, monkeypatch):
    security = pytest.importorskip("win32security")
    sid = "S-1-5-7"
    monkeypatch.setattr(win_acl, "get_synthetic_write_sid", lambda: sid)
    active = tmp_path / "active"
    active.mkdir()
    live, orphan = active / "live.txt", tmp_path / "orphan.txt"
    for path in (live, orphan):
        path.touch()
        _set_ace_no_propagate(str(path), sid, rights=win_constants.FILE_WRITE_DATA, mode="ALLOW", inheritable=False)

    def has_grant(path):
        sd = security.GetFileSecurity(str(path), security.DACL_SECURITY_INFORMATION)
        return (0, 0, win_constants.FILE_WRITE_DATA, sid) in _acl_entries(sd.GetSecurityDescriptorDacl())

    assert has_grant(live) and has_grant(orphan)
    win_acl.revoke_sandbox_acl(str(tmp_path), preserve_roots=(str(active).lower(),), strict=True)
    assert has_grant(live)
    assert not has_grant(orphan)


def test_junction_delete_acl_is_leaf_only(tmp_path):
    import _winapi

    files = pytest.importorskip("win32file")
    import win32security as security

    root = tmp_path / "workspace"
    root.mkdir()
    target = tmp_path / "target"
    target.mkdir()
    link = root / "junction"
    _winapi.CreateJunction(str(target), str(link))
    sid = security.ConvertStringSidToSid("S-1-5-7")
    flags = security.DACL_SECURITY_INFORMATION
    before = _acl_entries(security.GetFileSecurity(str(target), flags).GetSecurityDescriptorDacl())

    def link_entries():
        handle = files.CreateFile(str(link), win_constants.READ_CONTROL, 7, None, 3, 0x02200000, None)
        try:
            return _acl_entries(security.GetKernelObjectSecurity(handle, flags).GetSecurityDescriptorDacl())
        finally:
            handle.Close()

    try:
        _set_ace_no_propagate(str(root), sid, rights=win_constants.FILE_DELETE_ACCESS, mode="ALLOW", inheritable=True)
        assert win_acl.path_through_reparse(str(link))
        with pytest.raises(ValueError, match="reparse point"):
            win_acl.apply_sandbox_acl(str(link), [], [])
        initial = link_entries()
        sync_junction_delete(str(link), [sid], grant=True)
        assert (0, win_constants.INHERITED_ACE, win_constants.FILE_DELETE_ACCESS, "S-1-5-7") in link_entries()
        sync_junction_delete(str(link), [sid])
        assert link_entries() == initial
        assert _acl_entries(security.GetFileSecurity(str(target), flags).GetSecurityDescriptorDacl()) == before
    finally:
        link.rmdir()


def test_junction_ace_parser_keeps_object_ace_type():
    pywintypes = pytest.importorskip("pywintypes")
    security = pytest.importorskip("win32security")
    acl = security.ACL()
    sid = security.ConvertStringSidToSid("S-1-5-7")
    object_type = pywintypes.IID("{9A9F180A-61AD-419C-B11B-E131B0AD3334}")
    acl.AddAccessAllowedObjectAce(
        security.ACL_REVISION_DS, win_constants.INHERITED_ACE, win_constants.FILE_DELETE_ACCESS, object_type, None, sid,
    )
    assert list(_parse_acl_entries([acl.GetAce(0)])) == [
        (security.ACCESS_ALLOWED_OBJECT_ACE_TYPE, win_constants.INHERITED_ACE, win_constants.FILE_DELETE_ACCESS,
         "S-1-5-7"),
    ]

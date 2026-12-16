# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Windows upload and snapshot boundaries, without starting a sandbox account."""

import os
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from jiuwenbox.server import sandbox_manager as manager
from jiuwenbox.supervisor.win_exec import open_runner_write_stream

pytestmark = [pytest.mark.skipif(os.name != "nt", reason="NTFS"), pytest.mark.asyncio]


@pytest.fixture
def box(tmp_path, monkeypatch):
    return _manager_with_runtime(tmp_path, monkeypatch, SimpleNamespace(runtime_name="windows"))


def _manager_with_runtime(tmp_path, monkeypatch, runtime):
    monkeypatch.setattr(manager, "WIN_SANDBOX_WORKSPACE_ROOT", tmp_path)
    runtime.write_file = AsyncMock()
    runtime.file_snapshot = AsyncMock()
    runtime.write_file.return_value = SimpleNamespace(ok=True)
    runtime.file_snapshot.return_value = ({"ok": True}, b"")

    @asynccontextmanager
    async def track(*args, **kwargs):
        yield None, runtime, "windows"

    obj = object.__new__(manager.SandboxManager)
    obj.audit = Mock()
    obj.get_policy = AsyncMock(return_value=None)
    monkeypatch.setattr(obj, "_track_active_op", track)
    obj.exec_in_sandbox = AsyncMock(return_value=SimpleNamespace(exit_code=0))
    return obj, runtime


def policy(tmp_path):
    return SimpleNamespace(
        windows=SimpleNamespace(filesystem=SimpleNamespace(
            allow_write=[str(tmp_path / "explicit")],
            deny_write=["{{ workspace }}/private"],
        )),
        filesystem_policy=SimpleNamespace(
            read_only=[str(tmp_path / "box/readonly")],
            read_write=[str(tmp_path / "writable")],
            bind_mounts=[SimpleNamespace(sandbox_path=str(tmp_path / name), mode=mode)
                         for name, mode in [("mounted", "rw"), ("mounted/locked", "ro")]],
        ),
    )


@pytest.mark.parametrize("name", [
    "other/file", "box2/file", "box/PRIVATE/file", "box/readonly/file", "mounted/locked/file",
    "box/file:stream", "box/readonly./file", "box/NUL", "box/CON.txt", "box/LPT1/file",
])
async def test_denied_before_any_transport(tmp_path, box, name):
    obj, runtime = box
    obj.get_policy.return_value = policy(tmp_path)
    path = str(tmp_path / name)
    with pytest.raises(manager.CodePolicyDenialError):
        await obj.upload_file_to_sandbox("box", path, b"x")
    with pytest.raises(manager.CodePolicyDenialError):
        await obj.file_snapshot("box", {"operation": "compare_replace", "path": path}, b"x")
    runtime.write_file.assert_not_called()
    obj.exec_in_sandbox.assert_not_called()
    runtime.file_snapshot.assert_not_called()


@pytest.mark.parametrize("name", ["box", "explicit", "writable", "mounted"])
async def test_all_roots_allow_local_files_but_reject_junctions(tmp_path, box, name):
    import _winapi

    obj, runtime = box
    if name != "box":
        obj.get_policy.return_value = policy(tmp_path)
    root = tmp_path / name
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    await obj.upload_file_to_sandbox("box", str(root / "file"), b"x")
    runtime.write_file.assert_awaited_once()
    link = root / "link"
    _winapi.CreateJunction(str(outside), str(link))
    try:
        for target in [link / "file", outside / "file"]:
            with pytest.raises(manager.CodePolicyDenialError):
                await obj.upload_file_to_sandbox("box", str(target), b"x")
        runtime.write_file.assert_awaited_once()
    finally:
        link.rmdir()


async def test_fallback_rechecks_before_exec(tmp_path, box):
    obj, runtime = box
    obj.get_policy.side_effect = [None, policy(tmp_path)]
    runtime.write_file.return_value = SimpleNamespace(ok=False, error="unsupported")
    with pytest.raises(manager.CodePolicyDenialError):
        await obj.upload_file_to_sandbox("box", str(tmp_path / "box/private/a"), b"x")
    runtime.write_file.assert_awaited_once()
    obj.exec_in_sandbox.assert_not_called()


async def test_short_path_sent_as_same_long_path(tmp_path, box):
    api = pytest.importorskip("win32api")
    obj, runtime = box
    root = tmp_path / "long workspace name"
    root.mkdir()
    short = api.GetShortPathName(str(root))
    if short == str(root):
        pytest.skip("8.3 names disabled")
    path = os.path.join(short, "file")
    await obj.file_snapshot(root.name, {"path": path, "operation": "compare_replace"}, b"x")
    assert runtime.file_snapshot.await_args.args[1]["path"] == str(root / "file")


async def test_runner_does_not_truncate_hardlink(tmp_path, box):
    obj, runtime = box
    original = tmp_path / "original"
    original.write_bytes(b"keep")
    link = tmp_path / "box/link"
    link.parent.mkdir()
    os.link(original, link)
    with pytest.raises(manager.CodePolicyDenialError):
        await obj.upload_file_to_sandbox("box", str(link), b"x")
    runtime.write_file.assert_not_called()
    obj.exec_in_sandbox.assert_not_called()
    with pytest.raises(PermissionError):
        open_runner_write_stream(str(link))
    assert original.read_bytes() == b"keep"


async def test_long_name_used_by_both_upload_transports(tmp_path, box, monkeypatch):
    obj, runtime = box
    alias = str(tmp_path / "WORKSP~1/file")
    long = str(tmp_path / "workspace long/file")
    realpath = os.path.realpath
    monkeypatch.setattr(os.path, "realpath", lambda p: long if p == alias else realpath(p))
    runtime.write_file.return_value = SimpleNamespace(ok=False, error="unsupported")
    await obj.upload_file_to_sandbox("workspace long", alias, b"x")
    runtime.write_file.assert_awaited_once_with("workspace long", long, b"x", mkdir_parents=True)
    obj.exec_in_sandbox.assert_awaited_once()
    sandbox_id, request = obj.exec_in_sandbox.await_args.args
    assert (sandbox_id, request.command[-1], request.stdin_data) == ("workspace long", long, b"x")


async def test_venv_and_more_specific_allow(tmp_path, monkeypatch, box):
    obj, runtime = box
    venv = tmp_path / "venv"
    monkeypatch.setenv("JIUWENBOX_VENV_DIR", str(venv))
    obj.get_policy.return_value = p = policy(tmp_path)
    await obj.upload_file_to_sandbox("box", str(venv / "ok"), b"x")
    await obj.file_snapshot("box", {"operation": "compare_replace", "path": str(venv / "ok")}, b"x")
    p.windows.filesystem.deny_write.append(str(venv / "private"))
    for blocked in (venv / "private", tmp_path / "mounted/locked"):
        p.windows.filesystem.allow_write.append(str(blocked / "child"))
        with pytest.raises(manager.CodePolicyDenialError):
            await obj.upload_file_to_sandbox("box", str(blocked / "child/a"), b"x")
    runtime.write_file.assert_awaited_once()
    runtime.file_snapshot.assert_awaited_once()


@pytest.mark.parametrize("axis", ["allow_write", "deny_write"])
@pytest.mark.parametrize("root", [
    "relative", "{{bad}}/a", "{{workspace}}/%MR219_MISSING%",
    "{{workspace}}/$MR219_MISSING/a", "{{workspace}}/prefix-${MR219_MISSING}",
    "{{workspace}}/prefix-$MR219_MISSING.log",
])
async def test_invalid_windows_rules_at_create_and_load(tmp_path, monkeypatch, axis, root):
    from jiuwenbox.models.policy import SecurityPolicy
    from jiuwenbox.server.policy_engine import PolicyEngine, PolicyValidationError

    monkeypatch.delenv("MR219_MISSING", raising=False)
    p = SecurityPolicy(windows={"filesystem": {axis: [root]}})
    engine = PolicyEngine(policies_dir=tmp_path)
    with pytest.raises(PolicyValidationError, match="Invalid Windows write root"):
        engine.validate_policy(p)
    path = tmp_path / "policy.yaml"
    path.write_text(p.model_dump_json(), encoding="utf-8")
    with pytest.raises(PolicyValidationError, match="Invalid Windows write root"):
        engine.load_policy_from_file(path)


@pytest.mark.parametrize("existing", [False, True])
async def test_handle_mismatch_removes_only_new_upload(tmp_path, monkeypatch, existing):
    target = tmp_path / "target"
    if existing:
        target.write_bytes(b"keep")
    monkeypatch.setattr(os.path, "samestat", lambda *args: False)
    with pytest.raises(PermissionError, match="Upload handle"):
        open_runner_write_stream(str(target))
    if existing:
        assert target.read_bytes() == b"keep"
    else:
        assert not target.exists()


async def test_runner_new_upload_survives_success(tmp_path):
    target = tmp_path / "created"
    with open_runner_write_stream(str(target)) as stream:
        stream.write(b"success")
    assert target.read_bytes() == b"success"


@pytest.mark.parametrize("extra", ["venv", "read_write", "rw", "denied_parent"])
async def test_workspace_survives_runtime_acl_capture(tmp_path, monkeypatch, extra):
    from jiuwenbox.models.policy import SecurityPolicy
    from jiuwenbox.server.runtime.windows import runtime as win
    from jiuwenbox.supervisor import win_acl, win_exec, win_job, win_setup

    obj, runtime = _manager_with_runtime(tmp_path, monkeypatch, win.WindowsRuntime())
    workspace = tmp_path / "box"
    other = str(tmp_path / "extra")
    monkeypatch.setattr(win, "WIN_SANDBOX_WORKSPACE_ROOT", tmp_path)
    monkeypatch.setenv("JIUWENBOX_SOFT_DELETE", "0")
    monkeypatch.delenv("JIUWENBOX_VENV_DIR", raising=False)
    files = {}
    if extra == "venv":
        monkeypatch.setenv("JIUWENBOX_VENV_DIR", other)
    elif extra == "read_write":
        files["read_write"] = [other]
    else:
        files["bind_mounts"] = [{"host_path": other, "sandbox_path": other, "mode": "rw"}]
    p = SecurityPolicy(filesystem_policy=files)
    p.windows.network.mode = "disabled"
    p.windows.filesystem.deny_write = ["{{ workspace }}/locked"]
    if extra == "denied_parent":
        p.windows.filesystem.deny_write.append(str(tmp_path))
    obj.get_policy.return_value = p
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(p.model_dump_json(), encoding="utf-8")

    # Keep the real create, ACL capture and manager checks. Stub only OS/IPC effects.
    monkeypatch.setattr(win_setup, "get_sandbox_user_sid", lambda: None)
    monkeypatch.setattr(win_setup, "get_sandbox_user_password", lambda: "test-password")
    monkeypatch.setattr(win_setup, "get_preinstalled_read_paths", set)
    for name in ("ensure_sandbox_user_can_logon", "ensure_acl_policy_paths_authorized",
                 "record_applied_acl_paths", "hold_active_acl_roots"):
        monkeypatch.setattr(win_setup, name, Mock())
    apply_acl = Mock(return_value=[str(workspace)])
    monkeypatch.setattr(win_acl, "apply_sandbox_acl", apply_acl)
    monkeypatch.setattr(win_acl, "revoke_sandbox_acl", Mock())
    monkeypatch.setattr(win_job, "create_job", Mock(return_value=123))
    monkeypatch.setattr(win_job, "teardown", Mock())
    monkeypatch.setattr(win_exec, "two_hop_spawn_and_authorize", Mock(return_value=(123, 456)))
    monkeypatch.setattr(win_exec, "stop_runner", Mock())
    monkeypatch.setattr(runtime, "_win_log_reader_blocking", Mock())
    monkeypatch.setattr(runtime, "_wait_win_runner_ready", AsyncMock())
    monkeypatch.setattr(runtime, "_send_runner_shutdown", AsyncMock())
    await runtime.create("box", policy_file)
    assert set(apply_acl.call_args.args[1]) == {str(workspace), other}
    assert os.path.normcase(workspace) in runtime.write_roots("box")[0]
    if extra == "denied_parent":
        assert str(workspace) in apply_acl.call_args.args[2]
        assert os.path.normcase(workspace) in runtime.write_roots("box")[1]
        with pytest.raises(manager.CodePolicyDenialError):
            await obj.upload_file_to_sandbox("box", str(workspace / "file"), b"x")
        await runtime.stop("box")
        return
    await obj.upload_file_to_sandbox("box", str(workspace / "ok"), b"x")
    payload = {"operation": "compare_replace", "path": str(workspace / "ok")}
    await obj.file_snapshot("box", payload, b"x")
    monkeypatch.setenv("JIUWENBOX_VENV_DIR", str(tmp_path / "new-env"))
    for path in (tmp_path / "new-env/file", workspace / "locked/file"):
        with pytest.raises(manager.CodePolicyDenialError):
            await obj.upload_file_to_sandbox("box", str(path), b"x")
        with pytest.raises(manager.CodePolicyDenialError):
            await obj.file_snapshot("box", {"operation": "compare_replace", "path": str(path)}, b"x")
    runtime.write_file.assert_awaited_once()
    runtime.file_snapshot.assert_awaited_once()
    await runtime.stop("box")


async def test_literal_dollar_in_windows_root(tmp_path, box, monkeypatch):
    monkeypatch.delenv("Recycle", raising=False)
    obj, runtime = box
    obj.get_policy.return_value = p = policy(tmp_path)
    root = tmp_path / "$Recycle.Bin"
    p.windows.filesystem.allow_write = [str(root)]
    await obj.upload_file_to_sandbox("box", str(root / "ok"), b"x")
    runtime.write_file.assert_awaited_once()


async def test_portable_mount_rejected_before_windows_acl_setup(tmp_path, monkeypatch):
    from jiuwenbox.models.policy import SecurityPolicy
    from jiuwenbox.server.policy_engine import PolicyEngine, PolicyValidationError
    from jiuwenbox.server.runtime.windows import runtime as win

    monkeypatch.setattr(win, "WIN_SANDBOX_WORKSPACE_ROOT", tmp_path)
    p = SecurityPolicy(filesystem_policy={"read_write": ["/home"]})
    engine = PolicyEngine(policies_dir=tmp_path)
    policy_file = engine.write_sandbox_policy("portable", p)
    assert engine.load_policy_from_file(policy_file).filesystem_policy.read_write == ["/home"]
    with pytest.raises(PolicyValidationError, match="Invalid Windows write root"):
        await win.WindowsRuntime().create("portable", policy_file)
    assert not (tmp_path / "portable").exists()

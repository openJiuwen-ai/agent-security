# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

import os
from pathlib import Path

import pytest

from agent_shield.tool_permission.engine import PermissionEngine
from agent_shield.tool_permission.fileguard import file_tool_specs as specs
from agent_shield.tool_permission.fileguard.outbound_paths import (
    InvalidFileArgument,
    resolve_outbound_path,
)
from agent_shield.tool_permission.fileguard.path_extract import extract_accesses_native
from agent_shield.tool_permission.models import PermissionLevel
from agent_shield.tool_permission.runtime.grants import operation_subject


@pytest.fixture
def registered(monkeypatch):
    monkeypatch.setattr(specs, "_FILE_TOOL_REGISTRY", {})
    specs.register_file_tool(specs.FileToolSpec("video", "inputs.clip.path", "write"))
    return "video"


@pytest.mark.parametrize("localhost", [True, False])
def test_registered_nested_uri_round_trip(tmp_path, registered, localhost):
    target = tmp_path / "测试 file %20 $HOME #.txt"
    uri = target.as_uri()
    if localhost:
        uri = uri.replace("file:///", "FILE://localhost/")
    args = {"inputs": {"clip": {"path": uri}}, "other": {"path": "ignored"}}
    assert extract_accesses_native(registered, args, None) == [(target, "write", "tool_arg")]
    assert resolve_outbound_path(uri) == target
    assert extract_accesses_native("save_file_to_file_manager", {"url": uri}, None) == [
        (target, "read", "tool_arg")
    ]
    assert extract_accesses_native(registered, {"inputs.clip.path": "a"}, tmp_path) == [
        (tmp_path / "a", "write", "tool_arg")
    ]
    with pytest.raises(InvalidFileArgument):
        extract_accesses_native(registered, {**args, "inputs.clip.path": "a"}, tmp_path)


@pytest.mark.parametrize("url", ["https://example.org/x", "HTTP://example.org/x"])
def test_web_url_is_not_a_local_file(tmp_path, registered, url):
    assert extract_accesses_native(registered, {"inputs": {"clip": {"path": url}}}, tmp_path) == []
    assert extract_accesses_native("save_media_to_gallery", {"url": url}, tmp_path) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("uri", [
    "file:relative", "file://", "file://user@host/share", "file://host:80/share",
    "file://[invalid/a", "file:///a%00", "file:///a%xy", "file:///a%FF",
    "file:///a?b", "file:///a#b", "file:////./device", "file://host/../a",
])
async def test_bad_uri_is_denied(tmp_path, uri):
    engine = PermissionEngine({"tools": {"read_file": "allow"}, "runtime": {
        "workspace_root": str(tmp_path),
    }})
    result = await engine.check_permission("read_file", {"file_path": uri})
    assert result.permission == PermissionLevel.DENY
    with pytest.raises(InvalidFileArgument):
        resolve_outbound_path(uri, tmp_path)


@pytest.mark.asyncio
async def test_nested_write_hits_real_file_policy(tmp_path, registered):
    target = tmp_path / "secret file"
    engine = PermissionEngine({
        "tools": {registered: "allow"}, "runtime": {"workspace_root": str(tmp_path)},
        "file_guard": {"enabled": True, "paths": [{"path": str(target), "write": "deny"}]},
    })
    args = {"inputs": {"clip": {"path": target.as_uri()}}}
    result = await engine.check_permission(registered, args)
    assert result.permission == PermissionLevel.DENY


@pytest.fixture
def no_share_lookup(monkeypatch):
    import ntpath

    def guard(func):
        def checked(path, *args, **kwargs):
            if str(path).replace("/", "\\").startswith("\\\\"):
                pytest.fail("UNC lookup during authorization")
            return func(path, *args, **kwargs)
        return checked

    for module, name in [(ntpath, "_getfinalpathname"), (os, "stat"), (os, "lstat")]:
        monkeypatch.setattr(module, name, guard(getattr(module, name)))


@pytest.mark.skipif(os.name != "nt", reason="Windows paths")
def test_drive_and_unc_paths(registered, no_share_lookup):
    for raw, expected in [
        ("file://server/share/a%20b", "//server/share/a b"),
        ("file:///C:/docs/a", "C:/docs/a"), ("C://docs/a", "C:/docs/a"),
    ]:
        args = {"inputs.clip.path": raw}
        accesses = extract_accesses_native(registered, args, None)
        assert accesses == [(Path(expected), "write", "tool_arg")]


@pytest.mark.skipif(os.name != "nt", reason="Windows native path lookup")
@pytest.mark.asyncio
@pytest.mark.parametrize("enabled", [False, True])
async def test_unc_permission_never_queries_share(tmp_path, no_share_lookup, registered, enabled):
    config = {
        "enabled": enabled, "runtime": {
            "workspace_root": str(tmp_path), "immutable_control_roots": [str(tmp_path / "cfg")],
        },
        "file_guard": {"enabled": True}, "package_builtin_rules": False,
    }
    engine = PermissionEngine(config)
    uri = "file://server/share/.git/config"
    for raw in (uri, r"\\server\share\.git\config"):
        args = {"inputs.clip.path": raw}
        result = await engine.check_permission(registered, args)
        assert result.permission == PermissionLevel.ASK
        assert result.manual_approval_required
        subject = operation_subject(registered, args, config, tmp_path)
        assert subject["accesses"] == [(r"\\server\share\.git\config", "write")]
    await engine.check_permission("read_file", {"path": uri})


@pytest.mark.skipif(os.name != "nt", reason="Windows native path lookup")
@pytest.mark.asyncio
async def test_unc_shell_matcher_and_native_interpreter(tmp_path, no_share_lookup):
    from agent_shield.tool_permission.fileguard.path_matchers import contains_path
    from agent_shield.tool_permission.fileguard.shell_paths import analyze_posix_shell_paths
    from agent_shield.tool_permission.runtime.command_identity import bind_native_command
    from agent_shield.tool_permission.runtime.engine import PermissionEngine as RuntimeEngine

    root = "//server/share/repo"
    script = root + "/.git/hooks/pre-commit"
    assert contains_path(root, script)
    assert not contains_path(root, "//server/share/repo2/script")
    result = analyze_posix_shell_paths(f"cat {script}", "", "bash", tmp_path)
    assert [a.path for a in result.accesses] == [Path(script)]
    for cmd in (f"cd {root}", f"mkdir -p {root}/new"):
        result = analyze_posix_shell_paths(cmd, "", "bash", tmp_path)
        assert result.coverage == "partial"
    engine = RuntimeEngine({"enabled": False}, workspace_root=tmp_path)
    engine.set_permission_checks_active(lambda: False)
    args = {"command": "python script", "shell_type": "bash"}
    with bind_native_command("bash", args, None, words=["python", script]):
        decision = await engine.check_permission("bash", args, file_accesses=[])
    assert decision.needs_approval

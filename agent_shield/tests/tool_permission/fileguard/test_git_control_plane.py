# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

import os
from pathlib import Path

import pytest

from agent_shield.tool_permission.engine import PermissionEngine
from agent_shield.tool_permission.fileguard.git_control_plane import GIT_CONTROL_PLANE_RULE
from agent_shield.tool_permission.models import PermissionLevel as L
from agent_shield.tool_permission.runtime.engine import PermissionEngine as RuntimeEngine


@pytest.fixture(autouse=True)
def isolated_git_config(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "global.config"))
    monkeypatch.delenv("GIT_CONFIG_COUNT", raising=False)
    monkeypatch.delenv("GIT_DIR", raising=False)


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled", [False, True])
async def test_ps_spaced_output_flag_requires_exact_git_approval(tmp_path, enabled):
    engine = PermissionEngine({
        "enabled": enabled, "runtime": {"workspace_root": str(tmp_path)},
        "tools": {"powershell": "allow"}, "package_builtin_rules": False, "shell_allowlist": None,
    })
    args = {"command": "iwr https://example.org -OutFile: ./.git/config"}
    result = await engine.check_permission("powershell", args)
    assert result.permission == L.ASK and result.matched_rule == GIT_CONTROL_PLANE_RULE
    assert result.manual_approval_required and not result.ask_accesses


@pytest.mark.asyncio
async def test_global_custom_hooks_path(tmp_path):
    (tmp_path / "global.config").write_text(
        f"[core]\n hooksPath = {(tmp_path / 'scripts').as_posix()}\n", encoding="utf-8",
    )
    engine = PermissionEngine({"enabled": False, "runtime": {"workspace_root": str(tmp_path)}})
    result = await engine.check_permission("write_file", {"path": "scripts/update"})
    assert result.permission == L.ASK and result.manual_approval_required


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled", [False, True])
@pytest.mark.parametrize("name", [
    "repo/.git", "repo/.git/config", "repo/.git/config.worktree", "bare.git/config",
    "bare.git/hooks/custom", "repo/.git/worktrees/test/hooks/custom", "custom/pre-commit",
    "repo/.git/modules/a/gitdir", "repo/.git/worktrees/a/commondir", "external/pre-push.sh",
    "repo/.git/hooks/update.py", "custom/hooks/post-merge.py", "custom/pre-push.exe",
])
async def test_git_floor_inside_and_outside_workspace(tmp_path, name, enabled):
    workspace = tmp_path / "repo"
    target = tmp_path / name
    engine = PermissionEngine({
        "enabled": enabled, "package_builtin_rules": False,
        "runtime": {"workspace_root": str(workspace)},
        "tools": {"write_file": "allow", "read_file": "allow"},
    })
    args = {"path": os.path.relpath(target, workspace)}
    result = await engine.check_permission("write_file", args)
    assert result.permission == L.ASK and result.matched_rule == GIT_CONTROL_PLANE_RULE
    assert result.manual_approval_required and not result.ask_accesses
    assert (await engine.check_permission("read_file", args)).permission == L.ALLOW
    native = RuntimeEngine(
        {"enabled": enabled, "package_builtin_rules": False}, workspace_root=workspace,
    )
    src = tmp_path / "src"
    result = native.check_file_accesses([(src, "read"), (target, "delete")])
    assert result.needs_approval and result.matched_rule == GIT_CONTROL_PLANE_RULE
    assert result.external_paths[:2] == [os.path.normcase(str(p)) for p in (src, target)]


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.parametrize("name", [
    "src/config", "hooks/custom", ".git/hooks/pre-commit.sample",
    "src/update.py", "update.json", "db/update.sql", "docs/post-merge.md",
    "update", "docs/update", "docs/pre-commit", "pre-commit", "ci/pre-commit.cmd",
    "ci/pre-commit.ps1", "ci/pre-commit.bat",
])
async def test_ordinary_files_and_inactive_samples(tmp_path, name, enabled):
    engine = PermissionEngine({
        "enabled": enabled,
        "runtime": {
            "workspace_root": str(tmp_path), "immutable_control_roots": [str(tmp_path / "cfg")],
        },
        "tools": {"write_file": "allow"}, "package_builtin_rules": False,
    })
    result = await engine.check_permission("write_file", {"path": name})
    assert result.permission == L.ALLOW
    assert not result.manual_approval_required
    native = RuntimeEngine({
        "enabled": enabled, "package_builtin_rules": False, "file_guard": {"enabled": False},
    }, workspace_root=tmp_path)
    assert native.check_file_accesses([(tmp_path / name, "write")]).is_allowed


@pytest.mark.asyncio
@pytest.mark.parametrize("deny", [False, True])
async def test_git_ignores_remembered_shell_and_preserves_deny(tmp_path, deny):
    cmd = "echo ok > .git/config"
    config = {
        "package_builtin_rules": False, "shell_allowlist": None,
        "runtime": {"workspace_root": str(tmp_path)},
        "tools": {"bash": "deny" if deny else "allow"},
        "approval_overrides": [
            {"tools": ["bash"], "pattern": text, "action": "allow"} for text in (cmd, "echo ok")
        ],
    }
    engine = PermissionEngine(config)
    result = await engine.check_permission("bash", {"command": cmd, "shell_type": "bash"})
    assert result.permission == (L.DENY if deny else L.ASK)
    if not deny:
        assert result.matched_rule == GIT_CONTROL_PLANE_RULE
    ordinary = await engine.check_permission("bash", {"command": "echo ok", "shell_type": "bash"})
    assert ordinary.permission == L.ALLOW
    assert "approval_overrides" in ordinary.matched_rule


@pytest.mark.asyncio
@pytest.mark.parametrize("cmd", ["touch pre-commit", "rm pre-commit", "chmod +x pre-commit"])
async def test_custom_hooks_with_bare_operands(tmp_path, cmd):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git/config").write_text("[core]\n hooksPath = .\n", encoding="utf-8")
    engine = PermissionEngine({"enabled": False, "runtime": {"workspace_root": str(tmp_path)}})
    result = await engine.check_permission("bash", {"command": cmd, "shell_type": "bash"})
    assert result.permission == L.ASK
    assert result.matched_rule == GIT_CONTROL_PLANE_RULE


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled", [True, False])
async def test_custom_hooks_path_scopes_bare_names(tmp_path, enabled):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git/config").write_text('[core]\n hooksPath = "ci/custom hooks"\n', encoding="utf-8")
    config = {"enabled": enabled, "runtime": {"workspace_root": str(tmp_path)},
              "package_builtin_rules": False, "tools": {"write_file": "allow"}}
    engine = PermissionEngine(config)
    native = RuntimeEngine(config, workspace_root=tmp_path)
    for directory, protected in [("ci/custom hooks", True), ("docs", False)]:
        target = tmp_path / directory / "pre-commit"
        result = await engine.check_permission("write_file", {"path": str(target)})
        assert result.permission == (L.ASK if protected else L.ALLOW)
        assert native.check_file_accesses([(target, "write")]).needs_approval == protected


@pytest.mark.asyncio
async def test_ambiguous_hooks_config_retains_protection(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git/config").write_text("[include]\n path = other\n", encoding="utf-8")
    engine = PermissionEngine({"enabled": False, "runtime": {"workspace_root": str(tmp_path)}})
    result = await engine.check_permission("write_file", {"path": "ci/update"})
    assert result.permission == L.ASK


def test_native_batch_deny_and_invalid_paths(tmp_path):
    engine = RuntimeEngine({"enabled": True}, workspace_root=tmp_path,
                           immutable_control_roots=[tmp_path / "settings"])
    accesses = [(tmp_path / ".git/config", "write"), (tmp_path / "settings/a", "delete")]
    assert engine.check_file_accesses(accesses).is_denied
    assert engine.check_file_accesses(accesses[::-1]).is_denied
    engine.set_permission_checks_active(lambda: False)
    assert engine.check_file_accesses(accesses).needs_approval
    assert engine.check_file_accesses([(Path("relative"), "write")]).is_denied
    assert engine.check_file_accesses([(Path("relative"), "read")]).is_allowed
    if os.name == "nt":
        ads = tmp_path / ".git/config:stream"
        assert engine.check_file_accesses([(ads, "write")]).needs_approval


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.parametrize("cmd", [
    "echo hi > $UNSET_DIR/.git/hooks/pre-commit",
    "touch $UNSET_DIR/.git/config",
    "python $UNSET_DIR/.git/hooks/custom",
    "unknown --target=.git/config",
    "unknown --target=$UNSET_DIR/.git/config",
    "touch $UNSET_DIR/hooks/pre-commit",
    "unknown --target=$UNSET_DIR/hooks/update",
    "echo hi > $UNSET_DIR/config.worktree",
])
async def test_uncertain_git_target_cannot_be_approved(tmp_path, monkeypatch, enabled, cmd):
    monkeypatch.delenv("UNSET_DIR", raising=False)
    engine = PermissionEngine({
        "enabled": enabled, "runtime": {"workspace_root": str(tmp_path)},
        "tools": {"bash": "allow"}, "package_builtin_rules": False, "shell_allowlist": None,
        "approval_overrides": [{"tools": ["bash"], "pattern": cmd, "action": "allow"}],
    })
    result = await engine.check_permission("bash", {"command": cmd, "shell_type": "bash"})
    assert result.permission == L.DENY
    assert result.matched_rule == GIT_CONTROL_PLANE_RULE


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled", [False, True])
@pytest.mark.parametrize("cmd", [
    "echo hi > $UNSET_DIR/update", "touch $UNSET_DIR/pre-commit",
    "unknown --target=$UNSET_DIR/update", "unknown --target=/tmp/$UNSET_DIR/pre-commit",
])
async def test_dynamic_bare_hook_name_is_not_git_evidence(tmp_path, monkeypatch, enabled, cmd):
    monkeypatch.delenv("UNSET_DIR", raising=False)
    engine = PermissionEngine({
        "enabled": enabled, "runtime": {"workspace_root": str(tmp_path)},
        "tools": {"bash": "allow"}, "package_builtin_rules": False, "shell_allowlist": None,
    })
    result = await engine.check_permission("bash", {"command": cmd, "shell_type": "bash"})
    assert result.permission == L.ALLOW
    assert result.matched_rule != GIT_CONTROL_PLANE_RULE


@pytest.mark.asyncio
@pytest.mark.parametrize("alias_type", ["link", "short"])
async def test_workspace_alias_preserves_custom_hook_scope(tmp_path, alias_type, monkeypatch):
    root = tmp_path / "long workspace name"
    (root / ".git").mkdir(parents=True)
    (root / ".git/config").write_text("[core]\nhooksPath = ci\n", encoding="utf-8")
    if alias_type == "short":
        alias = tmp_path / "LONGWO~1"
        realpath = os.path.realpath

        def expand_short(value, **kwargs):
            path = Path(value)
            if path.is_relative_to(alias):
                value = root / path.relative_to(alias)
            return realpath(value, **kwargs)

        monkeypatch.setattr(os.path, "realpath", expand_short)
    else:
        alias = tmp_path / "alias"
        try:
            alias.symlink_to(root, target_is_directory=True)
        except OSError:
            if os.name != "nt":
                raise
            import _winapi
            _winapi.CreateJunction(str(root), str(alias))
    engine = PermissionEngine({"enabled": False, "runtime": {"workspace_root": str(alias)}})
    native = RuntimeEngine({"enabled": False}, workspace_root=alias)
    for subdir, protected in [("docs", False), ("ci", True)]:
        result = await engine.check_permission("write_file", {"path": f"{subdir}/update"})
        assert result.permission == (L.ASK if protected else L.ALLOW)
        for base in (root, alias):
            result = native.check_file_accesses([(base / subdir / "update", "write")])
            assert result.needs_approval == protected
    assert native.check_file_accesses([(tmp_path / "outside/update", "write")]).needs_approval


@pytest.mark.asyncio
async def test_unrelated_opaque_and_dynamic_commands_keep_disabled_policy(tmp_path, monkeypatch):
    monkeypatch.delenv("UNSET_DIR", raising=False)
    engine = PermissionEngine({"enabled": False, "runtime": {"workspace_root": str(tmp_path)}})
    for cmd in ("echo hi > $UNSET_DIR/notes.txt", "iex $cmd", "powershell -EncodedCommand AAAA"):
        result = await engine.check_permission("powershell", {"command": cmd})
        assert result.permission == L.ALLOW
    result = await engine.check_permission("powershell", {
        "command": 'iex "$UNSET_DIR/.git/hooks/pre-commit"',
    })
    assert result.permission == L.DENY

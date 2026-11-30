# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

import pytest

from agent_shield.tool_permission import PermissionLevel
from agent_shield.tool_permission.engine import PermissionEngine
from agent_shield.tool_permission.fileguard.file_guard import build_file_guard_checker


def _run(awaitable):
    return asyncio.run(awaitable)


def test_file_guard_denies_outside_workspace() -> None:
    with tempfile.TemporaryDirectory() as workspace:
        engine = PermissionEngine({
            "file_guard": {
                    "enabled": True,
                    "defaults": {"read": "deny", "write": "deny", "exec": "deny"},
                    "workspace": {"read": "allow", "write": "allow", "exec": "allow"},
                },
            "runtime": {"workspace_root": workspace},
            "package_builtin_rules": False,
            "tools": {"read_file": "allow"},
        })
        outside = str(Path(workspace).parent / "outside-secret.txt")
        result = _run(engine.check_permission("read_file", {"path": outside}))
        assert result.permission is PermissionLevel.DENY
        assert result.matched_rule is not None
        assert "file_guard" in result.matched_rule


def test_composed_config_still_allows_discard_sinks() -> None:
    """A layered (composed) config must keep the builtin /dev/null exemption."""

    with tempfile.TemporaryDirectory() as workspace:
        perms = {
            "file_guard": {
                "enabled": True,
                "defaults": {"read": "ask", "write": "ask", "exec": "ask"},
                "workspace": {"read": "allow", "write": "allow", "exec": "allow"},
            },
            "composition": {
                "schema_version": 1,
                "revision": "synthetic",
                "source_order": ["user", "cloud", "builtin"],
            },
        }
        checker = build_file_guard_checker(perms, workspace_root=Path(workspace))
        assert checker is not None
        assert checker.evaluate_accesses([(Path("/dev/null"), "write")]) is None

        # The exemption stays specific to discard sinks: other outside paths
        # still fall through to the composed defaults.
        other = checker.evaluate_accesses([(Path("/tmp/other.txt"), "write")])
        assert other is not None
        assert other.permission is PermissionLevel.ASK


def _composed_perms(paths: list[dict], source_order: list[str] | None = None) -> dict:
    return {
        "file_guard": {
            "enabled": True,
            "defaults": {"read": "allow", "write": "allow", "exec": "allow"},
            "paths": paths,
        },
        "composition": {
            "schema_version": 1,
            "revision": "synthetic",
            "source_order": source_order or ["user", "cloud", "builtin"],
        },
    }


def test_composed_path_rule_without_layer_keeps_its_deny() -> None:
    """缺 layer 的规则不能再被静默丢弃：兜底成用户层后 deny 仍然生效。"""
    with tempfile.TemporaryDirectory() as workspace:
        secret = Path(workspace) / "secret.txt"
        perms = _composed_perms([{"path": secret.as_posix(), "read": "deny"}])

        checker = build_file_guard_checker(perms, workspace_root=Path(workspace))
        assert checker is not None
        result = checker.evaluate_accesses([(secret, "read")])

        assert result is not None
        assert result.permission is PermissionLevel.DENY
        assert "source:user" in (result.matched_rule or "")


def test_composed_path_rule_with_unknown_layer_is_a_config_error() -> None:
    """layer 写错与 source_order 写错同样处理：直接报错，不退化成放行。"""
    with tempfile.TemporaryDirectory() as workspace:
        perms = _composed_perms([
            {"path": (Path(workspace) / "secret.txt").as_posix(),
             "read": "deny", "layer": "bogus"},
        ])

        with pytest.raises(ValueError):
            build_file_guard_checker(perms, workspace_root=Path(workspace))


def test_composed_path_rule_with_explicit_layer_is_unchanged() -> None:
    with tempfile.TemporaryDirectory() as workspace:
        secret = Path(workspace) / "secret.txt"
        perms = _composed_perms([
            {"path": secret.as_posix(), "read": "deny", "layer": "user"},
        ])

        checker = build_file_guard_checker(perms, workspace_root=Path(workspace))
        assert checker is not None
        result = checker.evaluate_accesses([(secret, "read")])

        assert result is not None
        assert result.permission is PermissionLevel.DENY
        assert "source:user" in (result.matched_rule or "")


def test_non_composed_path_rule_without_layer_is_unchanged() -> None:
    with tempfile.TemporaryDirectory() as workspace:
        secret = Path(workspace) / "secret.txt"
        perms = {
            "file_guard": {
                "enabled": True,
                "defaults": {"read": "allow", "write": "allow", "exec": "allow"},
                "paths": [{"path": secret.as_posix(), "read": "deny"}],
            },
        }

        checker = build_file_guard_checker(perms, workspace_root=Path(workspace))
        assert checker is not None
        result = checker.evaluate_accesses([(secret, "read")])

        assert result is not None
        assert result.permission is PermissionLevel.DENY


def _path_engine(workspace: str, file_guard: dict, tools: dict | None = None) -> PermissionEngine:
    return PermissionEngine({
        "file_guard": file_guard,
        "runtime": {"workspace_root": workspace},
        "package_builtin_rules": False,
        "tools": tools or {"write_file": "allow", "glob": "allow", "powershell": "allow"},
    })


def test_read_deny_only_keeps_explicit_read_deny_from_forcing_write_deny() -> None:
    with tempfile.TemporaryDirectory() as workspace:
        secret = Path(workspace) / "secret"
        secret.mkdir()
        target = str(secret / "note.txt")
        common = {
            "enabled": True,
            "defaults": {"read": "ask", "write": "ask", "exec": "ask"},
            "workspace": {"read": "allow", "write": "allow", "exec": "allow"},
            "paths": [{
                "path": str(secret),
                "read": "deny",
                "write": "allow",
                "exec": "allow",
            }],
        }
        stable = build_file_guard_checker(
            {"file_guard": {**common, "read_deny_only": True}},
            workspace_root=Path(workspace),
        )
        assert stable is not None
        assert stable.evaluate("write_file", {"path": target}) is None
        current = build_file_guard_checker(
            {"file_guard": common},
            workspace_root=Path(workspace),
        )
        assert current is not None
        denied = current.evaluate("write_file", {"path": target})
        assert denied is not None
        assert denied.permission is PermissionLevel.DENY


def test_read_deny_only_missing_axis_stays_ask() -> None:
    with tempfile.TemporaryDirectory() as workspace:
        secret = Path(workspace) / "secret"
        secret.mkdir()
        target = str(secret / "note.txt")
        common = {
            "enabled": True,
            "defaults": {"read": "deny", "write": "deny", "exec": "deny"},
            "workspace": {"read": "allow", "write": "allow", "exec": "allow"},
            "paths": [{"path": str(secret), "read": "allow"}],
        }
        stable = _path_engine(workspace, {**common, "read_deny_only": True})
        asked = _run(stable.check_permission("write_file", {"path": target}))
        assert asked.permission is PermissionLevel.ASK
        current = _path_engine(workspace, common)
        denied = _run(current.check_permission("write_file", {"path": target}))
        assert denied.permission is PermissionLevel.DENY


def test_read_deny_only_glob_uses_pattern_as_path() -> None:
    with tempfile.TemporaryDirectory() as workspace:
        outside = str(Path(workspace).parent / "outside-glob.txt")
        common = {
            "enabled": True,
            "defaults": {"read": "deny", "write": "deny", "exec": "deny"},
            "workspace": {"read": "allow", "write": "allow", "exec": "allow"},
        }
        stable = _path_engine(workspace, {**common, "read_deny_only": True})
        judged = _run(stable.check_permission("glob", {"pattern": outside, "path": workspace}))
        assert judged.permission is PermissionLevel.DENY
        assert judged.matched_rule != "file_guard:glob_pattern"
        current = _path_engine(workspace, common)
        rejected = _run(current.check_permission("glob", {"pattern": outside, "path": workspace}))
        assert rejected.matched_rule == "file_guard:glob_pattern"


def test_evaluate_component_reaches_read_deny_only_file_guard() -> None:
    with tempfile.TemporaryDirectory() as workspace:
        secret = Path(workspace) / "secret"
        secret.mkdir()
        target = str(secret / "note.txt")
        engine = PermissionEngine({
            "file_guard": {
                "enabled": True,
                "read_deny_only": True,
                "defaults": {"read": "ask", "write": "ask", "exec": "ask"},
                "workspace": {"read": "allow", "write": "allow", "exec": "allow"},
                "paths": [{
                    "path": str(secret),
                    "read": "deny",
                    "write": "allow",
                    "exec": "allow",
                }],
            },
            "runtime": {"workspace_root": workspace, "trusted_dirs": []},
            "package_builtin_rules": False,
        })
        assert engine.component_active("file_guard") is True
        result = engine.evaluate_component("file_guard", "write_file", {"path": target})
        assert result is None


def test_read_deny_only_powershell_is_not_a_path_shell() -> None:
    with tempfile.TemporaryDirectory() as workspace:
        outside = str(Path(workspace).parent / "outside-ps.txt")
        common = {
            "enabled": True,
            "defaults": {"read": "deny", "write": "deny", "exec": "deny"},
            "workspace": {"read": "allow", "write": "allow", "exec": "allow"},
        }
        command = f"type {outside}"
        stable = _path_engine(workspace, {**common, "read_deny_only": True})
        skipped = _run(stable.check_permission("powershell", {"command": command}))
        assert skipped.permission is PermissionLevel.ALLOW
        current = _path_engine(workspace, common)
        denied = _run(current.check_permission("powershell", {"command": command}))
        assert denied.permission is PermissionLevel.DENY


def test_dev_null_redirect_write_is_allowed_by_builtin_path() -> None:
    with tempfile.TemporaryDirectory() as workspace:
        engine = PermissionEngine({
            "package_builtin_rules": False,
            "shell_allowlist": None,
            "tools": {"bash": "allow"},
            "runtime": {"workspace_root": workspace},
            "file_guard": {
                "enabled": True,
                "defaults": {"read": "allow", "write": "ask", "exec": "ask"},
                "workspace": {"read": "allow", "write": "allow", "exec": "allow"},
            },
        })
        allowed = _run(engine.check_permission(
            "bash", {"command": "cat ./a 2>/dev/null", "shell_type": "bash"},
        ))
        assert allowed.permission is PermissionLevel.ALLOW
        outside = (Path(workspace).parent / "outside.log").as_posix()
        asked = _run(engine.check_permission(
            "bash", {"command": f"echo hi > {outside}", "shell_type": "bash"},
        ))
        assert asked.permission is PermissionLevel.ASK

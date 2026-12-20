# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

import pytest

from agent_shield.tool_permission import PermissionLevel
from agent_shield.tool_permission.engine import PermissionEngine
from agent_shield.tool_permission.fileguard.file_guard import (
    build_file_guard_checker,
    normalize_path_guard_config,
)


def _run(awaitable):
    return asyncio.run(awaitable)


@pytest.mark.parametrize("source_order", [["user", "cloud"], ["cloud"]])
def test_composed_path_rule_without_layer_keeps_deny(tmp_path, caplog, source_order) -> None:
    checker = build_file_guard_checker({
        "composition": {"source_order": source_order},
        "file_guard": {"enabled": True, "paths": [{"path": str(tmp_path), "read": "deny"}]},
    })

    assert checker is not None
    result = checker.evaluate_accesses([(tmp_path / "fixture.txt", "read")])
    assert result is not None
    assert result.permission is PermissionLevel.DENY
    assert "missing layer; using unscoped precedence" in caplog.text


def test_composed_unscoped_allow_does_not_override_named_layer(tmp_path) -> None:
    checker = build_file_guard_checker({
        "composition": {"source_order": ["user", "cloud"]},
        "file_guard": {
            "enabled": True,
            "paths": [
                {"path": str(tmp_path), "read": "allow"},
                {"path": str(tmp_path), "read": "ask", "layer": "cloud"},
            ],
        },
    })

    assert checker is not None
    result = checker.evaluate_accesses([(tmp_path / "fixture.txt", "read")])
    assert result is not None
    assert result.permission is PermissionLevel.ASK
    assert result.matched_rule is not None and "source:cloud" in result.matched_rule


def test_composed_path_rule_warns_for_disabled_explicit_layer(tmp_path, caplog) -> None:
    checker = build_file_guard_checker({
        "composition": {"source_order": ["user"]},
        "file_guard": {
            "enabled": True,
            "paths": [{"path": str(tmp_path), "read": "allow", "layer": "cloud"}],
        },
    })

    assert checker is not None
    result = checker.evaluate_accesses([(tmp_path / "fixture.txt", "read")])
    assert result is not None
    assert result.permission is PermissionLevel.ASK
    assert "layer cloud is not enabled; skipping rule" in caplog.text


@pytest.mark.parametrize("layer", ["unknown", False])
def test_composed_path_rule_rejects_invalid_explicit_layer(tmp_path, layer) -> None:
    with pytest.raises(ValueError, match=r"invalid file_guard\.paths layer"):
        normalize_path_guard_config({
            "composition": {"source_order": ["user"]},
            "file_guard": {
                "enabled": True,
                "paths": [{"path": str(tmp_path), "read": "deny", "layer": layer}],
            },
        })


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


def test_unscoped_deny_is_not_reversed_in_composed_mode() -> None:
    """A ``paths`` entry without ``layer`` keeps DENY in composed mode.

    Regression: the unscoped branch only collected ALLOW rules, so an explicit
    deny was dropped and the composed verdict fell through to the builtin
    /dev/null allow -- i.e. composed mode was more permissive than plain mode.
    """
    target = Path("/tmp/unscoped-deny-probe").resolve()
    base = {
        "file_guard": {
            "enabled": True,
            "defaults": {"read": "allow", "write": "allow", "exec": "allow"},
            "paths": [{"path": str(target), "read": "deny", "write": "deny", "exec": "deny"}],
        },
    }
    plain = build_file_guard_checker(base)
    assert plain is not None
    plain_result = plain.evaluate_accesses([(target, "write")])
    assert plain_result is not None
    assert plain_result.permission is PermissionLevel.DENY

    composed = build_file_guard_checker(
        dict(base, composition={"source_order": ["user", "cloud", "builtin"]}),
    )
    assert composed is not None
    composed_result = composed.evaluate_accesses([(target, "write")])
    assert composed_result is not None
    assert composed_result.permission is PermissionLevel.DENY


def test_unscoped_ask_is_not_reversed_in_composed_mode() -> None:
    """A ``paths`` entry without ``layer`` keeps ASK instead of becoming ALLOW."""
    # Ordinary path, not /dev/null: the discard sink now has its own builtin
    # layer rule, so it would answer before the unscoped pseudo-layer.
    target = Path("/tmp/unscoped-ask-probe").resolve()
    base = {
        "file_guard": {
            "enabled": True,
            "defaults": {"read": "allow", "write": "allow", "exec": "allow"},
            "paths": [{"path": str(target), "read": "ask", "write": "ask", "exec": "ask"}],
        },
    }
    plain = build_file_guard_checker(base)
    assert plain is not None
    plain_result = plain.evaluate_accesses([(target, "write")])
    assert plain_result is not None
    assert plain_result.permission is PermissionLevel.ASK

    composed = build_file_guard_checker(
        dict(base, composition={"source_order": ["user", "cloud", "builtin"]}),
    )
    assert composed is not None
    result = composed.evaluate_accesses([(target, "write")])
    assert result is not None
    assert result.permission is PermissionLevel.ASK


def test_unscoped_rule_only_claims_its_declared_axes() -> None:
    """A ``layer``-less entry declaring only ``read`` must not answer ``write``.

    ``_compile_path_entry`` fills every unmentioned axis with ``ASK``, so the
    same object carries ``write=ASK`` / ``exec=ASK`` as placeholders.  Collecting
    it for an axis it never declared downgrades a ``defaults`` DENY into an ASK
    -- composed mode would be more permissive than plain mode, which always
    filtered on ``action in rule.explicit_axes``.
    """
    target = Path("/tmp/unscoped-axes-probe").resolve()
    base = {
        "file_guard": {
            "enabled": True,
            "defaults": {"read": "allow", "write": "deny", "exec": "deny"},
            "paths": [{"path": str(target), "read": "allow"}],
        },
    }
    # Plain mode is the reference: an undeclared axis falls through to defaults.
    plain = build_file_guard_checker(base)
    assert plain is not None
    plain_write = plain.evaluate_accesses([(target, "write")])
    assert plain_write is not None
    assert plain_write.permission is PermissionLevel.DENY
    plain_read = plain.evaluate_accesses([(target, "read")])
    assert plain_read is None  # read: allow

    composed = build_file_guard_checker(
        dict(base, composition={"source_order": ["user", "cloud", "builtin"]}),
    )
    assert composed is not None
    composed_write = composed.evaluate_accesses([(target, "write")])
    assert composed_write is not None
    assert composed_write.permission is PermissionLevel.DENY, "composed must not be looser than plain"
    composed_exec = composed.evaluate_accesses([(target, "exec")])
    assert composed_exec is not None
    assert composed_exec.permission is PermissionLevel.DENY
    # The declared axis still resolves through the unscoped pseudo-layer.
    assert composed.evaluate_accesses([(target, "read")]) is None

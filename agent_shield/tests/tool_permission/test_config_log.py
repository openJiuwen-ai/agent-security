"""Full-config map diff: leaf walk, print at top-level / approval id."""

from __future__ import annotations

import logging
from copy import deepcopy

import pytest

from agent_shield.tool_permission import new_permission_manager
from agent_shield.tool_permission.config_log import (
    _subtree_differs,
    flatten_config,
    log_config_diff,
)
from agent_shield.tool_permission.runtime.grants import build_operation_grant


def test_print_units_split_approval_overrides_by_id() -> None:
    units = flatten_config(
        {
            "tools": {"bash": "deny"},
            "approval_overrides": [
                {"id": "wild_014", "tools": ["bash"], "pattern": "x", "action": "allow"},
            ],
        }
    )
    assert units["tools"] == {"bash": "deny"}
    assert units["approval_overrides.wild_014"]["pattern"] == "x"
    assert "approval_overrides" not in units


def test_subtree_differs_short_circuits_after_first_leaf() -> None:
    left = {"a": 1, "b": {"c": 1, "d": 2}, "e": 3}
    right = {"a": 1, "b": {"c": 9, "d": 2}, "e": 3}
    assert _subtree_differs(left, right) is True
    assert _subtree_differs(left, left) is False


def test_log_config_diff_emits_create_update_remove(caplog) -> None:
    first = {
        "tools": {"bash": "deny", "read_file": "allow"},
        "host_guard": {"enabled": True},
        "approval_overrides": [
            {"id": "wild_014", "tools": ["bash"], "pattern": "echo A", "action": "allow"},
        ],
    }
    second = {
        "tools": {"bash": "allow", "read_file": "allow"},
        "approval_overrides": [
            {
                "id": "wild_014",
                "tools": ["bash"],
                "pattern": "echo B",
                "action": "allow",
            },
        ],
    }
    with caplog.at_level(logging.INFO, logger="agent_shield.tool_permission.config_log"):
        snap = log_config_diff(key="k", previous=None, config=first)
        log_config_diff(key="k", previous=snap, config=first)  # no-op
        log_config_diff(key="k", previous=snap, config=second)

    lines = [r.getMessage() for r in caplog.records]
    assert any("op=create field=tools value=" in line for line in lines)
    assert any("op=create field=host_guard value=" in line for line in lines)
    assert any(
        "op=create field=approval_overrides.wild_014 value=" in line for line in lines
    )
    assert sum("op=update field=tools value=" in line for line in lines) == 1
    assert any(
        "op=update field=tools value=" in line and "'bash': 'allow'" in line
        for line in lines
    )
    assert any(
        "op=update field=approval_overrides.wild_014 value=" in line
        and "'tools': ['bash']" in line
        and "'action': 'allow'" in line
        for line in lines
    )
    assert "echo A" not in caplog.text
    assert "echo B" not in caplog.text
    assert snap == first
    assert any("op=remove field=host_guard" in line for line in lines)
    assert sum(1 for line in lines if "op=create field=tools" in line) == 1


def test_multi_leaf_change_under_one_unit_emits_once(caplog) -> None:
    previous = {
        "file_guard": {
            "enabled": True,
            "defaults": {"read": "ask", "write": "ask"},
            "workspace": {"read": "allow", "write": "allow"},
        }
    }
    current = {
        "file_guard": {
            "enabled": False,
            "defaults": {"read": "deny", "write": "deny"},
            "workspace": {"read": "ask", "write": "ask"},
        }
    }
    with caplog.at_level(logging.INFO, logger="agent_shield.tool_permission.config_log"):
        log_config_diff(key="k", previous=previous, config=current)

    lines = [r.getMessage() for r in caplog.records]
    updates = [line for line in lines if "op=update field=file_guard" in line]
    assert len(updates) == 1
    assert "'enabled': False" in updates[0]


def test_manager_logs_only_approval_metadata(caplog) -> None:
    manager = new_permission_manager()
    grant = build_operation_grant("bash", {"command": "echo sk_fake_key"}, {})
    grant["extra"] = {"path": "private_path"}
    config = {"approval_overrides": [grant]}
    original = deepcopy(config)
    with caplog.at_level(logging.INFO, logger="agent_shield.tool_permission.config_log"):
        manager.update_config(config, "demo")
        manager.update_config(config, "demo")
        manager.update_config({"approval_overrides": []}, "demo")

    field = f"field=approval_overrides.{grant['id']}"
    lines = [r.getMessage() for r in caplog.records if field in r.getMessage()]
    assert len(lines) == 2
    assert config == original
    assert f"op=create {field}" in lines[0]
    assert "'match_type': 'exact_operation'" in lines[0]
    assert "'resource_kind': 'command'" in lines[0]
    assert "'resource_ref':" in lines[0]
    assert "op=remove" in lines[1]
    assert "sk_fake_key" not in caplog.text
    assert "private_path" not in caplog.text


def test_approval_without_id_hides_entire_fallback_value(caplog) -> None:
    config = {"approval_overrides": [{"pattern": "echo sk_fake_key"}]}
    with caplog.at_level(logging.INFO, logger="agent_shield.tool_permission.config_log"):
        log_config_diff(key="demo", previous=None, config=config)

    assert "field=approval_overrides value=***" in caplog.text
    assert "sk_fake_key" not in caplog.text


@pytest.mark.parametrize(
    "override",
    [
        {"tools": [{"token": "fake_nested"}]},
        {"tools": ["bash", {"token": "fake_nested"}]},
        {"tools": {"bash": "fake_mapping"}},
        {"tools": "fake_string"},
        {"action": {"token": "fake_action"}},
        {"action": "fake_action"},
    ],
)
def test_invalid_approval_metadata_hides_summary(caplog, override) -> None:
    grant = {"id": "demo", "tools": ["bash"], "action": "allow", **override}
    with caplog.at_level(logging.INFO, logger="agent_shield.tool_permission.config_log"):
        new_permission_manager().update_config({"approval_overrides": [grant]}, "demo")

    assert "field=approval_overrides.demo value=***" in caplog.text
    assert "fake_" not in caplog.text


def test_approval_target_changes_and_duplicate_ids(caplog, tmp_path):
    args = {"file_path": str(tmp_path / "private_target")}
    exact = build_operation_grant("read_file", args, {})
    parent = build_operation_grant("read_file", args, {}, mode="allow_with_scope", scope="parent")
    exact["id"] = parent["id"] = "demo"
    duplicate = dict(parent, id=" demo ")
    caplog.set_level(logging.INFO, logger="agent_shield.tool_permission.config_log")
    snapshot = None
    for rules in ([exact], [parent], [exact, duplicate], [parent, duplicate]):
        snapshot = log_config_diff(
            key="test", previous=snapshot, config={"approval_overrides": rules}
        )
    assert "'scope': 'exact'" in caplog.text
    assert "'scope': 'parent'" in caplog.text
    assert "op=update field=approval_overrides value=***" in caplog.text
    assert "private_target" not in repr([r.args for r in caplog.records])
    assert snapshot["approval_overrides"][0] == parent


@pytest.mark.parametrize("pattern", ["{", "null", '{"subject": {}, "scope": "bad"}'])
def test_malformed_object_grants_hide_payload_and_unsafe_id(caplog, pattern):
    rule = {
        "id": "sk-fake_secret", "match_type": "exact_operation", "pattern": pattern,
        "action": "allow", "tools": ["bash"],
    }
    with caplog.at_level(logging.INFO, logger="agent_shield.tool_permission.config_log"):
        log_config_diff(key="test", previous=None, config={"approval_overrides": [rule]})
    assert "value=***" in caplog.text
    assert "fake_secret" not in caplog.text


def test_ordinary_rule_patterns_hidden_even_after_compile_warning(caplog):
    rule = {"id": "r", "tools": ["bash"], "action": "deny", "pattern": "re:[fake_private"}
    with caplog.at_level(logging.INFO):
        new_permission_manager().update_config({"rules": [rule]}, "demo")
    assert "field=rules" in caplog.text and "rule_ref" in caplog.text
    assert "fake_private" not in repr([r.args for r in caplog.records])


@pytest.mark.parametrize("subject", [
    {"kind": "program"}, {"kind": "command", "command": ""},
    {"kind": "url", "url": "invalid"}, {"kind": "file", "accesses": [["", "read"]]},
    {"kind": "arguments", "arguments": []},
])
def test_invalid_targets_fail_closed(subject, caplog):
    import json

    rule = {
        "id": "bad", "action": "allow", "tools": ["bash"], "match_type": "exact_operation",
        "pattern": json.dumps({"subject": subject, "scope": "exact"}),
    }
    with caplog.at_level(logging.INFO):
        log_config_diff(key="k", previous=None, config={"approval_overrides": [rule]})
    assert "field=approval_overrides.bad value=***" in caplog.text


@pytest.mark.parametrize("match", ["EXACT_OPERATION", " exact_operation ", "SHELL_SUBCOMMAND"])
def test_object_match_type_requires_exact_spelling(caplog, match):
    grant = build_operation_grant("bash", {"command": "echo demo"}, {})
    grant["match_type"] = match
    with caplog.at_level(logging.INFO):
        log_config_diff(key="k", previous=None, config={"approval_overrides": [grant]})
    assert "value=***" in caplog.text


def test_config_paths_only_redacted_in_log(caplog, tmp_path):
    snapshot = None
    with caplog.at_level(logging.INFO):
        for name in ("private_one", "private_two", "private_two"):
            path = str(tmp_path / name)
            rule = {"path": path, "match": "prefix", "read": "deny"}
            config = {"runtime": {"workspace_root": path}, "file_guard": {"paths": [rule]}}
            original = deepcopy(config)
            snapshot = log_config_diff(key="k", previous=snapshot, config=config)
            assert snapshot == config == original
    assert "private_" not in repr([record.args for record in caplog.records])
    assert caplog.text.count("op=update") == 2
    assert "'read': 'deny'" in caplog.text


def test_disabled_config_log_skips_path_summaries_but_keeps_snapshot(caplog):
    from unittest.mock import patch

    from agent_shield.tool_permission import config_log

    config = {"runtime": {"trusted_dirs": ["fake_private"]}}
    with (
        caplog.at_level(logging.WARNING, logger=config_log.__name__),
        patch.object(config_log, "input_summary") as summarize,
    ):
        snapshot = log_config_diff(key="k", previous=None, config=config)
        summarize.assert_not_called()
    assert snapshot == config
    with caplog.at_level(logging.INFO, logger=config_log.__name__):
        log_config_diff(key="k", previous=snapshot, config=config)
        changed = {"runtime": {"trusted_dirs": ["fake_changed"]}}
        log_config_diff(key="k", previous=snapshot, config=changed)
    record, = caplog.records
    assert "op=update field=runtime" in record.getMessage()


@pytest.mark.parametrize("container", [list, tuple])
@pytest.mark.parametrize("with_workspace", [False, True])
def test_runtime_path_summaries(caplog, tmp_path, container, with_workspace):
    root = tmp_path / "fake_private"
    scalars = ["project_root", "cwd"]
    if with_workspace:
        scalars.append("workspace_root")
    directories = ("trusted_dirs", "immutable_control_roots", "skill_read_roots")
    snapshot = None
    with caplog.at_level(logging.INFO):
        for suffix in ("first", "second", "second"):
            runtime = {key: str(root / key) for key in scalars}
            paths = [str(root / "common"), str(root / suffix)]
            runtime.update({key: container(paths) for key in directories})
            config = {"runtime": {**runtime, "protected_pids": [123]}}
            original = deepcopy(config)
            snapshot = log_config_diff(key="k", previous=snapshot, config=config)
            assert snapshot == config == original
            summary = caplog.records[-1].args[-1]
            assert summary.get("protected_pids") == [123]
            roots = [summary.get(key).get("input_ref") for key in scalars]
            assert all(roots) and len(set(roots)) == len(scalars)
            refs = [item.get("input_ref") for item in summary.get("trusted_dirs")]
            assert len(refs) == 2 and all(refs) and refs[0] != refs[1]
            assert all(summary.get(key) == summary.get("trusted_dirs") for key in directories)
    first, second = [r.args[-1].get("trusted_dirs") for r in caplog.records]
    assert first[0] == second[0] and first[1] != second[1]
    assert [r.args[1] for r in caplog.records] == ["create", "update"]
    assert "fake_private" not in caplog.text
    assert "fake_private" not in repr([r.args for r in caplog.records])


@pytest.mark.parametrize(("runtime", "expected"), [
    ("fake_private", "***"),
    ({"cwd": ["fake_private"]}, {"cwd": "***"}),
    ({"trusted_dirs": "fake_private"}, {"trusted_dirs": "***"}),
    ({"skill_read_roots": [{"path": "fake_private"}]}, {"skill_read_roots": ["***"]}),
])
def test_invalid_runtime_paths_hidden(caplog, runtime, expected):
    with caplog.at_level(logging.INFO):
        log_config_diff(key="k", previous=None, config={"runtime": runtime})
    record, = caplog.records
    assert record.args[-1] == expected
    assert "fake_private" not in repr(record.args)


def test_legacy_external_directory_paths_redacted(caplog):
    config = {
        "external_directory": {"C:/fake_private": "deny", "fake_private_dir": "allow", "*": "ask"},
        "file_guard": {"enabled": True, "defaults": {"read": "ask"}},
        "runtime": {"workspace_root": "C:/fake_private"},
    }
    original = deepcopy(config)
    with caplog.at_level(logging.INFO):
        new_permission_manager().update_config(config, "demo")
    assert config == original
    assert "fake_private" not in repr([r.args for r in caplog.records])
    assert "fake_private" not in caplog.text
    assert "'*': 'ask'" in caplog.text


@pytest.mark.parametrize("value", ["fake_private", {42: "deny"}, {"dir": ["fake_private"]}])
def test_invalid_external_directory_hidden(caplog, value):
    config = {"external_directory": value}
    with caplog.at_level(logging.INFO):
        assert log_config_diff(key="k", previous=None, config=config) == config
    assert "field=external_directory value=***" in caplog.text


def test_linked_identity_audit(caplog):
    import json

    from agent_shield.tool_permission.runtime.grants import LINKED_FILE_IDENTITIES

    path = "fake_private.txt"
    identity = [8234156, "fake_original", [path, "fake_alias"]]
    variants = [
        identity, [8234156, "fake_replacement", identity[2]],
        [8234157, *identity[1:]], [*identity[:2], [path, "fake_other"]],
    ]
    snapshot = None
    with caplog.at_level(logging.INFO, logger="agent_shield.tool_permission.config_log"):
        for key in [None, *variants, identity, identity, ["fake_invalid"]]:
            subject = {"kind": "file", "accesses": [[path, "write"]]}
            if key is not None:
                subject[LINKED_FILE_IDENTITIES] = {path: key}
            rule = {
                "id": "demo", "tools": ["write_file"], "action": "allow",
                "match_type": "exact_operation",
                "pattern": json.dumps({"subject": subject, "scope": "exact"}),
            }
            snapshot = log_config_diff(
                key="k", previous=snapshot, config={"approval_overrides": [rule]},
            )
    values = [
        r.args[-1] for r in caplog.records if "field=approval_overrides.demo" in r.getMessage()
    ]
    assert "fake_" not in repr([r.args for r in caplog.records])
    assert "[823415" not in caplog.text
    assert len(values) == 7 and values[-1] == "***"
    assert "linked_identity_ref" not in values[0]
    assert all(v.get("resources") == values[0].get("resources") for v in values[1:-1])
    refs = [v.get("linked_identity_ref") for v in values[1:-1]]
    assert all(refs) and len(set(refs)) == 4 and refs[0] == refs[-1]

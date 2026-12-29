# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Framework-level permission config diff logging.

Manager keeps ``user_key → full config``.  Each publish compares the previous
full config with the new one at print-unit granularity (top-level key, or
``approval_overrides.<id>``).  Within a unit, recurse to leaves and stop at
the first difference; emit at most one line for that unit. Compare full
approval records, but log only safe metadata and opaque target references.
"""

from __future__ import annotations

import copy
import logging
from collections.abc import Mapping
from typing import Any, Literal

from ._log_resources import identifier, input_summary, reference, target_summary
from .models import PermissionLevel

logger = logging.getLogger(__name__)

FieldOp = Literal["create", "update", "remove"]

_SPLIT_BY_ID_KEYS = frozenset({"approval_overrides"})


def _deepcopy(value: Any) -> Any:
    return copy.deepcopy(value)


def _print_units(config: Mapping[str, Any] | None) -> dict[str, Any]:
    """Map print-unit path → subtree value (emit boundary)."""

    if not isinstance(config, Mapping):
        return {}
    units: dict[str, Any] = {}
    for key, value in config.items():
        name = str(key)
        if name in _SPLIT_BY_ID_KEYS:
            units.update(_approval_override_units(value))
        else:
            units[name] = _deepcopy(value)
    return units


def _approval_override_units(value: Any) -> dict[str, Any]:
    if not isinstance(value, list):
        return {"approval_overrides": _deepcopy(value)}
    by_id: dict[str, Any] = {}
    for item in value:
        if not isinstance(item, Mapping):
            return {"approval_overrides": _deepcopy(value)}
        item_id = item.get("id")
        if not isinstance(item_id, str) or not item_id.strip():
            return {"approval_overrides": _deepcopy(value)}
        field = f"approval_overrides.{item_id.strip()}"
        if field in by_id:
            return {"approval_overrides": _deepcopy(value)}
        by_id[field] = _deepcopy(dict(item))
    return by_id


def _subtree_differs(left: Any, right: Any) -> bool:
    """True if any leaf differs.  Short-circuits on the first difference."""

    if left is right:
        return False
    if isinstance(left, Mapping) and isinstance(right, Mapping):
        keys = set(left) | set(right)
        for key in keys:
            if key not in left or key not in right:
                return True
            if _subtree_differs(left[key], right[key]):
                return True
        return False
    if isinstance(left, list) and isinstance(right, list):
        if len(left) != len(right):
            return True
        for a, b in zip(left, right, strict=True):
            if _subtree_differs(a, b):
                return True
        return False
    if isinstance(left, tuple) and isinstance(right, tuple):
        if len(left) != len(right):
            return True
        for a, b in zip(left, right, strict=True):
            if _subtree_differs(a, b):
                return True
        return False
    return left != right


def _approval_summary_for_log(value: Any) -> dict[str, Any] | str:
    """Hide the whole payload if approval metadata has an unexpected shape."""
    from .runtime.grants import GRANT_MATCH_TYPE, SHELL_GRANT_MATCH_TYPE, grant_target

    if not isinstance(value, Mapping):
        return "***"
    tools = value.get("tools")
    action = value.get("action")
    if not isinstance(tools, list) or not all(isinstance(tool, str) for tool in tools):
        return "***"
    if not isinstance(action, str) or action not in tuple(PermissionLevel):
        return "***"
    if not 0 < len(tools) <= 16 or any(identifier(t) != t for t in tools):
        return "***"
    match = value.get("match_type", "command")
    if not isinstance(match, str):
        return "***"
    if match.strip().lower() == "command":
        match = "command"
    pattern = value.get("pattern")
    if not isinstance(pattern, str) or not pattern or len(pattern) > 16384:
        return "***"
    summary = {"tools": tools, "action": action, "match_type": match}
    if match == "command":
        return {**summary, "rule_ref": reference("command_rule", pattern)}
    if match not in (GRANT_MATCH_TYPE, SHELL_GRANT_MATCH_TYPE):
        return "***"
    try:
        subject, scope = grant_target(value)
        if match == SHELL_GRANT_MATCH_TYPE and (scope != "exact" or subject["kind"] != "command"):
            return "***"
        return {**summary, **target_summary(subject, scope)}
    except (AttributeError, KeyError, TypeError, ValueError, IndexError, RecursionError):
        return "***"


def _rule_summaries(value: Any) -> list | str:
    if not isinstance(value, list):
        return "***"
    summaries = []
    for rule in value:
        if not isinstance(rule, Mapping) or not isinstance(rule.get("pattern"), str):
            summaries.append("***")
            continue
        summary = {"rule_ref": reference("command_rule", rule["pattern"])}
        if isinstance(rule.get("id"), str):
            summary["id"] = identifier(rule["id"].strip())
        if rule.get("action") in tuple(PermissionLevel):
            summary["action"] = rule["action"]
        summaries.append(summary)
    return summaries


def _runtime_summary_for_log(value: Any) -> dict[str, Any] | str:
    if not isinstance(value, Mapping):
        return "***"
    summary = dict(value)
    # Keep these path fields aligned with runtime consumers in config_access and FileGuard.
    for key in ("workspace_root", "project_root", "cwd"):
        if key in value:
            summary[key] = input_summary(value.get(key))
    for key in ("trusted_dirs", "immutable_control_roots", "skill_read_roots"):
        if key in value:
            paths = value.get(key)
            summary[key] = (
                [input_summary(path) for path in paths]
                if isinstance(paths, (list, tuple)) else "***"
            )
    return summary


def _emit_field(*, key: str, op: FieldOp, field: str, value: Any = None) -> None:
    if not logger.isEnabledFor(logging.INFO):
        return
    if field.startswith("approval_overrides."):
        field = "approval_overrides." + identifier(field.split(".", 1)[1])
    if op == "remove":
        logger.info("permission.config key=%s op=remove field=%s", key, field)
        return
    if field == "external_directory":
        actions = ("allow", "ask", "deny")
        if isinstance(value, Mapping) and all(
            isinstance(path, str) and action in actions for path, action in value.items()
        ):
            value = {
                "*" if path == "*" else "ref:" + reference("input", path): action
                for path, action in value.items()
            }
        elif value not in actions:
            value = "***"
    elif field == "runtime":
        value = _runtime_summary_for_log(value)
    elif field == "file_guard" and isinstance(value, Mapping) and "paths" in value:
        paths = value["paths"]
        if isinstance(paths, list):
            paths = [
                {**rule, "path": input_summary(rule["path"])}
                if isinstance(rule, Mapping) and "path" in rule else "***"
                for rule in paths
            ]
        else:
            paths = "***"
        value = {**value, "paths": paths}
    elif field == "rules":
        value = _rule_summaries(value)
    elif field == "approval_overrides":
        value = "***"
    elif field.startswith("approval_overrides."):
        value = _approval_summary_for_log(value)
    logger.info(
        "permission.config key=%s op=%s field=%s value=%s",
        key,
        op,
        field,
        value,
    )


def log_config_diff(
    *,
    key: str,
    previous: Mapping[str, Any] | None,
    config: Mapping[str, Any],
) -> dict[str, Any]:
    """Diff full ``config`` against previous full config; return new snapshot.

    Missing previous is treated as ``{}``.  Identical trees emit nothing.
    Each dirty print unit is emitted at most once; leaf walks under a dirty
    unit stop as soon as a difference is found.
    """

    resolved = key or "-"
    prior_units = _print_units(previous if previous is not None else {})
    current_units = _print_units(config)

    # Each print unit is visited once; ``_subtree_differs`` short-circuits
    # further leaf walks under a dirty unit.
    for field in sorted(set(prior_units) | set(current_units)):
        if field not in prior_units:
            _emit_field(
                key=resolved, op="create", field=field, value=current_units[field]
            )
        elif field not in current_units:
            _emit_field(key=resolved, op="remove", field=field)
        elif _subtree_differs(prior_units[field], current_units[field]):
            _emit_field(
                key=resolved, op="update", field=field, value=current_units[field]
            )

    return _deepcopy(dict(config))


def log_config_key_removed(*, key: str) -> None:
    """Log removal of an entire manager registration key."""

    logger.info("permission.config key=%s op=remove", key or "-")


# Back-compat alias used by older tests / call sites.
flatten_config = _print_units


__all__ = [
    "FieldOp",
    "flatten_config",
    "log_config_diff",
    "log_config_key_removed",
]

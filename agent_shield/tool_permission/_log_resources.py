# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Process-local references for already resolved permission targets."""

import hmac
import re
import secrets

from agent_shield._log_secrets import redact_secrets

from .runtime.grants import _exact_subject, _json

_KEY = secrets.token_bytes(32)


def reference(kind: str, value: object) -> str:
    data = _json([kind, value]).encode("utf-8", "surrogatepass")
    return hmac.digest(_KEY, data, "sha256")[:16].hex()


def identifier(value: str) -> str:
    if re.fullmatch(r"[\w.:-]{1,128}", value) and redact_secrets(value) == value:
        return value
    return "ref:" + reference("id", value)


def file_refs(accesses) -> list[dict[str, str]]:
    if not 0 < len(accesses) <= 16:
        raise ValueError("Invalid access count")
    refs = []
    for path, action in _exact_subject({"kind": "file", "accesses": accesses})["accesses"]:
        if not path or action not in ("read", "write", "exec", "delete"):
            raise ValueError("Invalid file access")
        refs.append({"action": action, "ref": reference("file", path)})
    return refs


def target_summary(subject: dict, scope: str) -> dict:
    kind = subject["kind"]
    summary = {"scope": scope, "resource_kind": kind}
    if kind == "file" and scope in ("exact", "parent"):
        if not isinstance(subject["accesses"], list) or not all(
            isinstance(pair, list) and len(pair) == 2 and isinstance(pair[0], str)
            for pair in subject["accesses"]
        ):
            raise ValueError("Invalid access list")
        return {**summary, "resources": file_refs(subject["accesses"])}
    if kind == "url" and scope == "domain":
        if not isinstance(subject["domain"], str) or not subject["domain"]:
            raise ValueError("Invalid domain")
        target = [subject["scheme"], subject["domain"], subject["port"]]
    elif scope == "exact" and kind in ("command", "program", "url", "arguments"):
        if kind in ("command", "url") and not isinstance(subject[kind], str):
            raise ValueError("Invalid target")
        if kind == "arguments" and not isinstance(subject[kind], dict):
            raise ValueError("Invalid arguments")
        target = _exact_subject(subject)
    else:
        raise ValueError("Unknown authorization target")
    return {**summary, "resource_ref": reference(kind, target)}


def decision_details(evidence: list[dict]) -> list[dict]:
    """Project only selected fields. Never pass the candidate evidence to logging."""
    details = []
    for item in evidence:
        index = "subcommand" if "subcommand" in item else "candidate"
        entry = {index: item[index]}
        if "legacy_rule" in item:
            entry["legacy_rule"] = rule_for_log(item["legacy_rule"])
        grant_id = item.get("approval_id")
        if isinstance(grant_id, str) and grant_id.strip():
            entry["approval_id"] = identifier(grant_id.strip())
        try:
            if "accesses" in item:
                entry["resources"] = file_refs(item["accesses"])
        except (TypeError, ValueError, OSError):
            entry["resources"] = "***"
        if len(entry) > 1:
            details.append(entry)
    return details


def rule_for_log(rule: str | None) -> str | None:
    """Keep static attribution, discard labels embedding commands, URLs or paths."""
    if not isinstance(rule, str):
        return None
    for prefix in (
        "tiered_policy:shell_subcommands", "file_guard:prefix", "file_guard:source",
        "file_guard:unscoped", "net_guard:url:",
    ):
        if prefix in rule:
            return prefix.rstrip(":")
    if "approval_overrides[" in rule and not re.fullmatch(
        r"tiered_policy:approval_overrides:approval_overrides\[[\w.?:-]+\]"
        r"(?:\+approval_overrides\[[\w.?:-]+\])*", rule
    ):
        return "tiered_policy:approval_overrides"
    return redact_secrets(rule).replace("\r", " ").replace("\n", " ")

# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Opaque references compare within one key lifetime (shared by forked workers)."""

import hmac
import re
import secrets

from agent_shield._log_secrets import redact_secrets

from .fileguard.file_tool_specs import lookup_file_tool_specs
from .fileguard.path_extract import _lookup_spec_arg
from .meta_tools import registered_meta_tools
from .netguard.component import _URL_ARG_KEYS, extract_fetch_url
from .netguard.url_safety import normalize_host, parse_url
from .routing import is_network_tool

_KEY = secrets.token_bytes(32)
_MAX_FILE_REFS = 16


def reference(kind: str, value: object) -> str:
    from .runtime.grants import _json

    data = _json([kind, value]).encode("utf-8", "surrogatepass")
    return hmac.digest(_KEY, data, "sha256")[:16].hex()


def identifier(value: str) -> str:
    if re.fullmatch(r"[\w.:-]{1,128}", value) and redact_secrets(value) == value:
        return value
    return "ref:" + reference("id", value)


def _validate_access(path, action) -> None:
    if not _text(path) or action not in ("read", "write", "exec", "delete"):
        raise ValueError("Invalid file access")


def file_refs(accesses) -> list[dict[str, str]]:
    from .runtime.grants import _exact_subject

    if not 0 < len(accesses) <= _MAX_FILE_REFS:
        raise ValueError("Invalid access count")
    refs = []
    for path, action in _exact_subject({"kind": "file", "accesses": accesses})["accesses"]:
        _validate_access(path, action)
        refs.append({"action": action, "ref": reference("file", path)})
    return refs


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _linked_identity_ref(linked: object) -> str:
    if not isinstance(linked, dict) or not linked:
        raise ValueError("Invalid linked file identities")
    for path, key in linked.items():
        if not _text(path) or not isinstance(key, list) or len(key) != 3:
            raise ValueError("Invalid linked file key")
        volume, file_id, aliases = key
        if type(volume) is not int or not _text(file_id):
            raise ValueError("Invalid linked file identity")
        if not isinstance(aliases, list) or not aliases or not all(map(_text, aliases)):
            raise ValueError("Invalid linked file aliases")
    return reference("linked_file_identities", linked)


def target_summary(subject: dict, scope: str) -> dict:
    from .runtime.grants import LINKED_FILE_IDENTITIES, _exact_subject

    kind = subject["kind"]
    summary = {"scope": scope, "resource_kind": kind}
    if kind == "file" and scope in ("exact", "parent"):
        accesses = subject.get("accesses")
        if not isinstance(accesses, list) or not all(
            isinstance(pair, list) and len(pair) == 2 and isinstance(pair[0], str)
            for pair in accesses
        ):
            raise ValueError("Invalid access list")
        if LINKED_FILE_IDENTITIES in subject:
            linked = subject.get(LINKED_FILE_IDENTITIES)
            summary["linked_identity_ref"] = _linked_identity_ref(linked)
            if len(accesses) > _MAX_FILE_REFS:
                for path, action in accesses:
                    _validate_access(path, action)
                return {**summary, "resource_count": len(accesses), "resources": "***"}
        return {**summary, "resources": file_refs(accesses)}
    if kind == "url" and scope == "domain":
        if not isinstance(subject["domain"], str) or not subject["domain"]:
            raise ValueError("Invalid domain")
        normalize_host(subject["domain"])
        port = subject["port"]
        if subject["scheme"] not in ("http", "https"):
            raise ValueError("Invalid domain scheme")
        if port is not None and (type(port) is not int or not 0 < port <= 65535):
            raise ValueError("Invalid domain scope")
        target = [subject["scheme"], subject["domain"], port]
    elif scope == "exact" and kind in ("command", "program", "url", "arguments"):
        if kind == "url":
            parse_url(subject["url"])
        if kind == "command" and not _text(subject.get("command")):
            raise ValueError("Invalid command")
        if kind == "program":
            if not _text(subject.get("cwd")):
                raise ValueError("Missing program directory")
            if subject.get("command_identity", {}).get("version") != 2 and not (
                _text(subject.get("exe")) and isinstance(subject.get("argv"), list)
                and all(isinstance(arg, str) for arg in subject["argv"])
            ):
                raise ValueError("Invalid program")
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
        # Only reviewed static NetGuard categories may reach the log.
        rejection = item.get("connection_rejection")
        if rejection in ("metadata_host_not_allowed", "http_not_allowed", "address_not_allowed"):
            entry["connection_rejection"] = rejection
        if "legacy_rule" in item:
            entry["legacy_rule"] = rule_for_log(item["legacy_rule"])
        ids = [
            identifier(value.strip()) for value in item.get("approval_ids", ())
            if _text(value)
        ]
        if ids:
            entry["approval_ids"] = ids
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
    if "approval_overrides[" in rule:
        # A single ID can contain the delimiter between two labels. Only the
        # matcher can identify the actual grants. Their IDs travel separately.
        return "tiered_policy:approval_overrides"
    if "rules[" in rule or "builtin[" in rule:
        # Multiple labels are indistinguishable from a single ID containing "]+rules[".
        match = re.fullmatch(
            r"(tiered_policy:(?:full_command:)?(?:builtin|rules)(?::deny)?:(?:builtin|rules))"
            r"\[([^\[\]]+)\]", rule,
        )
        if match:
            return f"{match[1]}[{identifier(match[2].strip())}]"
        return "tiered_policy:rules[***]"
    return redact_secrets(rule).replace("\r", " ").replace("\n", " ")


def input_summary(value: object):
    """Identify supplied text without implying it is a resolved policy target."""
    return {"input_ref": reference("input", value)} if isinstance(value, str) else "***"


def prepare_args_for_log(tool_name, tool_args, route, details):
    """Mask resource arguments before credential redaction. Never expand a tool twice."""
    if tool_name in registered_meta_tools():
        return "***", details
    args = dict(tool_args or {})
    resolved = any(isinstance(d.get("resources"), list) for d in details or ())
    for spec in lookup_file_tool_specs(tool_name) or ():
        name = spec.arg_name
        root = name.partition(".")[0]
        if root not in args and name not in args:
            continue
        try:
            value = _lookup_spec_arg(tool_args, name)
        except ValueError:
            value = None
        # Keep sibling references distinct while hiding the entire raw container.
        if root != name and root in args:
            args[root] = "***"
        args[name] = "***" if resolved else input_summary(value)
    if tool_name == "send_file_to_user" and "abs_file_path_list" in args:
        args["abs_file_path_list"] = "***"
    if route.is_shell or "command" in args or "cmd" in args:
        for key in ("command", "cmd", "workdir", "cwd", "argv"):
            if key in args:
                args[key] = input_summary(args[key])
    if is_network_tool(tool_name) or tool_name in {
        "save_media_to_gallery", "save_file_to_file_manager"
    }:
        url = extract_fetch_url(args)
        for key in _URL_ARG_KEYS:
            if key in args:
                args[key] = "***"
        if url:
            try:
                target = target_summary({"kind": "url", "url": url}, "exact")
            except ValueError:
                target = input_summary(url)
            details = [*(details or []), target]
    return args, details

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

# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Windows write targets shared by ACL setup and file API checks."""

import os
import re
from pathlib import Path

from jiuwenbox.server.runtime.errors import PolicyValidationError


def windows_write_roots(workspace: str, fs, files) -> tuple[list[str], list[str]]:
    """Expand all rules eagerly. Keep reparse points visible to the caller."""
    def expand(rule: str) -> str:
        raw = rule.replace("{{ workspace }}", workspace).replace("{{workspace}}", workspace)
        expanded = os.path.expandvars(os.path.expanduser(raw))
        # Keep ambiguous embedded $NAME references closed. $Recycle.Bin is a
        # literal Windows directory only when it is a complete component.
        check = re.sub(r"(?i)(?:^|[\\/])\$recycle\.bin(?=[\\/]|$)", "/", expanded)
        unresolved = re.search(r"\{\{|\$\{|\$\w+|%[^%]+%", check)
        if not Path(expanded).is_absolute() or unresolved or "\0" in expanded:
            raise PolicyValidationError(f"Invalid Windows write root: {rule!r}")
        return os.path.normpath(expanded)

    allowed = [workspace, *(getattr(fs, "allow_write", None) or [])]
    denied = list(getattr(fs, "deny_write", None) or [])
    venv = os.environ.get("JIUWENBOX_VENV_DIR", "").strip()
    if venv:
        allowed.append(venv)
    if files:
        allowed.extend(files.read_write or [])
        denied.extend(files.read_only or [])
        for mount in files.bind_mounts or []:
            (allowed if mount.mode == "rw" else denied).append(mount.sandbox_path)
    grants = list(dict.fromkeys(map(expand, allowed)))
    blocks = list(dict.fromkeys(map(expand, denied)))
    # A synthesized workspace grant must not outrank an ancestor deny in the ACL.
    if workspace not in blocks and any(Path(workspace).is_relative_to(root) for root in blocks):
        blocks.append(workspace)
    return grants, blocks

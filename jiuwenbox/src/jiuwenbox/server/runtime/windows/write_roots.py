# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Windows write targets shared by ACL setup and file API checks."""

import os
import re
from collections.abc import Iterable
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from jiuwenbox.server.runtime.errors import PolicyValidationError

SENSITIVE_HOST_POSIX_PATHS: tuple[str, ...] = (
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/root",
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/var/run/containerd",
)
STANDARD_READ_ONLY_MOUNTS = frozenset({
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/host.conf",
    "/etc/ssl/certs",
    "/etc/ssl/openssl.cnf",
    "/etc/pki",
})
SENSITIVE_HOST_WIN_SUBPATHS: tuple[str, ...] = (
    "windows",
    "programdata",
    "program files",
    "program files (x86)",
)


def is_windows_host_path(path: str) -> bool:
    """Return True iff ``path`` names a Windows drive-rooted or UNC path."""
    raw = (path or "").strip()
    if not raw:
        return False
    win = PureWindowsPath(raw)
    return bool((win.drive and not raw.startswith("/")) or raw.startswith("\\\\"))


def is_standard_read_only_mount(mount: Any) -> bool:
    """Return True iff ``mount`` is a standard read-only POSIX system mount."""
    mode = str(getattr(mount, "mode", "") or "").strip().lower()
    host_path = getattr(mount, "host_path", None)
    sandbox_path = getattr(mount, "sandbox_path", None)
    return (
        mode == "ro"
        and bool(host_path)
        and host_path == sandbox_path
        and host_path in STANDARD_READ_ONLY_MOUNTS
    )


_WINDOWS_USERS_ROOT_DEPTH = 2


def _is_sensitive_windows_path(raw: str) -> bool:
    parts_lower = [p.lower() for p in PureWindowsPath(raw).parts]
    if len(parts_lower) <= 1:
        return True
    first_rel = parts_lower[1]
    return first_rel in SENSITIVE_HOST_WIN_SUBPATHS or (
        first_rel == "users" and len(parts_lower) == _WINDOWS_USERS_ROOT_DEPTH
    )


def _is_sensitive_posix_path(raw: str) -> bool:
    posix_text = raw.replace("\\", "/")
    if posix_text.startswith("/"):
        posix_text = "/" + posix_text.lstrip("/")
    posix = PurePosixPath(posix_text)
    if posix == PurePosixPath("/"):
        return True
    return any(
        posix == PurePosixPath(sensitive) or posix.is_relative_to(PurePosixPath(sensitive))
        for sensitive in SENSITIVE_HOST_POSIX_PATHS
    )


def is_sensitive_host_path(path: str) -> bool:
    """Return True iff ``path`` targets a sensitive host system path or contains traversal."""
    if not path:
        return False

    raw = path.strip()
    if (
        "\x00" in raw
        or ".." in PurePosixPath(raw).parts
        or ".." in PureWindowsPath(raw).parts
    ):
        return True
    if is_windows_host_path(raw):
        return _is_sensitive_windows_path(raw)
    return _is_sensitive_posix_path(raw)


def windows_bounded_acl_roots(
    workspace: str,
    read_write: Iterable[str] | None,
    bind_mounts: Iterable[Any] | None,
) -> list[str]:
    """Compute bounded Windows ACL roots while distinguishing host_path vs sandbox_path.

    Keep reparse points visible to the runtime caller so runtime-layer reparse
    checks continue to run against the concrete target paths.
    """
    roots: list[str] = []
    if workspace:
        roots.append(workspace)
    for path in read_write or []:
        if not path:
            continue
        if path != workspace and is_sensitive_host_path(str(path)):
            raise ValueError(f"Refusing to grant sandbox ACL on sensitive host path: {path!r}")
        roots.append(path)
    for mount in bind_mounts or []:
        host_path = getattr(mount, "host_path", None)
        sandbox_path = getattr(mount, "sandbox_path", None)
        if (
            host_path
            and host_path != workspace
            and is_sensitive_host_path(str(host_path))
            and not is_standard_read_only_mount(mount)
        ):
            raise ValueError(
                f"Refusing to grant sandbox ACL for sensitive mount host_path: {host_path!r}"
            )
        if not sandbox_path:
            continue
        sandbox_str = str(sandbox_path)
        if not is_windows_host_path(sandbox_str) and sandbox_str.startswith("/"):
            # POSIX virtual mount targets are not Windows NTFS ACL targets.
            continue
        if sandbox_path != workspace and is_sensitive_host_path(sandbox_str):
            raise ValueError(
                f"Refusing to grant sandbox ACL on sensitive host path: {sandbox_path!r}"
            )
        roots.append(sandbox_path)
    return roots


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

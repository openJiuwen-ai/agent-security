# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Path / command matchers shared by permission components (M4).

``match_path`` mirrors the develop engine's ``PathMatcher.match_path``: after
matching the full path, parent directories are walked level by level so a
``dir/*`` style rule also hits files at any depth below ``dir``.
``build_command_allow_pattern`` is the HITL "always allow" command template
(``cmd`` → ``cmd *``); the trailing-optional semantics it relies on live in
the tiered wildcard compiler.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

from .outbound_paths import resolve_policy_path

# Only shell metacharacters, newlines and NUL are excluded to prevent command
# splicing; everything else (including non-ASCII) is allowed.
_WILDCARD_CHARS = r"[^;|&`$()<>\\\n\r\x00]"


def match_wildcard(value: str, pattern: str) -> bool:
    """Restricted wildcard match: ``*`` / ``?`` against a safe character class.

    A trailing ``" *"`` also matches the bare prefix; the whole string is
    anchored so ``git status; rm x`` can never match ``git status *``.
    """
    if not pattern or not value:
        return False
    val = value.replace("\\", "/")
    pat = pattern.replace("\\", "/")
    to_escape = set(".+^${}()|[]\\")
    escaped = "".join("\\" + c if c in to_escape else c for c in pat)
    escaped = escaped.replace("?", _WILDCARD_CHARS)
    # Strip the trailing-optional tail before expanding stars: every ``*`` has
    # to become the character class, since a raw leftover ``*`` is a regex
    # quantifier on the preceding character and silently breaks the glob
    # (same ordering as the tiered wildcard compiler).
    trailing_optional = escaped.endswith(" *")
    if trailing_optional:
        escaped = escaped[:-2]
    escaped = escaped.replace("*", _WILDCARD_CHARS + "*")
    if trailing_optional:
        escaped += "( " + _WILDCARD_CHARS + "*)?"
    flags = re.IGNORECASE if sys.platform == "win32" else 0
    try:
        return bool(re.fullmatch(escaped, val, flags))
    except re.error:
        return False


def _parent_candidates(path: str) -> tuple[str, ...]:
    """Full path plus each parent in three variants (plain, trailing "/", "/*")."""
    candidates: list[str] = []
    try:
        parents = Path(path).parents
    except (ValueError, OSError):
        return ()
    for parent in parents:
        parent_str = str(parent).replace("\\", "/")
        candidates.append(parent_str)
        candidates.append(parent_str + "/")
        candidates.append(parent_str + "/*")
    return tuple(candidates)


def match_path(pattern: str, path: str | Path) -> bool:
    """Match a path pattern against the path and, failing that, its parents.

    Separators are normalized first. Any level matching returns True, so
    ``dir/*`` rules reach files at arbitrary depth under ``dir``.
    """
    if not pattern or not path:
        return False
    normalized_path = str(path).replace("\\", "/")
    normalized_pattern = pattern.replace("\\", "/")
    if match_wildcard(normalized_path, normalized_pattern):
        return True
    return any(
        match_wildcard(candidate, normalized_pattern)
        for candidate in _parent_candidates(str(path))
    )


def build_command_allow_pattern(cmd: str) -> str:
    """Build the wildcard pattern that matches a whole command with any args.

    Examples: ``"start chrome"`` → ``"start chrome *"``, ``"ls"`` → ``"ls *"``.
    """
    return cmd.strip() + " *"


def contains_path(parent: str | Path, child: str | Path) -> bool:
    try:
        rel = os.path.relpath(resolve_policy_path(Path(child)), resolve_policy_path(Path(parent)))
        return not rel.startswith("..") and rel != ".."
    except (ValueError, OSError):
        return False


__all__ = [
    "build_command_allow_pattern",
    "contains_path",
    "match_path",
    "match_wildcard",
]

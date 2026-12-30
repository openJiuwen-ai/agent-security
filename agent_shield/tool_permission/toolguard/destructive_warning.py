# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Non-blocking warnings for destructive shell commands.

The rule tables are migrated from the Bash and PowerShell tool ``_security``
modules in agent-core. Native dialect ordering is preserved, while cross-dialect
rules use command-position anchoring (matching ``injection.py``) and launcher
unwrapping so destructive payloads cannot evade warnings via dialect mismatch
or wrapper launchers such as ``powershell -Command "..."``.
"""

from __future__ import annotations

from collections.abc import Mapping
import re

from ..models import PermissionResult
from ..routing import CommandDialect, RouteContext
from .command_canonicalize import canonicalize_shell_command_for_permission

Rule = tuple[re.Pattern[str], str]

_BASH_RULES: tuple[Rule, ...] = (
    (
        re.compile(r"\bgit\s+reset\s+--hard\b"),
        "May discard uncommitted changes",
    ),
    (
        re.compile(r"\bgit\s+push\b[^\n]*(?:--force|-f)\b"),
        "May overwrite remote history",
    ),
    (
        re.compile(r"\bgit\s+clean\s+-[a-zA-Z]*f"),
        "May permanently delete untracked files",
    ),
    (
        re.compile(r"\bgit\s+checkout\s+--\s+\."),
        "May discard all unstaged changes",
    ),
    (
        re.compile(r"\bgit\s+stash\s+(?:drop|clear)\b"),
        "May permanently discard stashed changes",
    ),
    (
        re.compile(r"\bgit\s+branch\s+-D\b"),
        "May force-delete a branch",
    ),
    (
        re.compile(r"\bgit\s+commit\s+--amend\b"),
        "May rewrite the last commit",
    ),
    (
        re.compile(r"\bgit\s+(?:push|commit|merge)\b[^\n]*--no-verify\b"),
        "May skip safety hooks",
    ),
    (
        re.compile(r"\bDROP\s+(?:TABLE|DATABASE)\b", re.IGNORECASE),
        "May drop database objects",
    ),
    (
        re.compile(r"\bTRUNCATE\s+TABLE\b", re.IGNORECASE),
        "May truncate database table",
    ),
    (
        re.compile(r"\bkubectl\s+delete\b"),
        "May delete Kubernetes resources",
    ),
    (
        re.compile(r"\bterraform\s+destroy\b"),
        "May destroy Terraform infrastructure",
    ),
    (
        re.compile(r"\bsudo\b"),
        "sudo may require a password in non-interactive mode; configure NOPASSWD or run as root",
    ),
)

_POWERSHELL_RULES: tuple[Rule, ...] = (
    (
        re.compile(r"(?i)\bremove-item\b[^\n]*-(?:recurse|force)\b"),
        "May permanently remove files or directories",
    ),
    (
        re.compile(r"(?i)\bclear-content\b"),
        "May remove file contents",
    ),
    (
        re.compile(r"(?i)\bset-content\b"),
        "May overwrite file contents",
    ),
    (
        re.compile(r"(?i)\brename-item\b"),
        "May rename or replace files",
    ),
    (
        re.compile(r"(?i)\bmove-item\b"),
        "May move or overwrite files",
    ),
    (
        re.compile(r"\bgit\s+reset\s+--hard\b"),
        "May discard uncommitted changes",
    ),
    (
        re.compile(r"\bgit\s+push\b[^\n]*(?:--force|-f)\b"),
        "May overwrite remote history",
    ),
    (
        re.compile(r"\bgit\s+commit\s+--amend\b"),
        "May rewrite the last commit",
    ),
)

# Command-position anchored PowerShell rules for non-PowerShell dialects so
# argument-slot mentions (e.g. ``grep "Remove-Item -Force" notes.txt``) do not
# trigger false warnings.
_CROSS_DIALECT_PS_RULES: tuple[Rule, ...] = (
    (
        re.compile(r"(?i)(^|[;\n|&])\s*remove-item\b[^\n]*-(?:recurse|force)\b"),
        "May permanently remove files or directories",
    ),
    (
        re.compile(r"(?i)(^|[;\n|&])\s*clear-content\b"),
        "May remove file contents",
    ),
    (
        re.compile(r"(?i)(^|[;\n|&])\s*set-content\b"),
        "May overwrite file contents",
    ),
    (
        re.compile(r"(?i)(^|[;\n|&])\s*rename-item\b"),
        "May rename or replace files",
    ),
    (
        re.compile(r"(?i)(^|[;\n|&])\s*move-item\b"),
        "May move or overwrite files",
    ),
)

# Command-position anchored cross-platform CLI rules for PowerShell / CMD /
# UNKNOWN dialects (avoiding false positives on quoted argument text).
_CROSS_DIALECT_CLI_RULES: tuple[Rule, ...] = (
    (
        re.compile(r"(^|[;\n|&])\s*git\s+reset\s+--hard\b"),
        "May discard uncommitted changes",
    ),
    (
        re.compile(r"(^|[;\n|&])\s*git\s+push\b[^\n]*(?:--force|-f)\b"),
        "May overwrite remote history",
    ),
    (
        re.compile(r"(^|[;\n|&])\s*git\s+clean\s+-[a-zA-Z]*f"),
        "May permanently delete untracked files",
    ),
    (
        re.compile(r"(^|[;\n|&])\s*git\s+checkout\s+--\s+\."),
        "May discard all unstaged changes",
    ),
    (
        re.compile(r"(^|[;\n|&])\s*git\s+stash\s+(?:drop|clear)\b"),
        "May permanently discard stashed changes",
    ),
    (
        re.compile(r"(^|[;\n|&])\s*git\s+branch\s+-D\b"),
        "May force-delete a branch",
    ),
    (
        re.compile(r"(^|[;\n|&])\s*git\s+commit\s+--amend\b"),
        "May rewrite the last commit",
    ),
    (
        re.compile(r"(^|[;\n|&])\s*git\s+(?:push|commit|merge)\b[^\n]*--no-verify\b"),
        "May skip safety hooks",
    ),
    (
        re.compile(r"\bDROP\s+(?:TABLE|DATABASE)\b", re.IGNORECASE),
        "May drop database objects",
    ),
    (
        re.compile(r"\bTRUNCATE\s+TABLE\b", re.IGNORECASE),
        "May truncate database table",
    ),
    (
        re.compile(r"(^|[;\n|&])\s*kubectl\s+delete\b"),
        "May delete Kubernetes resources",
    ),
    (
        re.compile(r"(^|[;\n|&])\s*terraform\s+destroy\b"),
        "May destroy Terraform infrastructure",
    ),
)

_POSIX_SHELL_RULES: tuple[Rule, ...] = _BASH_RULES + _CROSS_DIALECT_PS_RULES
_POWERSHELL_ALL_RULES: tuple[Rule, ...] = _POWERSHELL_RULES + _CROSS_DIALECT_CLI_RULES
_CMD_ALL_RULES: tuple[Rule, ...] = _CROSS_DIALECT_CLI_RULES + _CROSS_DIALECT_PS_RULES


def _rules_for_dialect(dialect: CommandDialect) -> tuple[Rule, ...] | None:
    if dialect in (CommandDialect.POSIX_SHELL, CommandDialect.UNKNOWN):
        return _POSIX_SHELL_RULES
    if dialect is CommandDialect.POWERSHELL:
        return _POWERSHELL_ALL_RULES
    if dialect is CommandDialect.CMD:
        return _CMD_ALL_RULES
    return None


def _command_views(command: str) -> tuple[str, ...]:
    unwrapped = canonicalize_shell_command_for_permission(command)
    if unwrapped and unwrapped != command.strip():
        return (command, unwrapped)
    return (command,)


class DestructiveWarningComponent:
    """Attach a warning to matching shell calls without deciding permission."""

    @staticmethod
    def configure(config: Mapping[str, object]) -> None:
        """Patterns are code-owned; there are no configuration fields."""
        del config

    async def evaluate(
        self,
        tool_name: str,
        tool_args: Mapping[str, object],
        *,
        route: RouteContext | None = None,
    ) -> PermissionResult | None:
        """Return the first matching warning across native and cross-dialect rules."""
        del tool_name
        if route is None or not route.is_shell:
            return None

        rules = _rules_for_dialect(route.command_dialect)
        if rules is None:
            return None

        command = tool_args.get("command")
        if not isinstance(command, str):
            return None

        for view in _command_views(command):
            for pattern, warning in rules:
                if pattern.search(view):
                    return PermissionResult(warnings=[warning])
        return PermissionResult()


__all__ = ["DestructiveWarningComponent"]

# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Non-blocking warnings for destructive shell commands.

The rule tables are migrated from the Bash and PowerShell tool ``_security``
modules in agent-core. Patterns, flags, messages and ordering are unchanged.

Dialect selection is cross-dialect, mirroring ``toolguard/injection.py``: a
destructive action does not stop being destructive because it was written in a
different shell's spelling. The danger is asymmetric if the table is picked
straight from the detected dialect — ``Remove-Item -Recurse -Force`` arriving
through a bash/cmd entry produced no warning at all, and ``terraform destroy``
arriving through a PowerShell entry produced none either.

Two guards keep the wider net from turning into noise:

* PowerShell cmdlets are anchored at a command position (line start or after
  ``;`` / ``|`` / ``&``) in non-PowerShell dialects, so ``grep Remove-Item x``
  is still silent while ``Remove-Item x -Force`` warns;
* a nested interpreter (``powershell -Command "Remove-Item ..."``) is matched
  explicitly, because the anchor above cannot see inside the quoted payload.
"""

from __future__ import annotations

from collections.abc import Mapping
import re

from ..models import PermissionResult
from ..routing import CommandDialect, RouteContext


# 方言无关：这些模式在任何解释器里都表示同一个破坏性动作（git / kubectl /
# terraform / SQL），不依赖任何一方的语法。
_GENERIC_RULES = (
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
)

# 仅 POSIX 入口有意义：cmd / PowerShell 没有 sudo。
_POSIX_ONLY_RULES = (
    (
        re.compile(r"\bsudo\b"),
        "sudo may require a password in non-interactive mode; configure NOPASSWD or run as root",
    ),
)

_PS_CMDLET_RULES = (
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
)

_BASH_RULES = _GENERIC_RULES + _POSIX_ONLY_RULES
_POWERSHELL_RULES = _PS_CMDLET_RULES + _GENERIC_RULES

# 命令位：行首，或 ``;`` / 换行 / ``|`` / ``&`` 之后。
_CMD_POSITION = r"(?:^|[;\n|&])"

# 非 PowerShell 方言里的 PS cmdlet：命令位锚定，避免 ``grep Remove-Item x``
# 这类把 cmdlet 名当普通参数的良性命令误告警。
_CROSS_DIALECT_PS_RULES = (
    (
        re.compile(
            rf"(?i){_CMD_POSITION}\s*remove-item\b[^\n]*-(?:recurse|force)\b"
        ),
        "May permanently remove files or directories",
    ),
    (
        re.compile(rf"(?i){_CMD_POSITION}\s*clear-content\b"),
        "May remove file contents",
    ),
    (
        re.compile(rf"(?i){_CMD_POSITION}\s*set-content\b"),
        "May overwrite file contents",
    ),
    (
        re.compile(rf"(?i){_CMD_POSITION}\s*rename-item\b"),
        "May rename or replace files",
    ),
    (
        re.compile(rf"(?i){_CMD_POSITION}\s*move-item\b"),
        "May move or overwrite files",
    ),
    # 嵌套解释器：命令位锚定看不到引号里的载荷，这里对 ``powershell -Command
    # "..."`` 里最危险的那条（递归/强制删除）单独匹配。
    (
        re.compile(
            r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\bremove-item\b[^\n]*"
            r"-(?:recurse|force)\b"
        ),
        "May permanently remove files or directories",
    ),
)

# 入口 → 规则表。bash/unknown 沿用旧顺序（_BASH_RULES 在前），追加的跨方言
# PS 规则只在前面都没有命中时才起作用。
_BASH_ENTRY_RULES = _BASH_RULES + _CROSS_DIALECT_PS_RULES
# cmd 没有 sudo，也跑不了 POSIX 构造；但 ``powershell.exe`` 能从 cmd 启动。
_CMD_ENTRY_RULES = _GENERIC_RULES + _CROSS_DIALECT_PS_RULES

_DIALECT_RULES = {
    CommandDialect.POSIX_SHELL: _BASH_ENTRY_RULES,
    CommandDialect.UNKNOWN: _BASH_ENTRY_RULES,
    CommandDialect.POWERSHELL: _POWERSHELL_RULES,
    CommandDialect.CMD: _CMD_ENTRY_RULES,
}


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
        """Return the first matching warning for any supported shell dialect."""
        del tool_name
        if route is None or not route.is_shell:
            return None

        rules = _DIALECT_RULES.get(route.command_dialect)
        if rules is None:
            return None

        command = tool_args.get("command")
        if not isinstance(command, str):
            return None

        for pattern, warning in rules:
            if pattern.search(command):
                return PermissionResult(warnings=[warning])
        return PermissionResult()


__all__ = ["DestructiveWarningComponent"]

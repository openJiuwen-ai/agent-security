# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Cross-dialect and nested-launcher regression tests for DestructiveWarning (#194)."""

from __future__ import annotations

import asyncio

import pytest

from agent_shield.tool_permission.routing import (
    CandidateKind,
    CommandDialect,
    RouteContext,
)
from agent_shield.tool_permission.toolguard.destructive_warning import (
    DestructiveWarningComponent,
)


def _eval(dialect: CommandDialect, command: str) -> list[str]:
    route = RouteContext(
        kind=CandidateKind.ORIGINAL,
        command_dialect=dialect,
        is_shell=True,
    )
    res = asyncio.run(
        DestructiveWarningComponent().evaluate("shell", {"command": command}, route=route)
    )
    assert res is not None
    return list(res.warnings)


@pytest.mark.parametrize(
    "dialect",
    [
        CommandDialect.POSIX_SHELL,
        CommandDialect.POWERSHELL,
        CommandDialect.CMD,
        CommandDialect.UNKNOWN,
    ],
)
@pytest.mark.parametrize(
    ("command", "expected"),
    [
        (r"Remove-Item -Recurse -Force C:\important", "May permanently remove files or directories"),
        (r"Clear-Content C:\important\a.txt", "May remove file contents"),
        ("kubectl delete pod x", "May delete Kubernetes resources"),
        ("terraform destroy -auto-approve", "May destroy Terraform infrastructure"),
        ("git reset --hard", "May discard uncommitted changes"),
        ('powershell -Command "Remove-Item -Recurse -Force C:\\important"',
         "May permanently remove files or directories"),
        ('cmd /c "kubectl delete pod x"', "May delete Kubernetes resources"),
    ],
)
def test_cross_dialect_destructive_commands_warn(dialect, command, expected):
    assert _eval(dialect, command) == [expected]


@pytest.mark.parametrize(
    ("dialect", "command"),
    [
        (CommandDialect.POSIX_SHELL, 'grep "Remove-Item -Force" notes.txt'),
        (CommandDialect.POSIX_SHELL, 'echo "Set-Content a b"'),
        (CommandDialect.CMD, 'findstr "Remove-Item -Force" notes.txt'),
        (CommandDialect.CMD, 'echo "kubectl delete pod x"'),
        (CommandDialect.POWERSHELL, 'Select-String "kubectl delete" notes.txt'),
        (CommandDialect.POWERSHELL, 'Write-Output "terraform destroy"'),
    ],
)
def test_argument_slot_mentions_do_not_false_warn(dialect, command):
    assert _eval(dialect, command) == []

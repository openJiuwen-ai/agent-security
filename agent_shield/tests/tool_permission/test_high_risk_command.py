# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

from __future__ import annotations

import asyncio

import pytest

from agent_shield.tool_permission.engine import PermissionEngine
from agent_shield.tool_permission.models import PermissionLevel, PermissionResult, RiskLevel


def _check(config: dict, command: str):
    return asyncio.run(
        PermissionEngine(config).check_permission("bash", {"command": command})
    )


_PATTERNS = [r"\brm\s+-[^\s]*[rf][^\s]*[rf]\b", r"\brm\s+.*--force\b"]


def _high_risk_on(**extra) -> dict:
    return {
        "package_builtin_rules": False,
        "high_risk_command": {
            "enabled": True,
            "patterns": list(_PATTERNS),
            **extra.get("high_risk_command", {}),
        },
        **{k: v for k, v in extra.items() if k != "high_risk_command"},
    }


def test_disabled_by_default_does_not_mark_high_risk() -> None:
    result = _check({"tools": {"bash": "ask"}, "package_builtin_rules": False}, "rm -rf /tmp/x")
    assert result.permission is PermissionLevel.ASK
    assert result.risk_level is RiskLevel.NONE


def test_enabled_without_patterns_does_not_mark() -> None:
    result = _check(
        {
            "tools": {"bash": "ask"},
            "package_builtin_rules": False,
            "high_risk_command": {"enabled": True},
        },
        "rm -rf /tmp/x",
    )
    assert result.permission is PermissionLevel.ASK
    assert result.risk_level is RiskLevel.NONE


def test_configured_pattern_marks_high() -> None:
    result = _check(
        {**_high_risk_on(), "tools": {"bash": "ask"}},
        "rm -rf /tmp/x",
    )
    assert result.permission is PermissionLevel.ASK
    assert result.risk_level is RiskLevel.HIGH


def test_matching_is_case_insensitive() -> None:
    result = _check(
        {**_high_risk_on(), "tools": {"bash": "allow"}},
        "RM -RF /tmp/x",
    )
    # Case-insensitive pattern hit; allowlist may still DENY uppercase `RM`.
    assert result.risk_level is RiskLevel.HIGH


def test_enabled_leaves_safe_command_as_none() -> None:
    result = _check(
        {**_high_risk_on(), "tools": {"bash": "ask"}},
        "ls",
    )
    assert result.permission is PermissionLevel.ASK
    assert result.risk_level is RiskLevel.NONE


def test_enabled_must_be_boolean() -> None:
    with pytest.raises(ValueError, match="high_risk_command.enabled must be a boolean"):
        PermissionEngine(
            {
                "package_builtin_rules": False,
                "high_risk_command": {"enabled": "true", "patterns": _PATTERNS},
            }
        )


def test_merge_keeps_strongest_risk_level() -> None:
    result = PermissionEngine.merge_results(
        [
            PermissionResult(permission=PermissionLevel.ALLOW, risk_level=RiskLevel.NONE),
            PermissionResult(permission=PermissionLevel.ASK, risk_level=RiskLevel.HIGH),
        ]
    )
    assert result.permission is PermissionLevel.ASK
    assert result.risk_level is RiskLevel.HIGH


def test_high_risk_hit_raises_allow_to_ask() -> None:
    result = _check(
        {**_high_risk_on(), "tools": {"bash": "allow"}},
        "rm -rf /tmp/x",
    )
    assert result.permission is PermissionLevel.ASK
    assert result.risk_level is RiskLevel.HIGH


def test_master_off_without_always_on_skips_high_risk() -> None:
    result = _check(
        {
            "enabled": False,
            **_high_risk_on(),
        },
        "rm -rf /tmp/x",
    )
    assert result.permission is PermissionLevel.ALLOW
    assert result.risk_level is RiskLevel.NONE


def test_master_off_with_always_on_hit_is_ask() -> None:
    result = _check(
        {
            "enabled": False,
            "always_on_components": ["high_risk_command"],
            **_high_risk_on(),
        },
        "rm -rf /tmp/x",
    )
    assert result.permission is PermissionLevel.ASK
    assert result.risk_level is RiskLevel.HIGH


def test_master_off_always_on_miss_is_allow() -> None:
    result = _check(
        {
            "enabled": False,
            "always_on_components": ["high_risk_command"],
            "tools": {"bash": "ask"},
            **_high_risk_on(),
        },
        "ls",
    )
    assert result.permission is PermissionLevel.ALLOW
    assert result.risk_level is RiskLevel.NONE


def _builtins_on(**extra) -> dict:
    return {
        "enabled": False,
        "always_on_components": ["high_risk_command"],
        "package_builtin_rules": False,
        "high_risk_command": {"enabled": True},
        **extra,
    }


@pytest.mark.parametrize(
    "command",
    [
        "useradd -m test",
        "/usr/sbin/useradd -m test",
        "sudo -n useradd x",
        "sudo -u root passwd u",
        "env X=1 groupadd g",
        "sh -c 'passwd u'",
        'bash -c "useradd -m test"',
        "echo `useradd x`",
        "echo 'x ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers",
        "echo x >| /etc/sudoers",
        "cp new-sudoers /etc/sudoers",
        "tee /etc/passwd < f",
        "cp a /etc/sudoers 2>/dev/null",
        "sed -i s/a/b/ /etc/passwd",
        "echo x > /etc//sudoers",
        "echo x > /etc/./sudoers",
        "echo x > //etc/sudoers",
        "echo x > ///etc/sudoers",
        "cp x //etc/sudoers",
        "vi //etc/sudoers",
        "cp x /etc//sudoers",
        "tee /etc//passwd",
        "net user test /add",
        "echo x\nnet user test /add",
        "New-LocalUser -Name test",
        'bash.exe -c "useradd -m test"',
        "bash -c 'cp a /etc/passwd'",
        'powershell.exe -Command "net user x /add"',
        "bash -euo pipefail -c 'useradd -m test'",
        "su root -c 'useradd -m test'",
        "su - root -c 'useradd -m test'",
        "bash --norc -c 'useradd -m test'",
        "tee /etc/sudoers <<< 'x ALL=(ALL) NOPASSWD:ALL'",
        'echo "$(useradd -m test)"',
        'echo "`useradd -m test`"',
    ],
)
def test_builtin_account_commands_ask(command: str) -> None:
    result = _check(_builtins_on(), command)
    assert result.permission is PermissionLevel.ASK
    assert result.risk_level is RiskLevel.HIGH


@pytest.mark.parametrize(
    "command",
    [
        "ls -la",
        "cat /etc/passwd",
        "echo $PASSWD",
        "sed -n 1,5p /etc/passwd",
        "cp /etc/passwd /tmp/passwd.bak",
        "cp /etc/passwd /tmp/x 2>/dev/null",
        "ls -l /usr/sbin/useradd",
        "sudo -n ls /usr/sbin/useradd",
        'echo "useradd -m x"',
        'Write-Host "Set-LocalUser"',
        "Get-Help New-LocalUser",
        "cp /etc/passwd /tmp/x\ncat /etc/sudoers",
        "cat > Dockerfile <<EOF\nRUN useradd -m app\nEOF",
        'echo "cp x /etc/passwd"',
        'Write-Host "sudo tee /etc/sudoers"',
        "echo remember to cp a /etc/passwd",
        'echo "x > /etc/sudoers"',
        "cat //etc/passwd",
        'git log --grep="fix(abc)"',
        'echo $FOO"("',
        "bash --norc -c 'ls -la'",
        "echo '$(useradd -m test)'",
        "echo '`useradd -m test`'",
    ],
)
def test_builtin_account_mentions_allow(command: str) -> None:
    result = _check(_builtins_on(), command)
    assert result.permission is PermissionLevel.ALLOW
    assert result.risk_level is RiskLevel.NONE


def test_disabled_builtins_do_not_ask_useradd() -> None:
    result = _check(
        {
            "enabled": False,
            "always_on_components": ["high_risk_command"],
            "high_risk_command": {"enabled": False},
        },
        "useradd -m test",
    )
    assert result.permission is PermissionLevel.ALLOW
    assert result.risk_level is RiskLevel.NONE


def test_master_on_builtin_useradd_asks_without_patterns() -> None:
    config = {
        "package_builtin_rules": False,
        "shell_allowlist": None,
        "tools": {"bash": "ask"},
        "high_risk_command": {"enabled": True},
    }
    hit = _check(config, "useradd -m test")
    assert hit.permission is PermissionLevel.ASK
    assert hit.risk_level is RiskLevel.HIGH
    miss = _check(config, "cat /etc/passwd")
    assert miss.permission is PermissionLevel.ASK
    assert miss.risk_level is RiskLevel.NONE


def test_master_off_always_on_builtin_useradd_asks() -> None:
    result = _check(
        {
            "enabled": False,
            "always_on_components": ["high_risk_command"],
            **_builtins_on(),
        },
        "useradd -m test",
    )
    assert result.permission is PermissionLevel.ASK
    assert result.risk_level is RiskLevel.HIGH

# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""PowerShell encoded launch guard, isolated from optional policy rules."""

import asyncio
import os

import pytest

from agent_shield.tool_permission import PermissionLevel, shell_structure
from agent_shield.tool_permission.engine import PermissionEngine
from agent_shield.tool_permission.routing import CommandDialect

_RULE = "shell_structure:shell_guard:encoded_command"
_BASE = {
    "tools": dict.fromkeys(("powershell", "pwsh", "cmd", "sh", "mcp_exec_command"), "allow"),
    "shell_allowlist": None,
    "package_builtin_rules": False,
}


def _check(command: str, *, tool: str = "powershell", engine=None):
    engine = engine or PermissionEngine(_BASE)
    return asyncio.run(engine.check_permission(tool, {"command": command}))


def test_encoded_action_updates_and_removal_restores_ask() -> None:
    engine = PermissionEngine(_BASE)
    for action in ("deny", "allow", "ask", "allow", None):
        actions = {"encoded_command": action} if action else {}
        engine.update_config({**_BASE, "guard_actions": actions})
        result = _check("pwsh -enc AAA", engine=engine)
        assert result.permission is PermissionLevel(action or "ask")
        if action != "allow":
            assert result.matched_rule == _RULE
        full = _check("pwsh -EncodedCommand AAA", engine=engine)
        assert full.permission is PermissionLevel.DENY
        if action != "deny":
            assert full.matched_rule == "nested encoded command"


@pytest.mark.parametrize("tool", ["powershell", "pwsh", "cmd", "sh", "mcp_exec_command"])
@pytest.mark.parametrize("flag", ["-enc", "-EC", "-e", "-EncodedC"])
def test_encoded_launch_asks_by_default(tool: str, flag: str) -> None:
    result = _check(f"pwsh -NoProfile {flag} AAA", tool=tool)
    assert result.permission is PermissionLevel.ASK
    assert result.matched_rule == _RULE


@pytest.mark.parametrize(
    "command",
    [
        'pwsh -Command "grep -e pattern notes.txt"',
        "pwsh -File script.ps1 -e",
        "pwsh script.ps1 -enc",
        'Write-Output "pwsh -enc example"',
        "pwsh -WorkingDirectory -enc",
        "pwsh -ExecutionPolicy RemoteSigned -File script.ps1 -e",
        "pwsh -Help",
    ],
)
def test_script_arguments_and_text_are_not_encoded_launches(command: str) -> None:
    assert _check(command, tool="powershell").permission is PermissionLevel.ALLOW


@pytest.mark.parametrize("command", ["pwsh -enc AAA", "pwsh -File script.ps1 -e"])
def test_encoded_check_reuses_engine_parse(monkeypatch: pytest.MonkeyPatch, command: str) -> None:
    parse = shell_structure.parse_shell_for_permission
    calls = []

    def track(text, **kwargs):
        calls.append(text)
        return parse(text, **kwargs)

    monkeypatch.setattr(shell_structure, "parse_shell_for_permission", track)
    _check(command, tool="powershell")
    assert calls == [command]


@pytest.mark.parametrize(
    "command",
    ["pwsh -ExecutionPolicy RemoteSigned -enc AAA", 'pwsh "-e" AAA', "powershell.exe -Enc AAA"],
)
def test_encoded_startup_options(command: str) -> None:
    result = _check(command, tool="powershell")
    assert result.permission is PermissionLevel.ASK
    assert result.matched_rule == _RULE


def test_failed_parse_is_left_to_parse_failed() -> None:
    parse = shell_structure.ShellAstParseResult(kind="failed")
    result = shell_structure.analyze_encoded_command(
        "", parse, {}, dialect=CommandDialect.POWERSHELL,
    )
    assert result is None


def test_missing_arguments_do_not_trigger_text_fallback() -> None:
    leaf = shell_structure.ShellSubcommand(text="pwsh -enc AAA")
    parse = shell_structure.ShellAstParseResult(kind="ok", subcommands=(leaf,))
    result = shell_structure.analyze_encoded_command(
        "", parse, {}, dialect=CommandDialect.POWERSHELL,
    )
    assert result is None


@pytest.mark.parametrize(
    "options",
    [
        "-NoPr", "-NoProfi -NonI", "-Interactive", "-SettingsFile settings.json",
        "-Settings settings.json", "-CustomPipeName testpipe", "-InputF text",
        "-ex RemoteSigned", "-NoProfileLoadTime -NoLog", "-WorkingDirectory .",
    ],
)
def test_encoded_after_startup_options(options: str) -> None:
    result = _check(f"pwsh {options} -enc AAA")
    assert result.permission is PermissionLevel.ASK
    assert result.matched_rule == _RULE


def test_existing_cmd_unwrapped_candidate_is_checked() -> None:
    result = _check("cmd /c pwsh -enc AAA", tool="cmd")
    assert result.permission is PermissionLevel.ASK
    assert result.matched_rule == _RULE


@pytest.mark.parametrize(
    "command",
    [
        "pwsh -NoPr -File report.ps1 -enc",
        "pwsh -SettingsFile -enc",
        "pwsh -CustomPipeName -enc",
        'pwsh -Interactive -Command "grep -e example"',
        "pwsh -No script.ps1 -e",
    ],
)
def test_option_values_and_script_arguments_are_not_flags(command: str) -> None:
    assert _check(command).permission is PermissionLevel.ALLOW


def test_guard_uses_parsed_arguments_only() -> None:
    leaf = shell_structure.ShellSubcommand(text="sample", argv=("pwsh", "-enc", "AAA"))
    parse = shell_structure.ShellAstParseResult(kind="ok", subcommands=(leaf,))
    result = shell_structure.analyze_encoded_command(
        "", parse, {}, dialect=CommandDialect.POWERSHELL,
    )
    assert result == (PermissionLevel.ASK, _RULE)


@pytest.mark.parametrize(
    ("tool", "command"),
    [
        ("powershell", "powershell -i text -e AAA"),
        ("powershell", "powershell.exe -in XML -enc AAA"),
        ("powershell", "pwsh -i -enc AAA"),
        pytest.param(
            "sh", r"pwsh \-e AAA",
            marks=pytest.mark.skipif(os.name == "nt", reason="Windows preserves Bash escapes"),
        ),
    ],
)
def test_encoded_launch_through_host_options(tool: str, command: str) -> None:
    result = _check(command, tool=tool)
    assert result.permission is PermissionLevel.ASK
    assert result.matched_rule == _RULE


@pytest.mark.parametrize(
    ("tool", "command"),
    [
        ("cmd", "cmd /d /c echo pwsh -enc AAA"),
        ("cmd", 'start "pwsh" echo -e AAA'),
        ("cmd", "wsl echo pwsh -enc AAA"),
        ("powershell", "pwsh -i script.ps1 -e AAA"),
        ("powershell", "powershell -i -enc"),
        ("powershell", "pwsh -enc"),
        ("powershell", 'pwsh -enc ""'),
        ("powershell", "pwsh -WorkingDirectory -enc example.ps1"),
        ("powershell", "pwsh -File report.ps1 -enc AAA"),
        ("powershell", "pwsh -Unknown -enc AAA"),
        ("powershell", "pwsh -Command Write-Output -enc AAA"),
        ("cmd", "pwsh '-enc' AAA"),
        ("sh", "command -v pwsh -e AAA"),
        ("sh", "command -V pwsh -enc AAA"),
        ("sh", "env --help pwsh -enc AAA"),
        ("sh", "pwsh \"'-enc'\" AAA"),
        ("sh", "\"'pwsh'\" -enc AAA"),
        ("sh", r"pwsh '\-e' AAA"),
        ("sh", r"pwsh -File script.ps1 \-e"),
    ],
)
def test_launcher_arguments_are_data(tool: str, command: str) -> None:
    assert _check(command, tool=tool).permission is PermissionLevel.ALLOW


def test_direct_policy_query_with_builtin_rules() -> None:
    engine = PermissionEngine({**_BASE, "package_builtin_rules": True})
    args = {"command": "pwsh -enc AAA"}
    direct = asyncio.run(engine.evaluate_global_policy_directly("pwsh", args))
    assert direct == (PermissionLevel.ASK, _RULE)
    result = _check(args["command"], tool="pwsh", engine=engine)
    assert (result.permission, result.matched_rule) == direct


def test_approval_scope_for_encoded_launch() -> None:
    command = "pwsh -enc AAA"
    approval = {"id": "ok", "tools": ["powershell"], "pattern": command, "action": "allow"}
    engine = PermissionEngine({**_BASE, "approval_overrides": [approval]})
    whole = _check(command, engine=engine)
    assert whole.permission is PermissionLevel.ALLOW
    assert "approval_overrides" in whole.matched_rule
    compound = _check(f"Write-Output ok; {command}", engine=engine)
    assert (compound.permission, compound.matched_rule) == (PermissionLevel.ASK, _RULE)


@pytest.mark.parametrize(
    ("tool", "command"),
    [
        ("cmd", "powershell.exe /NoProfile /enc AAA"),
        ("powershell", "pwsh /EC AAA"),
        ("powershell", "& pwsh -enc AAA"),
        ("powershell", "&pwsh -enc AAA"),
        ("pwsh", "& 'powershell.exe' /i text /Enc AAA"),
        ("powershell", '& "C:/Program Files/PowerShell/7/pwsh.exe" /enc AAA'),
    ],
)
def test_direct_launch_forms(tool: str, command: str) -> None:
    result = _check(command, tool=tool)
    assert (result.permission, result.matched_rule) == (PermissionLevel.ASK, _RULE)


@pytest.mark.parametrize(
    "command",
    [
        "pwsh /File report.ps1 /enc AAA",
        "pwsh /Command Write-Output /enc AAA",
        "pwsh /tmp/report.ps1 /enc AAA",
        "pwsh /WorkingDirectory /enc report.ps1",
        "pwsh /enc",
        'Write-Output "& pwsh /enc AAA"',
        "& Write-Output pwsh /enc AAA",
        "& 'report.ps1' -enc AAA",
        "& pwsh -File report.ps1 -enc AAA",
    ],
)
def test_call_and_slash_arguments_are_data(command: str) -> None:
    assert _check(command).permission is PermissionLevel.ALLOW


@pytest.mark.parametrize(
    "options",
    [
        '-PSConsoleFile "test console.psc1"',
        "-PSConsole test.psc1 -NoProfile",
        "-Version 5.1",
        "-NoProfile -EncodedArguments AAA",
        "-ea AAA",
    ],
)
def test_windows_powershell_options_before_encoded_command(options: str) -> None:
    result = _check(f"powershell.exe {options} -enc AAA")
    assert (result.permission, result.matched_rule) == (PermissionLevel.ASK, _RULE)


@pytest.mark.parametrize(
    "command",
    [
        "powershell -PSConsoleFile -enc example.psc1",
        "powershell -NoProfile -PSConsoleFile example.psc1 -enc AAA",
        "powershell -NoProfile -Version 5.1 -enc AAA",
        "powershell -PSConsoleFile example.psc1 -File report.ps1 -enc AAA",
        "powershell -EncodedArguments -enc example.ps1",
        "pwsh -PSConsoleFile example.psc1 -enc AAA",
    ],
)
def test_console_and_argument_values_are_data(command: str) -> None:
    assert _check(command).permission is PermissionLevel.ALLOW


def test_console_file_preserves_full_encoded_command_deny() -> None:
    result = _check("powershell -PSConsoleFile example.psc1 -EncodedCommand AAA")
    assert result.permission is PermissionLevel.DENY
    assert result.matched_rule == "nested encoded command"


@pytest.mark.parametrize("host", ["powershell", "pwsh"])
@pytest.mark.parametrize("option", ["-Help", "-?", "-h", "/?", "-Unknown"])
def test_help_and_unknown_options_stop_startup_analysis(host: str, option: str) -> None:
    assert _check(f"{host} {option} -enc AAA").permission is PermissionLevel.ALLOW


@pytest.mark.parametrize("option", ["-Cus", "-EncodedArguments", "-ea", "-Token", "-UtcTimestamp"])
def test_pwsh_value_options_consume_one_argument(option: str) -> None:
    assert _check(f"pwsh {option} -enc example.ps1").permission is PermissionLevel.ALLOW
    assert _check(f"pwsh {option} sample -enc AAA").matched_rule == _RULE


@pytest.mark.parametrize(
    "option",
    [
        "-ServerMode", "-SocketServerMode", "-NamedPipeServerMode", "-SSHServerMode",
        "-V2SocketServerMode", "-RemoveWorkingDirectoryTrailingCharacter",
    ],
)
def test_pwsh_switches_keep_startup_position(option: str) -> None:
    assert _check(f"pwsh {option} -enc AAA").matched_rule == _RULE


def test_call_operator_preserves_existing_injection_deny() -> None:
    result = _check("& pwsh -EncodedCommand AAA")
    assert result.permission is PermissionLevel.DENY
    assert result.matched_rule == "nested encoded command"


@pytest.mark.parametrize(
    ("command", "stdin", "encoded"),
    [
        ("pwsh -NoProfile", True, False),
        ("pwsh -Command -", True, False),
        ("pwsh -File -", True, False),
        ("pwsh /tmp/report.ps1 /enc AAA", False, False),
        ("pwsh -NoProfile report.ps1", False, False),
        ("pwsh -NoProfile report.ps1 -enc AAA", False, False),
        ("pwsh -WorkingDirectory -enc", True, False),
        ("pwsh -WorkingDirectory /tmp /enc AAA", False, True),
        ("powershell.exe -PSConsoleFile x.psc1 -NoProfile", True, False),
        ("powershell -i XML -enc AAA", False, True),
        ("pwsh -i report.ps1", False, False),
        ("pwsh /File report.ps1 /enc AAA", False, False),
        ("pwsh -Command Write-Output -enc AAA", False, False),
    ],
)
def test_powershell_startup_boundaries(command: str, stdin: bool, encoded: bool) -> None:
    assert shell_structure.is_stdin_command_sink(tuple(command.split())) is stdin
    assert (_check(command).matched_rule == _RULE) is encoded

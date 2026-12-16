# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

import os
from pathlib import Path

import pytest

from agent_shield.tool_permission import PermissionLevel
from agent_shield.tool_permission.fileguard.immutable_control_plane import (
    ImmutableControlPlaneGuard,
)
from agent_shield.tool_permission.fileguard.path_extract import (
    extract_accesses_native_analysis,
    extract_shell_path_accesses,
)
from agent_shield.tool_permission.toolguard.command_canonicalize import (
    canonicalize_shell_command_for_permission as canonicalize,
)


@pytest.mark.parametrize("options", [
    "-NoProfile -ExecutionPolicy Bypass", '-WindowStyle "Hidden" -NoLogo',
    "-inputformat text -outputformat 'XML'",
    '-NoP -WindowStyle "Hidden" -NonInteractive',
])
def test_powershell_value_options(tmp_path, options):
    inner = "Set-Content -Path ./control/file -Value x"
    raw = f'pwsh.exe {options} -Command "{inner}"'
    assert canonicalize(raw) == inner
    assert (tmp_path / "control/file", "write") in extract_shell_path_accesses(
        raw, tmp_path, shell_type="powershell",
    )


@pytest.mark.parametrize("tail", [
    '-Unknown value -Command "Write-Output x"', "-File ./script.ps1", "-EncodedCommand AAAA",
])
def test_opaque_launchers_are_not_unwrapped(tail):
    raw = "powershell " + tail
    assert canonicalize(raw) == raw


@pytest.mark.parametrize("cmd,action", [
    ("Copy-Item ./control/file -Destination ./archive", "read"),
    ("Move-Item ./control/file -Destination ./archive", "write"),
    ('Move-Item -Path "./a","./control/file" -Destination ./archive', "write"),
    ("Copy-Item -Path ./source ./control/file", "write"),
    ("Invoke-WebRequest -Uri https://example.org -OutFile ./control/file", "write"),
    ("iwr https://example.org -OutFile: ./control/file", "write"),
    ("Start-Process cmd.exe -RedirectStandardOutput: ./control/file", "write"),
    ("Start-Process -FilePath: python -ArgumentList: ./control/file", "exec"),
    ("Start-Process python -ArgumentList ./control/file", "exec"),
    ("Start-Process -FilePath:python -ArgumentList:./control/file", "exec"),
    ("Start-Process python -WorkingDirectory ./control -ArgumentList file", "exec"),
    ('Start-Process powershell -ArgumentList "-NoProfile","-File","./control/file"', "exec"),
    ("Start-Process -FilePath ./control/file", "exec"),
    ('Start-Process cmd.exe -ArgumentList "/c echo x > ./control/file"', "write"),
    ("Start-Process -FilePath app.exe -RedirectStandardOutput ./control/file", "write"),
    ('Invoke-Expression -Command "Set-Content ./control/file x"', "write"),
])
def test_ps_operands(tmp_path, cmd, action):
    accesses = extract_shell_path_accesses(cmd, tmp_path, shell_type="powershell")
    assert (tmp_path / "control/file", action) in accesses


def test_start_process_working_directory_only_applies_to_child(tmp_path):
    cmd = "Start-Process ./bin/python.exe -WorkingDirectory ./sub -ArgumentList main.py"
    accesses = extract_shell_path_accesses(cmd, tmp_path, shell_type="powershell")
    assert set(accesses) == {
        (tmp_path / "bin/python.exe", "exec"), (tmp_path / "sub/main.py", "exec"),
    }


@pytest.mark.parametrize("cmd", [
    "iwr https://example.org -OutFile: ./out.txt",
    "Start-Process cmd.exe -ArgumentList: '/c echo hi'",
    "Start-Process cmd.exe -RedirectStandardOutput: ./log.txt",
    "Start-Process ./bin/tool.exe -WorkingDirectory ./control",
])
def test_ps_ordinary_launches_do_not_trigger_control_guard(tmp_path, cmd):
    guard = ImmutableControlPlaneGuard([tmp_path / "control"], workspace_root=tmp_path)
    assert guard.evaluate("powershell", {"command": cmd}) is None


def test_partial_analysis_keeps_known_access_and_unknown_segment(tmp_path):
    unknown = f'Do-Something -Target "{tmp_path / "control/file"}"'
    args = {"command": "Set-Content ./safe.txt x; " + unknown}
    result = extract_accesses_native_analysis("powershell", args, tmp_path)
    assert (tmp_path / "safe.txt", "write", "shlex") in result.accesses
    assert unknown in result.uncertain_segments
    guard = ImmutableControlPlaneGuard([tmp_path / "control"], workspace_root=tmp_path)
    assert guard.evaluate("powershell", args).permission == PermissionLevel.DENY
    sibling = unknown.replace("control", "control_backup")
    assert guard.evaluate("powershell", {"command": sibling}) is None


@pytest.mark.parametrize("command,workdir", [
    ('Do-Something -Target "./control/a file"', "."),
    ("Do-Something control/file", "."),
    ("Do-Something ../control/file", "other"),
    ("cd other; Do-Something ../control/file", "."),
    ("Do-Something --target=./control/file", "."),
    ('Do-Something -Target "~/control/file"', "other"),
    ("python --unknown=../control/file", "other"),
])
def test_uncertain_operands_use_segment_directory(tmp_path, monkeypatch, command, workdir):
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    (tmp_path / "other").mkdir()
    guard = ImmutableControlPlaneGuard([tmp_path / "control"], workspace_root=tmp_path)
    args = {"command": command, "workdir": workdir}
    assert guard.evaluate("powershell", args).permission == PermissionLevel.DENY
    args["command"] = command.replace("control", "control_backup")
    assert guard.evaluate("powershell", args) is None


def test_uncertain_operand_resolves_directory_alias(tmp_path):
    root = tmp_path / "control"
    root.mkdir()
    alias = tmp_path / "alias"
    try:
        alias.symlink_to(root, target_is_directory=True)
    except OSError:
        if os.name != "nt":
            raise
        import _winapi

        _winapi.CreateJunction(str(root), str(alias))
    try:
        guard = ImmutableControlPlaneGuard([root], workspace_root=None, agent_cwd=tmp_path)
        args = {"command": "unknown ./alias/file", "shell_type": "bash"}
        assert guard.evaluate("bash", args).permission == PermissionLevel.DENY
    finally:
        if alias.is_symlink():
            alias.unlink()
        else:
            alias.rmdir()


@pytest.mark.parametrize("cmd", [
    "echo x > $unknown_target", 'Copy-Item "./a" -Destination "$unknown_target/a"',
    "Set-Content -Path $unknown_target -Value x", "powershell -EncodedCommand AAAA",
    "iwr https://example.org -OutFile:$unknown_target",
    "iwr https://example.org -OutFile:",
    "Start-Process $unknown_target/tool.exe",
    "Start-Process cmd.exe -RedirectStandardOutput:$unknown_target",
    "Move-Item -Path @('./control/file','./other') -Destination ./dst",
    "Set-Content -Path ('./control/' + 'file') -Value x",
])
def test_unresolved_mutations_stay_closed(tmp_path, cmd):
    guard = ImmutableControlPlaneGuard([tmp_path / "control"], workspace_root=tmp_path)
    assert guard.evaluate("powershell", {"command": cmd}).permission == PermissionLevel.DENY


@pytest.mark.parametrize("cmd", ["Get-Content $unknown_path", "Write-Output '> $notARedirect'"])
def test_read_only_and_quoted_data(tmp_path, cmd):
    guard = ImmutableControlPlaneGuard([tmp_path / "control"], workspace_root=tmp_path)
    assert guard.evaluate("powershell", {"command": cmd}) is None


def test_bash_assignment_does_not_hide_interpreter(tmp_path):
    assert (tmp_path / "control/file", "exec") in extract_shell_path_accesses(
        "FOO=1 python ./control/file", tmp_path, shell_type="bash",
    )

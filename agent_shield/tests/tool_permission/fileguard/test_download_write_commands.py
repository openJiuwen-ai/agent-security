# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Regression tests for download / process-redirection FileGuard coverage (#222)."""

from pathlib import Path

import pytest

from agent_shield.tool_permission import PermissionLevel as L
from agent_shield.tool_permission.fileguard import path_extract as paths
from agent_shield.tool_permission.fileguard.file_guard import (
    FileGuardChecker,
    normalize_path_guard_config,
)


def _expected_extract_path(name: str, tmp_path: Path) -> Path:
    if paths.is_windows_abs_text(name):
        return paths.resolve_extract_path(paths.Path(name))
    path = paths.Path(name)
    if not path.is_absolute():
        path = tmp_path / name
    return paths.resolve_extract_path(path)


def _workspace_checker(workspace: Path) -> FileGuardChecker:
    perms = {
        "file_guard": {
            "enabled": True,
            "defaults": {"read": "ask", "write": "ask", "exec": "ask"},
            "workspace": {
                "path": str(workspace),
                "read": "allow",
                "write": "allow",
                "exec": "ask",
            },
        }
    }
    return FileGuardChecker(
        normalize_path_guard_config(perms, workspace_root=workspace)
    )


def _outside_target(tmp_path: Path) -> tuple[Path, Path]:
    workspace = tmp_path / "work"
    outside_dir = tmp_path / "outside"
    workspace.mkdir(exist_ok=True)
    outside_dir.mkdir(exist_ok=True)
    return workspace, outside_dir / "b.txt"


@pytest.mark.parametrize("command_template", [
    "Invoke-WebRequest -Uri http://x -OutFile {target}",
    "iwr http://x -OutFile {target}",
    "iwr http://x -OutFile:{target}",
    "Invoke-RestMethod -Uri http://x -OutFile {target}",
    "irm http://x -OutFile {target}",
    "curl.exe -o {target} http://x",
    "curl -o {target} http://x",
    "curl -sLo {target} http://x",
    "curl --output={target} http://x",
    "curl http://x -OutFile {target}",
    "wget -O {target} http://x",
    "wget -qO {target} http://x",
    "wget --output-document={target} http://x",
    "wget http://x -OutFile {target}",
    "Start-BitsTransfer -Source http://x -Destination {target}",
    "Start-BitsTransfer -Asynchronous -Source http://x -Destination {target}",
    "Start-Process -FilePath cmd.exe -RedirectStandardOutput {target}",
    "Start-Process -FilePath cmd.exe -RedirectStandardError {target}",
    "saps cmd.exe -RedirectStandardOutput {target}",
    "certutil -urlcache -f http://x {target}",
    "certutil.exe -urlcache -split -f http://x {target}",
    "bitsadmin /transfer job1 /priority high http://x {target}",
    'powershell -Command "Invoke-WebRequest -Uri http://x -OutFile {target}"',
    'powershell -NoProfile -ExecutionPolicy Bypass -Command "iwr http://x -OutFile {target}"',
])
def test_download_and_redirect_outside_workspace_triggers_ask(tmp_path, command_template):
    workspace, outside = _outside_target(tmp_path)
    checker = _workspace_checker(workspace)
    command = command_template.format(target=str(outside))
    result = checker.evaluate("powershell", {"command": command})
    assert result is not None, f"bypassed FileGuard: {command}"
    assert result.permission is L.ASK
    assert result.matched_rule == "file_guard:defaults"


@pytest.mark.parametrize("command_template", [
    "Invoke-WebRequest -Uri http://x -OutFile {target}",
    "curl -o {target} http://x",
    "wget -O {target} http://x",
    "Start-BitsTransfer -Source http://x -Destination {target}",
    "Start-Process -FilePath cmd.exe -RedirectStandardOutput {target}",
])
def test_download_inside_workspace_is_allowed(tmp_path, command_template):
    workspace, _ = _outside_target(tmp_path)
    inside = workspace / "ok.txt"
    checker = _workspace_checker(workspace)
    command = command_template.format(target=str(inside))
    # Access is extracted and explicitly allowed (no restriction returned).
    assert (paths.resolve_extract_path(inside), "write") in paths.extract_shell_path_accesses(
        command, workspace, shell_type="powershell",
    )
    assert checker.evaluate("powershell", {"command": command}) is None


def test_download_to_explicitly_denied_workspace_path_is_denied(tmp_path):
    workspace, _ = _outside_target(tmp_path)
    secret = workspace / "secret.txt"
    perms = {
        "file_guard": {
            "enabled": True,
            "defaults": {"read": "ask", "write": "ask", "exec": "ask"},
            "workspace": {
                "path": str(workspace),
                "read": "allow",
                "write": "allow",
                "exec": "ask",
            },
            "paths": [{"path": str(secret), "write": "deny"}],
        }
    }
    checker = FileGuardChecker(
        normalize_path_guard_config(perms, workspace_root=workspace)
    )
    result = checker.evaluate(
        "powershell",
        {"command": f"Invoke-WebRequest -Uri http://x -OutFile {secret}"},
    )
    assert result is not None
    assert result.permission is L.DENY


@pytest.mark.parametrize("command,shell_type,expected", [
    (
        "curl -s -o ./out.txt file:///etc/passwd",
        "bash",
        {("out.txt", "write"), ("/etc/passwd", "read")},
    ),
    (
        r'curl.exe -s -o "C:\outside\b.txt" file:///C:/Windows/win.ini',
        "powershell",
        {(r"C:\outside\b.txt", "write"), ("C:/Windows/win.ini", "read")},
    ),
    (
        "Invoke-WebRequest -Uri http://x -InFile ./secret.json -OutFile ./resp.json",
        "powershell",
        {("secret.json", "read"), ("resp.json", "write")},
    ),
    (
        "curl -T ./upload.txt http://x",
        "bash",
        {("upload.txt", "read")},
    ),
    (
        "curl -d @./body.json http://x",
        "bash",
        {("body.json", "read")},
    ),
    (
        "curl -sLO http://example.com/payload.sh",
        "bash",
        {("payload.sh", "write")},
    ),
    (
        "curl --output-dir ./dl -o saved.bin http://example.com/a.bin",
        "bash",
        {("dl/saved.bin", "write")},
    ),
    (
        "wget -P ./dl http://example.com/a.bin",
        "bash",
        {("dl/a.bin", "write")},
    ),
    (
        "Start-Process -FilePath ./run.sh -RedirectStandardInput ./in.txt -RedirectStandardOutput ./out.txt",
        "powershell",
        {("run.sh", "exec"), ("in.txt", "read"), ("out.txt", "write")},
    ),
    (
        "certutil -decode ./encoded.txt ./decoded.bin",
        "cmd",
        {("encoded.txt", "read"), ("decoded.bin", "write")},
    ),
])
def test_download_extracts_exact_axes(tmp_path, command, shell_type, expected):
    accesses = paths.extract_shell_path_accesses(command, tmp_path, shell_type=shell_type)
    resolved = {(_expected_extract_path(name, tmp_path), action) for name, action in expected}
    assert set(accesses) == resolved


@pytest.mark.parametrize("command,shell_type", [
    ("curl http://example.com", "bash"),
    ("curl -s http://example.com | wc -l", "bash"),
    ("curl -o - http://example.com", "bash"),
    ("wget -O - http://example.com", "bash"),
    ("wget -qO- http://example.com", "bash"),
    ("wget --spider http://example.com", "bash"),
    ("Invoke-WebRequest -Uri http://example.com", "powershell"),
    ("Start-Process -FilePath cmd.exe", "powershell"),
    ("certutil -urlcache -f http://example.com", "cmd"),
])
def test_stdout_and_url_only_commands_do_not_invent_file_accesses(tmp_path, command, shell_type):
    assert paths.extract_shell_path_accesses(command, tmp_path, shell_type=shell_type) == []


@pytest.mark.parametrize("command,shell_type", [
    ("curl -o C://outside/b.txt http://x", "powershell"),
    ("iwr http://x -OutFile C://outside/b.txt", "powershell"),
    ("wget -O C://outside/b.txt http://x", "powershell"),
])
def test_windows_double_slash_drive_path_not_treated_as_remote_url(tmp_path, command, shell_type):
    accesses = paths.extract_shell_path_accesses(command, tmp_path, shell_type=shell_type)
    assert (_expected_extract_path("C://outside/b.txt", tmp_path), "write") in accesses


@pytest.mark.parametrize("command,shell_type,expected_path", [
    (r"Start-Process C:\outside\evil.exe", "powershell", r"C:\outside\evil.exe"),
    (r"saps C:\outside\evil.exe", "powershell", r"C:\outside\evil.exe"),
    (r'start "" "C:\outside\evil.bat"', "cmd", r"C:\outside\evil.bat"),
    (r'start "My Title" C:\outside\evil.bat', "cmd", r"C:\outside\evil.bat"),
    (r"Start-Process -WorkingDirectory C:\work C:\outside\evil.exe", "powershell", r"C:\outside\evil.exe"),
])
def test_start_process_positional_filepath_extracts_exec(tmp_path, command, shell_type, expected_path):
    accesses = paths.extract_shell_path_accesses(command, tmp_path, shell_type=shell_type)
    assert (_expected_extract_path(expected_path, tmp_path), "exec") in accesses


def test_ps_launcher_regex_avoids_catastrophic_backtracking():
    import time

    from agent_shield.tool_permission.toolguard.command_canonicalize import (
        canonicalize_shell_command_for_permission,
    )

    adversarial = "powershell " + " ".join(["-WindowStyle"] * 60)
    start = time.monotonic()
    result = canonicalize_shell_command_for_permission(adversarial)
    elapsed = time.monotonic() - start
    assert result == adversarial
    assert elapsed < 0.2


def test_curl_remote_name_preserves_percent_encoded_literal_filename(tmp_path):
    """curl -O writes the raw URL tail without percent-decoding or re-tokenizing."""
    accesses = paths.extract_shell_path_accesses(
        "curl -O https://example.com/files/report%20v1.txt",
        tmp_path,
        shell_type="bash",
    )
    assert accesses == [((tmp_path / "report%20v1.txt").resolve(), "write")]


@pytest.mark.parametrize("command", [
    "curl --data-raw @/etc/passwd https://example.com/api",
    "curl --data-raw=@secret.json https://example.com/api",
    "curl -X POST --data-raw '@literal_body' https://example.com/api",
])
def test_curl_data_raw_literal_at_body_does_not_register_file_read(tmp_path, command):
    """curl --data-raw sends literal content; leading '@' must not register a local read."""
    accesses = paths.extract_shell_path_accesses(command, tmp_path, shell_type="bash")
    assert accesses == []


def test_curl_remote_name_preserves_windows_drive_output_dir_on_posix(monkeypatch):
    """On non-Windows hosts, --output-dir C:/downloads -O must not prepend host cwd."""
    if paths.os.name == "nt":
        from pathlib import PurePosixPath
        from types import SimpleNamespace

        # Keep the host's os.name intact: pathlib cannot create PosixPath on Windows.
        class PosixTestPath(PurePosixPath):
            def resolve(self):
                return PosixTestPath("/cwd") / self

        monkeypatch.setattr(paths, "os", SimpleNamespace(name="posix"))
        monkeypatch.setattr(paths, "Path", PosixTestPath)

    accesses = paths.extract_shell_path_accesses(
        "curl.exe --output-dir C:/downloads -O https://example.com/report%20v1.txt",
        "/workspace",
        shell_type="powershell",
    )
    assert len(accesses) == 1
    out_path, action = accesses[0]
    assert action == "write"
    assert out_path.as_posix() == "C:/downloads/report%20v1.txt"

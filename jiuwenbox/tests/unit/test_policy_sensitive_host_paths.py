# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Security tests for sensitive host paths in policy validation and Windows ACL roots."""

from __future__ import annotations

import ast
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from jiuwenbox.models.policy import SecurityPolicy
from jiuwenbox.server.policy_engine import PolicyEngine, PolicyValidationError
from jiuwenbox.server.runtime.windows import runtime as windows_runtime
from jiuwenbox.server.runtime.windows.runtime import _bounded_acl_roots

_POSIX_SENSITIVE_PATHS = [
    "/",
    "/etc",
    "/etc/shadow",
    "/proc/1/environ",
    "/sys/kernel",
    "/root/.ssh",
    "/var/run/docker.sock",
]
_WINDOWS_SENSITIVE_PATHS = [r"C:\\", r"C:\Windows\System32", r"C:\ProgramData", r"C:\Users"]


def _engine(tmp_path) -> PolicyEngine:
    return PolicyEngine(policies_dir=tmp_path)


def _policy(**filesystem_policy: object) -> SecurityPolicy:
    return SecurityPolicy.model_validate(
        {"name": "sensitive-host-paths", "filesystem_policy": filesystem_policy}
    )


@pytest.mark.parametrize(
    "host_path",
    [
        "/",
        "/etc",
        "/etc/shadow",
        "//etc/shadow",
        "/proc/1/environ",
        "/sys/kernel",
        "/dev/sda",
        "/root/.ssh",
        "/var/run/docker.sock",
        "/opt/project/../../etc/passwd",
        r"C:\\",
        r"C:\Windows\System32",
        r"C:\ProgramData",
        r"C:\Users",
    ],
)
def test_is_sensitive_host_path_blocks_dangerous_roots(host_path: str) -> None:
    assert PolicyEngine.is_sensitive_host_path(host_path) is True


@pytest.mark.parametrize(
    "safe_path",
    [
        "/opt/project",
        "/host/project",
        "/tmp/sandbox-data",
        r"C:\Users\project",
        r"D:\work\repo",
    ],
)
def test_is_sensitive_host_path_allows_project_paths(safe_path: str) -> None:
    assert PolicyEngine.is_sensitive_host_path(safe_path) is False


@pytest.mark.parametrize(
    "host_path",
    _WINDOWS_SENSITIVE_PATHS if os.name == "nt" else _POSIX_SENSITIVE_PATHS,
)
def test_bind_mount_rejects_sensitive_host_paths(tmp_path, host_path: str) -> None:
    sandbox_target = r"C:\sandbox\mnt" if os.name == "nt" else "/sandbox/mnt"
    policy = _policy(
        bind_mounts=[{
            "host_path": host_path,
            "sandbox_path": sandbox_target,
            "mode": "rw",
        }]
    )
    with pytest.raises(PolicyValidationError, match="sensitive system path"):
        _engine(tmp_path).validate_policy(policy)


@pytest.mark.parametrize(
    "rw_path",
    [r"C:\Windows", r"C:\\"] if os.name == "nt" else ["/", "/etc", "/root"],
)
def test_read_write_rejects_sensitive_host_paths(tmp_path, rw_path: str) -> None:
    policy = _policy(read_write=[rw_path])
    with pytest.raises(PolicyValidationError, match="sensitive system path"):
        _engine(tmp_path).validate_policy(policy)


def test_windows_bounded_acl_roots_rejects_sensitive_host_paths() -> None:
    workspace = r"C:\Users\alice\.jiuwenbox\workspace\sbx1"
    with pytest.raises(ValueError, match="sensitive host path"):
        _bounded_acl_roots(workspace, [r"C:\Windows\System32"], [])
    with pytest.raises(ValueError, match="sensitive host path"):
        _bounded_acl_roots(workspace, [], [SimpleNamespace(sandbox_path=r"C:\\")])
    roots = _bounded_acl_roots(workspace, [r"C:\Users\project"], [])
    assert roots == [workspace, r"C:\Users\project"]


def test_windows_runtime_does_not_import_policy_engine() -> None:
    source = Path(windows_runtime.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            assert "policy_engine" not in node.module
        elif isinstance(node, ast.Import):
            for alias in node.names:
                assert "policy_engine" not in alias.name


def test_distinct_host_and_sandbox_paths_align_policy_and_acl_roots(tmp_path) -> None:
    workspace = r"C:\Users\alice\.jiuwenbox\workspace\sbx1"
    engine = _engine(tmp_path)

    # 1. Both Windows paths are safe and distinct: policy passes and ACL targets sandbox_path.
    safe_policy = _policy(
        bind_mounts=[{
            "host_path": r"D:\work\source",
            "sandbox_path": r"D:\sandbox\target",
            "mode": "rw",
        }]
    )
    engine.validate_policy(safe_policy)
    assert _bounded_acl_roots(workspace, [], safe_policy.filesystem_policy.bind_mounts) == [
        workspace,
        r"D:\sandbox\target",
    ]

    # 2. Safe host_path but sensitive Windows sandbox_path: both policy & ACL root check reject.
    bad_target_policy = _policy(
        bind_mounts=[{
            "host_path": r"D:\work\source",
            "sandbox_path": r"C:\Windows\System32",
            "mode": "rw",
        }]
    )
    with pytest.raises(PolicyValidationError, match="sensitive system path"):
        engine.validate_policy(bad_target_policy)
    with pytest.raises(ValueError, match="sensitive host path"):
        _bounded_acl_roots(workspace, [], bad_target_policy.filesystem_policy.bind_mounts)

    # 3. Sensitive host_path with safe sandbox_path: both policy & ACL root check reject.
    bad_source_policy = _policy(
        bind_mounts=[{
            "host_path": r"C:\Windows\System32",
            "sandbox_path": r"D:\sandbox\target",
            "mode": "rw",
        }]
    )
    with pytest.raises(PolicyValidationError, match="sensitive system path"):
        engine.validate_policy(bad_source_policy)
    with pytest.raises(ValueError, match="sensitive mount host_path"):
        _bounded_acl_roots(workspace, [], bad_source_policy.filesystem_policy.bind_mounts)

    # 4. Safe host_path mounted to a POSIX virtual sandbox_path: policy passes and Windows ACL
    #    root computation does not falsely reject the POSIX virtual target.
    posix_virtual_policy = _policy(
        bind_mounts=[{
            "host_path": r"D:\work\source" if os.name == "nt" else "/opt/project",
            "sandbox_path": "/etc/app.conf",
            "mode": "ro",
        }]
    )
    engine.validate_policy(posix_virtual_policy)
    assert _bounded_acl_roots(
        workspace, [], posix_virtual_policy.filesystem_policy.bind_mounts
    ) == [workspace]


@pytest.mark.skipif(os.name == "nt", reason="POSIX standard mount")
@pytest.mark.parametrize("mode", ["ro", "rw"])
def test_standard_dns_mount_is_only_allowed_read_only(tmp_path, mode):
    policy = _policy(bind_mounts=[{
        "host_path": "/etc/resolv.conf",
        "sandbox_path": "/etc/resolv.conf",
        "mode": mode,
    }])
    engine = _engine(tmp_path)
    if mode == "ro":
        engine.validate_policy(policy)
    else:
        with pytest.raises(PolicyValidationError, match="sensitive system path"):
            engine.validate_policy(policy)

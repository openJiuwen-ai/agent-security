# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Security tests blocking sensitive host system paths in bind_mounts, read_write, and Windows ACL roots."""

from __future__ import annotations

import os
from types import SimpleNamespace

import pytest

from jiuwenbox.models.policy import SecurityPolicy
from jiuwenbox.server.policy_engine import PolicyEngine, PolicyValidationError
from jiuwenbox.server.runtime.windows.runtime import _bounded_acl_roots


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
    [r"C:\\", r"C:\Windows\System32", r"C:\ProgramData", r"C:\Users"]
    if os.name == "nt"
    else ["/", "/etc", "/etc/shadow", "/proc/1/environ", "/sys/kernel", "/root/.ssh", "/var/run/docker.sock"],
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
    with pytest.raises(ValueError, match="sensitive host path"):
        _bounded_acl_roots(
            r"C:\Users\alice\.jiuwenbox\workspace\sbx1",
            [r"C:\Windows\System32"],
            [],
        )
    with pytest.raises(ValueError, match="sensitive host path"):
        _bounded_acl_roots(
            r"C:\Users\alice\.jiuwenbox\workspace\sbx1",
            [],
            [SimpleNamespace(sandbox_path=r"C:\\")],
        )
    roots = _bounded_acl_roots(
        r"C:\Users\alice\.jiuwenbox\workspace\sbx1",
        [r"C:\Users\project"],
        [],
    )
    assert roots == [r"C:\Users\alice\.jiuwenbox\workspace\sbx1", r"C:\Users\project"]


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

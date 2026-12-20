# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Policy path checks accept both POSIX and Windows absolute paths."""

from __future__ import annotations

import os

import pytest

from jiuwenbox.models.policy import SecurityPolicy
from jiuwenbox.server.policy_engine import PolicyEngine, PolicyValidationError
from jiuwenbox.server.workspace import SANDBOX_WORKSPACE


def _engine(tmp_path) -> PolicyEngine:
    return PolicyEngine(policies_dir=tmp_path)


def _policy(**filesystem_policy: object) -> SecurityPolicy:
    return SecurityPolicy.model_validate(
        {"name": "paths", "filesystem_policy": filesystem_policy}
    )


class TestAbsoluteSandboxPaths:
    @staticmethod
    def test_posix_absolute_read_write_passes(tmp_path):
        policy = _policy(read_write=["/opt/project"])
        assert policy.filesystem_policy.read_write == ["/opt/project"]
        _engine(tmp_path).validate_policy(policy)

    @staticmethod
    def test_windows_drive_paths_pass(tmp_path):
        engine = _engine(tmp_path)
        for path in (r"C:\Users\project", "C:/Users/project", "D:/work/repo"):
            policy = _policy(read_write=[path])
            engine.validate_policy(policy)

    @staticmethod
    def test_unc_path_passes(tmp_path):
        policy = _policy(read_write=[r"\\server\share\project"])
        _engine(tmp_path).validate_policy(policy)

    @staticmethod
    def test_relative_path_still_rejected(tmp_path):
        policy = _policy(read_write=["project/files"])
        with pytest.raises(PolicyValidationError, match="absolute sandbox paths"):
            _engine(tmp_path).validate_policy(policy)

    @staticmethod
    def test_bind_mount_accepts_windows_and_posix(tmp_path):
        engine = _engine(tmp_path)
        windows = _policy(
            bind_mounts=[{
                "host_path": r"C:\Users\project",
                "sandbox_path": r"C:\Users\project",
                "mode": "rw",
            }]
        )
        posix = _policy(
            bind_mounts=[{
                "host_path": "/host/project",
                "sandbox_path": "/sandbox/project",
                "mode": "rw",
            }]
        )
        engine.validate_policy(windows)
        engine.validate_policy(posix)

    @staticmethod
    def test_relative_bind_mount_rejected(tmp_path):
        policy = _policy(
            bind_mounts=[{
                "host_path": "relative/host",
                "sandbox_path": "/sandbox/project",
                "mode": "rw",
            }]
        )
        with pytest.raises(PolicyValidationError, match="absolute paths"):
            _engine(tmp_path).validate_policy(policy)

    @staticmethod
    def test_windows_workspace_path_stays_reserved(tmp_path):
        reserved = str(SANDBOX_WORKSPACE / "sbx")
        policy = _policy(read_write=[reserved])
        with pytest.raises(PolicyValidationError, match="server-managed backing storage"):
            _engine(tmp_path).validate_policy(policy)
        if os.name == "nt":
            alias = reserved.swapcase().replace("\\", "/")
            with pytest.raises(PolicyValidationError, match="server-managed backing storage"):
                _engine(tmp_path).validate_policy(_policy(read_write=[alias]))

    @staticmethod
    def test_posix_reserved_launcher_path_stays_rejected(tmp_path):
        policy = _policy(read_write=["/jiuwenbox/bin"])
        with pytest.raises(PolicyValidationError, match="reserved by"):
            _engine(tmp_path).validate_policy(policy)

    @staticmethod
    @pytest.mark.parametrize("alias", [
        "//jiuwenbox",
        "///jiuwenbox",
        "/tmp/../jiuwenbox",
        "/tmp/../jiuwenbox/bin",
    ])
    def test_posix_reserved_launcher_path_aliases_rejected(tmp_path, alias):
        policy = _policy(read_write=[alias])
        with pytest.raises(PolicyValidationError, match="reserved by"):
            _engine(tmp_path).validate_policy(policy)

    @staticmethod
    def test_posix_workspace_path_alias_rejected(tmp_path):
        reserved = str(SANDBOX_WORKSPACE / "sbx")
        alias = reserved.replace("/", "//", 1)
        with pytest.raises(PolicyValidationError, match="server-managed backing storage"):
            _engine(tmp_path).validate_policy(_policy(read_write=[alias]))
        bind_alias = _policy(bind_mounts=[{
            "host_path": alias,
            "sandbox_path": "/mnt/workspace",
            "mode": "ro",
        }])
        with pytest.raises(PolicyValidationError, match="server-managed backing storage"):
            _engine(tmp_path).validate_policy(bind_alias)

    @staticmethod
    def test_bind_root_entries_paths_are_validated(tmp_path):
        engine = _engine(tmp_path)
        relative = _policy(bind_root_entries=[{
            "host_root": "relative/host",
            "sandbox_path": "/bulk",
            "mode": "ro",
        }])
        with pytest.raises(PolicyValidationError, match="absolute paths"):
            engine.validate_policy(relative)

        reserved = _policy(bind_root_entries=[{
            "host_root": "/tmp",
            "sandbox_path": "//jiuwenbox",
            "mode": "rw",
        }])
        with pytest.raises(PolicyValidationError, match="reserved by"):
            engine.validate_policy(reserved)

        workspace_alias = str(SANDBOX_WORKSPACE / "sbx").replace("/", "//", 1)
        workspace = _policy(bind_root_entries=[{
            "host_root": workspace_alias,
            "sandbox_path": "/bulk",
            "mode": "ro",
        }])
        with pytest.raises(PolicyValidationError, match="server-managed backing storage"):
            engine.validate_policy(workspace)

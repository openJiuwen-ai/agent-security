# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Regression coverage for jiuwenbox default listen/auth and bind-mount policy."""

import pytest

from jiuwenbox.models.policy import SecurityPolicy
from jiuwenbox.server import launcher
from jiuwenbox.server.auth import require_service_token
from jiuwenbox.server.policy_engine import PolicyEngine, PolicyValidationError


def test_default_listen_is_loopback_only():
    assert launcher.DEFAULT_LISTEN == "http://127.0.0.1:8321"


def test_tcp_listener_requires_token_while_uds_may_omit_it(monkeypatch):
    monkeypatch.delenv("JIUWENBOX_API_TOKEN", raising=False)
    with pytest.raises(ValueError, match="requires JIUWENBOX_API_TOKEN"):
        require_service_token(None, "http://127.0.0.1:8321")
    with pytest.raises(ValueError, match="requires JIUWENBOX_API_TOKEN"):
        require_service_token(None, "http://0.0.0.0:8321")
    require_service_token(None, "unix:///tmp/jiuwenbox.sock")
    require_service_token("secret", "http://0.0.0.0:8321")


def test_launcher_rejects_tcp_listen_without_token(monkeypatch):
    monkeypatch.delenv("JIUWENBOX_API_TOKEN", raising=False)
    assert launcher.main(["--listen", "http://0.0.0.0:8321"]) == 2


def _policy_with_bind(host_path: str) -> SecurityPolicy:
    return SecurityPolicy.model_validate(
        {
            "name": "bind-check",
            "filesystem_policy": {
                "bind_mounts": [
                    {"host_path": host_path, "sandbox_path": "/mnt/data", "mode": "ro"}
                ]
            },
        }
    )


@pytest.mark.parametrize(
    "host_path",
    [
        "/",
        "/etc",
        "/etc/shadow",
        "/etc/ssh",
        "/root",
        "/root/.ssh",
        "/home",
        "/home/alice",
        "/proc/self",
        "/sys/kernel",
        "/run/docker.sock",
        "/var/run/docker.sock",
        "C:/Windows/System32/config/SAM",
    ],
)
def test_sensitive_bind_mount_host_paths_are_rejected(tmp_path, host_path):
    engine = PolicyEngine(tmp_path / "policies")
    with pytest.raises(PolicyValidationError, match="host_path"):
        engine.validate_policy(_policy_with_bind(host_path))


@pytest.mark.parametrize(
    "host_path",
    ["/tmp", "/app", "/usr", "/bin", "/etc/resolv.conf", "/etc/hosts", "/etc/ssl/certs", "/etc/pki"],
)
def test_safe_system_bind_mount_host_paths_remain_allowed(tmp_path, host_path):
    engine = PolicyEngine(tmp_path / "policies")
    engine.validate_policy(_policy_with_bind(host_path))

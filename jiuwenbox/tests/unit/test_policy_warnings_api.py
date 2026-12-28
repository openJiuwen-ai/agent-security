# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Policy API exposes validation warnings without changing policy CRUD payloads."""

from __future__ import annotations

import ipaddress
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI
from jiuwenbox.models.policy import SecurityPolicy
from jiuwenbox.models.sandbox import validate_custom_sandbox_id
from jiuwenbox.server.runtime.errors import InvalidSandboxIdError
from jiuwenbox.server.policy_engine import PolicyEngine
from jiuwenbox.server.routes import policy as policy_routes


def _cidr(*octets: int, prefix: int) -> str:
    return f"{ipaddress.IPv4Address(bytes(octets))}/{prefix}"


def _deny_empty_policy(name: str = "deny-empty") -> SecurityPolicy:
    return SecurityPolicy.model_validate({
        "name": name,
        "network": {
            "mode": "isolated",
            "egress": {"default": "deny"},
            "ingress": {"default": "deny"},
        },
    })


def _safe_policy(name: str = "safe") -> SecurityPolicy:
    return SecurityPolicy.model_validate({
        "name": name,
        "network": {
            "mode": "isolated",
            "egress": {
                "default": "deny",
                "allowed_ips": [_cidr(203, 0, 113, 10, prefix=32)],
                "allowed_ports": [443],
            },
            "ingress": {
                "default": "deny",
                "allowed_ips": [_cidr(127, 0, 0, 1, prefix=32)],
            },
        },
    })


@pytest.mark.asyncio
async def test_policy_warnings_endpoints(monkeypatch):
    policies = {"sb-deny": _deny_empty_policy(), "sb-safe": _safe_policy()}

    async def get_policy(sandbox_id: str):
        return policies.get(sandbox_id)

    mgr = SimpleNamespace(
        policy=_deny_empty_policy("default-deny"),
        policy_engine=PolicyEngine(),
        get_policy=get_policy,
    )
    monkeypatch.setattr(policy_routes, "_mgr", lambda: mgr)
    app = FastAPI()
    app.include_router(policy_routes.router, prefix="/api/v1")
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        default = await client.get("/api/v1/policies/warnings")
        assert default.status_code == 200
        assert default.json()["name"] == "default-deny"
        assert len(default.json()["warnings"]) == 2

        sandbox = await client.get("/api/v1/policies/sb-deny/warnings")
        assert sandbox.status_code == 200
        assert len(sandbox.json()["warnings"]) == 2

        safe = await client.get("/api/v1/policies/sb-safe/warnings")
        assert safe.status_code == 200
        assert safe.json() == {"name": "safe", "warnings": []}

        missing = await client.get("/api/v1/policies/missing/warnings")
        assert missing.status_code == 404
        assert "No policy found" in missing.json()["error"]

        # Existing policy GET route still returns the policy document unchanged.
        existing = await client.get("/api/v1/policies/sb-safe")
        assert existing.status_code == 200
        assert existing.json()["name"] == "safe"
        assert "warnings" not in existing.json()


def test_warnings_is_reserved_sandbox_id():
    with pytest.raises(InvalidSandboxIdError, match="reserved"):
        validate_custom_sandbox_id("warnings")
    assert validate_custom_sandbox_id("warnings-sandbox") == "warnings-sandbox"

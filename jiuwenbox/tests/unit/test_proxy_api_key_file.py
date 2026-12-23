# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Proxy route API keys can be loaded from a server-side file without leakage."""

from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi import FastAPI
from jiuwenbox.models.policy import ProxyBasicAuth, ProxyRouteEntry, SecurityPolicy
from jiuwenbox.proxy.inference_privacy_proxy import InferencePrivacyProxyConfig
from jiuwenbox.proxy.inference_privacy_proxy_manager import (
    InferencePrivacyProxyManager,
    ProxyInstance,
    build_proxy_route,
    mask_api_key,
)
from jiuwenbox.server.routes import proxy as proxy_routes

SECRET = "sk-file-SUPERSECRET1234567890"


def _entry(tmp_path, content: str = SECRET + "\n", **overrides):
    key_file = tmp_path / "api_key"
    key_file.write_text(content, encoding="utf-8")
    os.chmod(key_file, 0o600)
    values = {
        "path_prefix": "/openai",
        "target_endpoint": "https://api.openai.com",
        "api_key_file": str(key_file),
    }
    values.update(overrides)
    return ProxyRouteEntry(**values)


def test_api_key_file_is_resolved_and_hidden_from_repr(tmp_path):
    entry = _entry(tmp_path)
    route = build_proxy_route(entry)
    assert route.api_key == SECRET
    assert route.api_key_file == entry.api_key_file
    assert SECRET not in repr(route)
    assert mask_api_key(route.api_key) != SECRET


def test_policy_model_keeps_api_key_file_path(tmp_path):
    entry = _entry(tmp_path)
    policy = SecurityPolicy.model_validate({
        "name": "proxy-file-key",
        "inference_privacy_proxies": {
            "listen_port": 8099,
            "routes": [entry.model_dump()],
        },
    })
    loaded = policy.inference_privacy_proxies.routes[0]
    assert loaded.api_key_file == entry.api_key_file
    assert loaded.api_key == ""


@pytest.mark.parametrize(
    "content,error",
    [
        ("", "empty"),
        ("\n", "empty"),
        (SECRET + "\n" + SECRET, "invalid characters"),
        (SECRET + "\r" + "tail", "invalid characters"),
        (SECRET + "\x00", "invalid characters"),
    ],
)
def test_invalid_api_key_file_content_is_rejected(tmp_path, content, error):
    entry = _entry(tmp_path, content=content)
    with pytest.raises(ValueError, match=error) as excinfo:
        build_proxy_route(entry)
    assert SECRET not in str(excinfo.value)


def test_missing_api_key_file_is_rejected(tmp_path):
    entry = ProxyRouteEntry(
        path_prefix="/openai",
        target_endpoint="https://api.openai.com",
        api_key_file=str(tmp_path / "missing"),
    )
    with pytest.raises(ValueError, match="api_key_file not found"):
        build_proxy_route(entry)


def test_api_key_sources_are_mutually_exclusive(tmp_path):
    entry = _entry(tmp_path, api_key=SECRET)
    with pytest.raises(ValueError, match="api_key and api_key_file"):
        build_proxy_route(entry)

    entry = _entry(
        tmp_path,
        basic_auth=ProxyBasicAuth(username="user", password=os.urandom(8).hex()),
    )
    with pytest.raises(ValueError, match="basic_auth"):
        build_proxy_route(entry)


@pytest.mark.asyncio
async def test_file_key_route_get_response_roundtrips_to_put(tmp_path, monkeypatch):
    entry = _entry(tmp_path)
    route = build_proxy_route(entry)
    manager = InferencePrivacyProxyManager()
    manager.reset()
    config = InferencePrivacyProxyConfig(listen_port=0, routes=[route])
    monkeypatch.setattr(manager, "_proxies", {"default": ProxyInstance(config=config)})

    listed = await manager.list_proxies()
    detail = await manager.get_proxy("openai")
    assert detail is not None
    for payload in (listed[0]["route"], detail["route"]):
        assert payload["api_key"] == ""
        assert payload["api_key_file"] == entry.api_key_file
        assert SECRET not in repr(payload)
        rebuilt = build_proxy_route(ProxyRouteEntry(
            path_prefix=payload["path_prefix"],
            target_endpoint=payload["target_endpoint"],
            api_key=payload["api_key"],
            api_key_file=payload["api_key_file"],
        ))
        assert rebuilt.api_key == SECRET
        assert rebuilt.api_key_file == entry.api_key_file


def test_missing_api_key_file_error_does_not_echo_expanded_env(tmp_path, monkeypatch):
    sensitive_value = f"/tmp/{SECRET}-dir"
    monkeypatch.setenv("JIUWENBOX_TEST_SECRET_DIR", sensitive_value)
    entry = ProxyRouteEntry(
        path_prefix="/openai",
        target_endpoint="https://api.openai.com",
        api_key_file="$JIUWENBOX_TEST_SECRET_DIR/missing.json",
    )
    with pytest.raises(ValueError, match="api_key_file not found") as excinfo:
        build_proxy_route(entry)
    message = str(excinfo.value)
    assert SECRET not in message
    assert sensitive_value not in message


def test_api_key_file_stat_error_does_not_echo_expanded_env(monkeypatch):
    sensitive_value = f"/tmp/{SECRET}-dir"
    monkeypatch.setenv("JIUWENBOX_TEST_SECRET_DIR", sensitive_value)
    original_is_file = Path.is_file

    def deny_stat(self):
        if str(self).startswith(sensitive_value):
            raise PermissionError(13, "Permission denied", str(self))
        return original_is_file(self)

    monkeypatch.setattr(Path, "is_file", deny_stat)
    entry = ProxyRouteEntry(
        path_prefix="/openai",
        target_endpoint="https://api.openai.com",
        api_key_file="$JIUWENBOX_TEST_SECRET_DIR/key.json",
    )
    with pytest.raises(ValueError, match="api_key_file not found") as excinfo:
        build_proxy_route(entry)
    message = str(excinfo.value)
    assert SECRET not in message
    assert sensitive_value not in message


@pytest.mark.asyncio
async def test_proxy_create_and_update_stat_errors_hide_expanded_file_path(monkeypatch):
    sensitive_value = f"/tmp/{SECRET}-dir"
    monkeypatch.setenv("JIUWENBOX_TEST_SECRET_DIR", sensitive_value)
    original_is_file = Path.is_file

    def deny_stat(self):
        if str(self).startswith(sensitive_value):
            raise PermissionError(13, "Permission denied", str(self))
        return original_is_file(self)

    monkeypatch.setattr(Path, "is_file", deny_stat)
    fake_mgr = SimpleNamespace(
        service_started=AsyncMock(return_value=True),
        get_proxy=AsyncMock(return_value=None),
    )
    monkeypatch.setattr(proxy_routes, "_mgr", lambda: fake_mgr)
    app = FastAPI()
    app.include_router(proxy_routes.router, prefix="/api/v1")
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        payload = {
            "path_prefix": "/openai",
            "target_endpoint": "https://api.openai.com",
            "api_key_file": "$JIUWENBOX_TEST_SECRET_DIR/key.json",
        }
        created = await client.post("/api/v1/proxies", json=payload)
        assert created.status_code == 400
        assert "api_key_file not found" in created.json()["detail"]
        assert SECRET not in created.text
        assert sensitive_value not in created.text

        fake_mgr.get_proxy = AsyncMock(return_value={"listen_port": 0, "listen_host": "127.0.0.1"})
        updated = await client.put("/api/v1/proxies/openai", json=payload)
        assert updated.status_code == 400
        assert "api_key_file not found" in updated.json()["detail"]
        assert SECRET not in updated.text
        assert sensitive_value not in updated.text


def test_non_utf8_api_key_file_is_rejected(tmp_path):
    invalid_file = tmp_path / "invalid-key"
    invalid_file.write_bytes(b"\xff\xfe" + SECRET.encode("utf-8"))
    entry = ProxyRouteEntry(
        path_prefix="/openai",
        target_endpoint="https://api.openai.com",
        api_key_file=str(invalid_file),
    )
    with pytest.raises(ValueError, match="api_key_file is not valid UTF-8") as excinfo:
        build_proxy_route(entry)
    message = str(excinfo.value)
    assert SECRET not in message
    assert str(invalid_file) not in message


@pytest.mark.asyncio
async def test_proxy_create_and_update_decode_errors_are_generic(tmp_path, monkeypatch):
    sensitive_value = str(tmp_path / SECRET)
    key_dir = Path(sensitive_value)
    key_dir.mkdir()
    (key_dir / "key.json").write_bytes(b"\xff\xfe" + SECRET.encode("utf-8"))
    monkeypatch.setenv("JIUWENBOX_TEST_SECRET_DIR", sensitive_value)
    fake_mgr = SimpleNamespace(
        service_started=AsyncMock(return_value=True),
        get_proxy=AsyncMock(return_value=None),
    )
    monkeypatch.setattr(proxy_routes, "_mgr", lambda: fake_mgr)
    app = FastAPI()
    app.include_router(proxy_routes.router, prefix="/api/v1")
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        payload = {
            "path_prefix": "/openai",
            "target_endpoint": "https://api.openai.com",
            "api_key_file": "$JIUWENBOX_TEST_SECRET_DIR/key.json",
        }
        created = await client.post("/api/v1/proxies", json=payload)
        assert created.status_code == 400
        assert created.json()["detail"] == "api_key_file is not valid UTF-8"
        assert sensitive_value not in created.text
        assert SECRET not in created.text

        fake_mgr.get_proxy = AsyncMock(return_value={"listen_port": 0, "listen_host": "127.0.0.1"})
        updated = await client.put("/api/v1/proxies/openai", json=payload)
        assert updated.status_code == 400
        assert updated.json()["detail"] == "api_key_file is not valid UTF-8"
        assert sensitive_value not in updated.text
        assert SECRET not in updated.text


@pytest.mark.asyncio
async def test_proxy_create_and_update_errors_hide_expanded_file_path(monkeypatch):
    sensitive_value = f"/tmp/{SECRET}-dir"
    monkeypatch.setenv("JIUWENBOX_TEST_SECRET_DIR", sensitive_value)
    fake_mgr = SimpleNamespace(
        service_started=AsyncMock(return_value=True),
        get_proxy=AsyncMock(return_value=None),
    )
    monkeypatch.setattr(proxy_routes, "_mgr", lambda: fake_mgr)
    app = FastAPI()
    app.include_router(proxy_routes.router, prefix="/api/v1")
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        payload = {
            "path_prefix": "/openai",
            "target_endpoint": "https://api.openai.com",
            "api_key_file": "$JIUWENBOX_TEST_SECRET_DIR/missing.json",
        }
        created = await client.post("/api/v1/proxies", json=payload)
        assert created.status_code == 400
        assert "api_key_file not found" in created.json()["detail"]
        assert SECRET not in created.text
        assert sensitive_value not in created.text

        fake_mgr.get_proxy = AsyncMock(return_value={"listen_port": 0, "listen_host": "127.0.0.1"})
        updated = await client.put("/api/v1/proxies/openai", json=payload)
        assert updated.status_code == 400
        assert "api_key_file not found" in updated.json()["detail"]
        assert SECRET not in updated.text
        assert sensitive_value not in updated.text

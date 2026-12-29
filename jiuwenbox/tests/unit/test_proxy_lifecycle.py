# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Regression tests for live route updates and proxy shutdown."""

import asyncio
import socket

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI

from jiuwenbox.models.policy import InferencePrivacyProxyPolicy
from jiuwenbox.proxy import inference_privacy_proxy
from jiuwenbox.proxy.inference_privacy_proxy import InferencePrivacyProxyConfig, ProxyRoute
from jiuwenbox.proxy.inference_privacy_proxy_manager import InferencePrivacyProxyManager
from jiuwenbox.server.routes import proxy as routes

_HOST = "127.0.0.1"


def _port():
    with socket.socket() as sock:
        sock.bind((_HOST, 0))
        return sock.getsockname()[1]


def _config(target, *names, key="initial"):
    return InferencePrivacyProxyConfig(
        listen_port=_port(),
        routes=[
            ProxyRoute(path_prefix=f"/{name}", target_endpoint=target, api_key=key)
            for name in names
        ],
    )


@pytest_asyncio.fixture
async def live_routes():
    async def echo(reader, writer):
        try:
            while data := await reader.read(8192):
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()

    async with await asyncio.start_server(echo, _HOST, 0) as upstream:
        target = f"http://{_HOST}:{upstream.sockets[0].getsockname()[1]}"
        manager = InferencePrivacyProxyManager()
        config = _config(target, "a", "a-v2", "idle")
        await manager.create_proxy("default", config)
        try:
            await manager.start_proxy("a")
            await manager.start_proxy("a-v2")
            yield manager, config.listen_port, target
        finally:
            instance = manager.get_global_instance()
            if instance.proxy:
                await instance.proxy.stop()


async def _open(port, name, key="initial"):
    reader, writer = await asyncio.open_connection(_HOST, port)
    writer.write(f"GET /{name}/chat HTTP/1.1\r\nAuthorization: Bearer dummy\r\n\r\n".encode())
    await writer.drain()
    response = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 2)
    assert f"Authorization: Bearer {key}\r\n".encode() in response
    return reader, writer


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["update", "delete", "stop", "reset", "disable"])
async def test_only_changed_route_loses_its_tunnel(live_routes, action):
    manager, port, target = live_routes
    proxy = manager.get_global_instance().proxy
    reader, writer = await _open(port, "a")
    other, sibling = await _open(port, "a-v2")
    try:
        if action == "update":
            await manager.update_proxy("a", _config(target, "unused", key="rotated"))
            _, new_writer = await _open(port, "a", "rotated")
            new_writer.close()
        elif action == "delete":
            await manager.delete_proxy("a")
        elif action == "stop":
            await manager.stop_proxy("a")
        else:
            proxy._ssl_contexts.update({"/a": object(), "/a-v2": object()})
            if action == "disable":
                proxy.disable_route("/a/")
            else:
                proxy.reset_route("/a/")
            assert proxy.is_route_enabled("/a") == (action == "reset")
            assert set(proxy._ssl_contexts) == {"/a-v2"}
        assert await asyncio.wait_for(reader.read(), 2) == b""
        assert manager.get_global_instance().proxy is proxy
        sibling.write(b"still live")
        await sibling.drain()
        assert await asyncio.wait_for(other.readexactly(10), 2) == b"still live"
    finally:
        writer.close()
        sibling.close()


@pytest.mark.asyncio
async def test_update_disabled_route_keeps_listener_and_drops_tls_cache(live_routes):
    manager, _, target = live_routes
    proxy = manager.get_global_instance().proxy
    contexts = proxy._ssl_contexts
    contexts.update({"/idle": object(), "/a": object()})
    result = await manager.update_proxy("idle", _config(target, "idle"))
    assert result["state"] == "stopped"
    assert proxy.match_route("/idle/chat") is None
    assert proxy.match_route("/a/chat") is not None
    assert set(contexts) == {"/a"}


@pytest.mark.asyncio
async def test_stop_drains_idle_and_connecting_clients(live_routes, monkeypatch):
    manager, port, _ = live_routes
    idle, idle_writer = await asyncio.open_connection(_HOST, port)
    pending, writer = await asyncio.open_connection(_HOST, port)
    connecting = asyncio.Event()
    cancelled = asyncio.Event()

    async def stalled(*args, **kwargs):
        connecting.set()
        try:
            await asyncio.Event().wait()
        finally:
            cancelled.set()

    monkeypatch.setattr(asyncio, "open_connection", stalled)
    try:
        writer.write(b"GET /a/chat HTTP/1.1\r\n\r\n")
        await writer.drain()
        await asyncio.wait_for(connecting.wait(), 2)
        await asyncio.wait_for(manager.stop_proxy("a"), 2)
        await asyncio.wait_for(manager.stop_proxy("a-v2"), 2)
        assert cancelled.is_set()
        assert await asyncio.wait_for(pending.read(), 2) == b""
        assert await asyncio.wait_for(idle.read(), 2) == b""
    finally:
        writer.close()
        idle_writer.close()


@pytest.mark.asyncio
async def test_configured_proxy_accepts_first_route_and_readd(monkeypatch):
    manager = InferencePrivacyProxyManager()
    monkeypatch.setattr(routes, "get_proxy_manager", lambda: manager)
    app = FastAPI()
    app.include_router(routes.router, prefix="/api/v1")
    port = _port()
    url = "/api/v1/proxies"
    data = {"path_prefix": "/a", "target_endpoint": f"http://{_HOST}:9"}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as api:
        assert (await api.post(url, json=data)).status_code == 503
        await manager.load_from_policy(InferencePrivacyProxyPolicy(listen_port=port, routes=[]))
        assert (await api.post(url, json=data)).status_code == 201
        await manager.start_proxy("a")
        assert (await api.delete(f"{url}/a")).status_code == 200
        instance = manager.get_global_instance()
        assert instance.config.listen_port == port
        assert instance.proxy is None
        assert (await api.post(url, json=data)).status_code == 201
        assert (await manager.get_proxy("a"))["state"] == "stopped"


@pytest.mark.asyncio
async def test_delete_last_route_releases_listener_even_when_stop_fails(monkeypatch):
    manager = InferencePrivacyProxyManager()
    config = _config(f"http://{_HOST}:9", "a")
    await manager.create_proxy("default", config)
    await manager.start_proxy("a")
    instance = manager.get_global_instance()
    listener = instance.proxy

    async def failed_stop():
        raise RuntimeError("stop failed")

    monkeypatch.setattr(listener, "stop", failed_stop)
    try:
        await manager.delete_proxy("a")
        assert "stop failed" in instance.get_logs()
        assert not listener.server.is_serving()
        assert instance.proxy is None
        await manager.create_proxy("a", _config(f"http://{_HOST}:9", "a"))
        await manager.start_proxy("a")
        assert instance.proxy.server.sockets[0].getsockname()[1] == config.listen_port
    finally:
        listener.abort()
        if instance.proxy:
            await instance.proxy.stop()


@pytest.mark.asyncio
async def test_update_during_connect_never_sends_old_request(monkeypatch, live_routes):
    manager, port, target = live_routes
    reader, writer = await asyncio.open_connection(_HOST, port)
    entered = asyncio.Event()
    release = asyncio.Event()
    done = asyncio.Event()
    sent = []

    class Upstream:
        def write(self, data):
            sent.append(data)

        def close(self):
            done.set()

        async def wait_closed(self):
            pass

    async def connect(*args, **kwargs):
        entered.set()
        await release.wait()
        return None, Upstream()

    monkeypatch.setattr(asyncio, "open_connection", connect)
    try:
        writer.write(b"GET /a/chat HTTP/1.1\r\n\r\n")
        await writer.drain()
        await asyncio.wait_for(entered.wait(), 2)
        await manager.update_proxy("a", _config(target, "a", key="rotated"))
        proxy = manager.get_global_instance().proxy
        tunnel = next(iter(proxy._connections.values()))
        timer = tunnel.cancel_handle
        assert timer is not None
        release.set()
        await asyncio.wait_for(done.wait(), 2)
        assert timer.cancelled()
        assert not sent
        assert await asyncio.wait_for(reader.read(), 2) == b""
    finally:
        writer.close()


@pytest.mark.asyncio
async def test_stop_bounds_wait_for_server_close(live_routes, monkeypatch):
    manager, _, _ = live_routes
    proxy = manager.get_global_instance().proxy
    waiting = asyncio.Event()

    async def stalled_close():
        waiting.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(inference_privacy_proxy, "STOP_DRAIN_TIMEOUT_SECONDS", 0.05)
    monkeypatch.setattr(proxy.server, "wait_closed", stalled_close)
    await asyncio.wait_for(proxy.stop(), 1)
    assert waiting.is_set()
    assert not proxy.server.is_serving()

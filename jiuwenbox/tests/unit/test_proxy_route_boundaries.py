# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Regression tests for path-prefix routing on segment boundaries."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from jiuwenbox.proxy.inference_privacy_proxy import (
    InferencePrivacyProxy,
    InferencePrivacyProxyConfig,
    ProxyRoute,
)


def _route(prefix: str = "/llm") -> ProxyRoute:
    return ProxyRoute(
        path_prefix=prefix,
        target_endpoint="http://127.0.0.1:9",
    )


def _proxy(*routes: ProxyRoute) -> InferencePrivacyProxy:
    proxy = InferencePrivacyProxy(InferencePrivacyProxyConfig(routes=list(routes)))
    for route in routes:
        proxy.enable_route(route.path_prefix)
    return proxy


class TestRouteMatchingBoundaries:
    @staticmethod
    def test_prefix_does_not_match_longer_segment():
        """``/api`` must not capture ``/api-v2/chat`` and rewrite it to ``-v2/chat``."""
        proxy = _proxy(_route("/api"))
        assert proxy.match_route("/api-v2/chat") is None

    @staticmethod
    def test_prefix_matches_exact_and_child_paths():
        proxy = _proxy(_route("/api"))
        assert proxy.match_route("/api") is not None
        assert proxy.match_route("/api/chat") is not None

    @staticmethod
    def test_longest_segment_boundary_prefix_wins():
        """/api-v2 must win over /api for /api-v2/chat regardless of order."""
        generic = _route("/api")
        specific = _route("/api-v2")
        for routes in ((generic, specific), (specific, generic)):
            proxy = _proxy(*routes)
            assert proxy.match_route("/api-v2/chat") is specific

    @staticmethod
    def test_trailing_slash_does_not_change_match():
        proxy = _proxy(_route("/api"))
        assert proxy.match_route("/api/") is not None

    @staticmethod
    def test_query_string_on_route_root_still_matches():
        """``/api?x=1`` must match ``/api``; a query is not part of the path."""
        proxy = _proxy(_route("/api"))
        assert proxy.match_route("/api?x=1") is not None
        assert proxy.match_route("/api/chat?x=1") is not None

    @staticmethod
    def test_query_string_respects_segment_boundary():
        """``/api-v2/chat?x=1`` must not fall back to the ``/api`` route."""
        generic = _route("/api")
        specific = _route("/api-v2")
        for routes in ((generic, specific), (specific, generic)):
            proxy = _proxy(*routes)
            assert proxy.match_route("/api-v2/chat?x=1") is specific

    @staticmethod
    def test_fragment_is_ignored_for_matching():
        proxy = _proxy(_route("/api"))
        assert proxy.match_route("/api#frag") is not None


@pytest.mark.asyncio
@pytest.mark.parametrize("header,upstream_auth", [
    ("X-Proxy-Auth: ejemplo-ñ", "Bearer upstream-credential"),
    ("Authorization: Bearer ejemplo-ñ", ""),
])
async def test_connection_consumes_proxy_token_without_forwarding_it(monkeypatch, header, upstream_auth):
    route = _route()
    proxy = InferencePrivacyProxy(InferencePrivacyProxyConfig(
        auth_token="ejemplo-ñ", routes=[route],
    ))
    proxy.enable_route(route.path_prefix)
    headers = [header]
    if upstream_auth:
        headers.append(f"Authorization: {upstream_auth}")
    request = "\r\n".join(["GET /llm HTTP/1.1", "Host: test", *headers, "", ""]).encode("utf-8")
    client_reader = MagicMock(read=AsyncMock(side_effect=[request, b""]))
    client_writer = MagicMock(drain=AsyncMock(), wait_closed=AsyncMock())
    upstream_reader = MagicMock(read=AsyncMock(return_value=b""))
    upstream_writer = MagicMock(drain=AsyncMock())
    connect = AsyncMock(return_value=(upstream_reader, upstream_writer))
    monkeypatch.setattr("asyncio.open_connection", connect)

    server_socket = MagicMock()
    server_socket.getsockname.return_value = ("localhost", 8080)
    server = MagicMock(sockets=[server_socket], wait_closed=AsyncMock())
    start_server = AsyncMock(return_value=server)
    monkeypatch.setattr("asyncio.start_server", start_server)

    await proxy.start()
    try:
        handler = start_server.await_args.args[0]
        await handler(client_reader, client_writer)
    finally:
        await proxy.stop()

    connect.assert_awaited_once()
    forwarded = upstream_writer.write.call_args.args[0]
    assert "ejemplo-ñ".encode() not in forwarded
    if upstream_auth:
        assert upstream_auth.encode() in forwarded


@pytest.mark.asyncio
@pytest.mark.parametrize("auth_header", [
    "Authorization: Bearer ejemplo-ñ",
    "authorization: bearer ejemplo-ñ",
])
async def test_bearer_only_proxy_auth_injects_route_api_key_without_leaking_proxy_token(monkeypatch, auth_header):
    route = ProxyRoute(
        path_prefix="/llm",
        target_endpoint="http://127.0.0.1:9",
        api_key="upstream-secret-key",
    )
    proxy = InferencePrivacyProxy(InferencePrivacyProxyConfig(
        auth_token="ejemplo-ñ", routes=[route],
    ))
    proxy.enable_route(route.path_prefix)
    request = "\r\n".join(["GET /llm HTTP/1.1", "Host: test", auth_header, "", ""]).encode("utf-8")
    client_reader = MagicMock(read=AsyncMock(side_effect=[request, b""]))
    client_writer = MagicMock(drain=AsyncMock(), wait_closed=AsyncMock())
    upstream_reader = MagicMock(read=AsyncMock(return_value=b""))
    upstream_writer = MagicMock(drain=AsyncMock())
    connect = AsyncMock(return_value=(upstream_reader, upstream_writer))
    monkeypatch.setattr("asyncio.open_connection", connect)

    server_socket = MagicMock()
    server_socket.getsockname.return_value = ("localhost", 8080)
    server = MagicMock(sockets=[server_socket], wait_closed=AsyncMock())
    start_server = AsyncMock(return_value=server)
    monkeypatch.setattr("asyncio.start_server", start_server)

    await proxy.start()
    try:
        handler = start_server.await_args.args[0]
        await handler(client_reader, client_writer)
    finally:
        await proxy.stop()

    connect.assert_awaited_once()
    forwarded = upstream_writer.write.call_args.args[0]
    assert "ejemplo-ñ".encode() not in forwarded
    assert b"Authorization: Bearer upstream-secret-key" in forwarded
    assert forwarded.lower().count(b"authorization:") == 1


@pytest.mark.asyncio
async def test_invalid_proxy_auth_returns_401_without_connecting_upstream(monkeypatch):
    route = ProxyRoute(
        path_prefix="/llm",
        target_endpoint="http://127.0.0.1:9",
        api_key="upstream-secret-key",
    )
    proxy = InferencePrivacyProxy(InferencePrivacyProxyConfig(
        auth_token="ejemplo-ñ", routes=[route],
    ))
    proxy.enable_route(route.path_prefix)
    request = b"GET /llm HTTP/1.1\r\nHost: test\r\nAuthorization: Bearer wrong\r\n\r\n"
    client_reader = MagicMock(read=AsyncMock(side_effect=[request, b""]))
    client_writer = MagicMock(drain=AsyncMock(), wait_closed=AsyncMock())
    connect = AsyncMock()
    monkeypatch.setattr("asyncio.open_connection", connect)

    server_socket = MagicMock()
    server_socket.getsockname.return_value = ("localhost", 8080)
    server = MagicMock(sockets=[server_socket], wait_closed=AsyncMock())
    start_server = AsyncMock(return_value=server)
    monkeypatch.setattr("asyncio.start_server", start_server)

    await proxy.start()
    try:
        handler = start_server.await_args.args[0]
        await handler(client_reader, client_writer)
    finally:
        await proxy.stop()

    connect.assert_not_awaited()
    response = client_writer.write.call_args.args[0]
    assert response.startswith(b"HTTP/1.1 401 Unauthorized\r\n")
    assert "ejemplo-ñ" not in repr(proxy.config)

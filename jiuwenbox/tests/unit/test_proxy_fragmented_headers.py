# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Regression tests for fragmented HTTP request headers in the privacy proxy."""

from __future__ import annotations

import asyncio

import pytest

from jiuwenbox.proxy import inference_privacy_proxy as ipp


async def _start_proxy(target_port: int) -> tuple[ipp.InferencePrivacyProxy, int]:
    route = ipp.ProxyRoute(
        path_prefix="/v1",
        target_endpoint=f"http://127.0.0.1:{target_port}",
    )
    proxy = ipp.InferencePrivacyProxy(
        ipp.InferencePrivacyProxyConfig(listen_port=0, routes=[route]),
        log_callback=lambda _msg: None,
    )
    proxy.enable_route(route.path_prefix)
    await proxy.start()
    port = int(proxy.server.sockets[0].getsockname()[1])
    return proxy, port


async def _roundtrip(
    port: int,
    first: bytes,
    second: bytes | None = None,
) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(first)
        await writer.drain()
        if second is not None:
            await asyncio.sleep(0.02)
            writer.write(second)
            await writer.drain()
        return await asyncio.wait_for(reader.read(4096), timeout=2)
    finally:
        writer.close()


@pytest.mark.asyncio
async def test_fragmented_request_headers_are_reassembled(monkeypatch) -> None:
    # Windows can retry a refused TCP connection beyond the two-second deadline.
    # Keep the real fragmented client connection, fail only the upstream dial.
    connect = asyncio.open_connection
    attempts = []

    async def connect_or_refuse(host, port, **kwargs):
        if port == 9:
            attempts.append((host, port))
            raise ConnectionRefusedError("upstream refused")
        return await connect(host, port, **kwargs)

    monkeypatch.setattr(asyncio, "open_connection", connect_or_refuse)
    proxy, proxy_port = await _start_proxy(9)
    try:
        response = await _roundtrip(
            proxy_port,
            b"POST /v1/chat HTTP/1.1\r\nHost:",
            b" localhost\r\n\r\n{}",
        )
    finally:
        await proxy.stop()

    # 请求头重组后已匹配路由并尝试连接上游（这里上游不可达，返回 502）。
    assert attempts == [("127.0.0.1", 9)]
    assert b"502 Bad Gateway" in response
    assert b"400 Bad Request" not in response


@pytest.mark.asyncio
async def test_incomplete_headers_return_400_after_timeout(monkeypatch) -> None:
    monkeypatch.setattr(ipp, "HEADER_READ_TIMEOUT_SECONDS", 0.05)
    proxy, proxy_port = await _start_proxy(9)
    try:
        response = await _roundtrip(
            proxy_port,
            b"GET /v1/chat HTTP/1.1\r\nHost: localhost",
        )
    finally:
        await proxy.stop()

    assert response.startswith(b"HTTP/1.1 400 Bad Request")


async def _start_upstream():
    received: list[bytes] = []

    async def handle(reader, writer) -> None:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = await reader.read(4096)
            if not chunk:
                break
            data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        content_length = 0
        for line in head.split(b"\r\n")[1:]:
            name, _, value = line.partition(b":")
            if name.lower() == b"content-length":
                content_length = int(value.strip())
        while len(body) < content_length:
            chunk = await reader.read(4096)
            if not chunk:
                break
            body += chunk
        received.append(body)
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        )
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = int(server.sockets[0].getsockname()[1])
    return server, port, received


@pytest.mark.asyncio
@pytest.mark.parametrize("split_at", [10, 11])
async def test_fragmented_headers_preserve_multibyte_body_bytes(split_at: int) -> None:
    upstream, upstream_port, received = await _start_upstream()
    proxy, proxy_port = await _start_proxy(upstream_port)
    body = '{"text":"你好"}'.encode()
    header = (
        b"POST /v1/chat HTTP/1.1\r\nHost:"
    )
    header_tail = (
        b" localhost\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n"
    )
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
        try:
            writer.write(header)
            await writer.drain()
            await asyncio.sleep(0.02)
            writer.write(header_tail + body[:split_at])
            await writer.drain()
            await asyncio.sleep(0.02)
            writer.write(body[split_at:])
            await writer.drain()
            response = await asyncio.wait_for(reader.read(4096), timeout=2)
        finally:
            writer.close()
    finally:
        await proxy.stop()
        upstream.close()
        await upstream.wait_closed()

    assert response.startswith(b"HTTP/1.1 200 OK")
    assert received == [body]

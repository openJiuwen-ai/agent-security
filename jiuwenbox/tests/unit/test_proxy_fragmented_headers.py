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
async def test_fragmented_request_headers_are_reassembled() -> None:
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

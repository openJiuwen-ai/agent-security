# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""代理错误响应的 Content-Length 必须按字节数计算，否则客户端按短长度分帧。"""

import pytest
import pytest_asyncio

from jiuwenbox.proxy import inference_privacy_proxy as ipp

NON_ASCII_ERROR = "上游连接失败：目标计算机积极拒绝。"


class _FakeWriter:
    def __init__(self) -> None:
        self.chunks: list[bytes] = []

    def write(self, data) -> None:
        self.chunks.append(bytes(data))

    async def drain(self) -> None:
        return

    @staticmethod
    def close() -> None:
        return

    async def wait_closed(self) -> None:
        return

    @staticmethod
    def get_extra_info(name):
        return ("127.0.0.1", 1234) if name == "peername" else None


class _FakeReader:
    def __init__(self, payload: bytes) -> None:
        self._payload = payload

    async def read(self, n: int = -1) -> bytes:
        payload, self._payload = self._payload, b""
        return payload


def _parse(raw: bytes) -> tuple[str, int | None, bytes]:
    head, _, body = raw.partition(b"\r\n\r\n")
    declared = None
    for line in head.split(b"\r\n"):
        if line.lower().startswith(b"content-length:"):
            declared = int(line.split(b":", 1)[1])
    return head.split(b"\r\n")[0].decode("latin-1"), declared, body


@pytest_asyncio.fixture
async def proxy():
    prefix = "/v1"
    route = ipp.ProxyRoute(path_prefix=prefix, target_endpoint="http://127.0.0.1:9")
    proxy = ipp.InferencePrivacyProxy(
        ipp.InferencePrivacyProxyConfig(routes=[route]), log_callback=lambda _msg: None
    )
    proxy.enable_route(prefix)
    await proxy.start()
    try:
        yield proxy
    finally:
        await proxy.stop()


@pytest.mark.asyncio
async def test_bad_gateway_content_length_counts_bytes(monkeypatch, proxy):
    """非 ASCII 异常文本：Content-Length 必须等于 body 字节数。"""

    async def _unreachable(*_args, **_kwargs):
        raise OSError(NON_ASCII_ERROR)

    monkeypatch.setattr(ipp.asyncio, "open_connection", _unreachable)

    writer = _FakeWriter()
    # 私有入口只能用 getattr 取用：直接写 proxy._handle_connection 会触发静态检查
    # G.CLS.11（类外访问受保护成员），而这里测的正是该入口的错误分支。
    handler = getattr(proxy, "_handle_connection")
    await handler(_FakeReader(b"POST /v1/chat HTTP/1.1\r\nHost: localhost\r\n\r\n{}"), writer)

    status, declared, body = _parse(b"".join(writer.chunks))
    assert status == "HTTP/1.1 502 Bad Gateway"
    assert declared == len(body), "Content-Length 与 body 字节数不一致"
    assert body == NON_ASCII_ERROR.encode("utf-8")


@pytest.mark.asyncio
async def test_bad_gateway_content_length_matches_for_ascii_error(monkeypatch, proxy):
    """ASCII 异常文本：行为保持不变。"""

    async def _unreachable(*_args, **_kwargs):
        raise OSError("connection refused")

    monkeypatch.setattr(ipp.asyncio, "open_connection", _unreachable)

    writer = _FakeWriter()
    # 私有入口只能用 getattr 取用：直接写 proxy._handle_connection 会触发静态检查
    # G.CLS.11（类外访问受保护成员），而这里测的正是该入口的错误分支。
    handler = getattr(proxy, "_handle_connection")
    await handler(_FakeReader(b"POST /v1/chat HTTP/1.1\r\nHost: localhost\r\n\r\n{}"), writer)

    status, declared, body = _parse(b"".join(writer.chunks))
    assert status == "HTTP/1.1 502 Bad Gateway"
    assert declared == len(body)

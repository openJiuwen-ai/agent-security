# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Regression tests for deleting a route from a running privacy proxy."""

from __future__ import annotations

import pytest

from jiuwenbox.proxy.inference_privacy_proxy import (
    InferencePrivacyProxy,
    InferencePrivacyProxyConfig,
    ProxyRoute,
)
from jiuwenbox.proxy.inference_privacy_proxy_manager import (
    InferencePrivacyProxyManager,
    ProxyInstance,
    ProxyState,
)


def _route(prefix: str) -> ProxyRoute:
    return ProxyRoute(path_prefix=prefix, target_endpoint="http://127.0.0.1:9")


@pytest.mark.asyncio
async def test_deleted_route_is_disabled_and_recreated_route_stays_stopped(
    monkeypatch,
) -> None:
    manager = InferencePrivacyProxyManager()
    route_a = _route("/a")
    route_b = _route("/b")
    config = InferencePrivacyProxyConfig(
        listen_port=18080,
        routes=[route_a, route_b],
    )
    proxy = InferencePrivacyProxy(config)
    proxy.enable_route(route_a.path_prefix)
    proxy.enable_route(route_b.path_prefix)
    instance = ProxyInstance(
        config=config,
        state=ProxyState.RUNNING,
        proxy=proxy,
        route_states={"a": ProxyState.RUNNING, "b": ProxyState.RUNNING},
    )
    monkeypatch.setattr(manager, "_proxies", {"default": instance})

    await manager.delete_proxy("a")
    assert not proxy.is_route_enabled(route_a.path_prefix)
    assert proxy.match_route("/a/chat") is None
    assert proxy.is_route_enabled(route_b.path_prefix)
    assert proxy.match_route("/b/chat") is not None
    assert instance.state is ProxyState.RUNNING
    assert "a" not in instance.route_states
    assert [route.path_prefix for route in config.routes] == ["/b"]

    await manager.create_proxy(
        "a",
        InferencePrivacyProxyConfig(listen_port=18080, routes=[_route("/a")]),
    )
    assert instance.get_route_state("a") is ProxyState.STOPPED
    assert proxy.match_route("/a/chat") is None


@pytest.mark.asyncio
async def test_deleting_last_enabled_route_stops_proxy(monkeypatch) -> None:
    manager = InferencePrivacyProxyManager()
    route_a = _route("/a")
    route_b = _route("/b")
    config = InferencePrivacyProxyConfig(
        listen_port=18080,
        routes=[route_a, route_b],
    )
    proxy = InferencePrivacyProxy(config)
    proxy.enable_route(route_a.path_prefix)
    instance = ProxyInstance(
        config=config,
        state=ProxyState.RUNNING,
        proxy=proxy,
        route_states={"a": ProxyState.RUNNING, "b": ProxyState.STOPPED},
    )
    monkeypatch.setattr(manager, "_proxies", {"default": instance})

    await manager.delete_proxy("a")

    assert instance.proxy is None
    assert instance.state is ProxyState.STOPPED
    assert instance.started_at is None
    assert instance.route_states == {"b": ProxyState.STOPPED}


@pytest.mark.asyncio
async def test_delete_route_preserves_proxy_when_stop_fails(monkeypatch) -> None:
    manager = InferencePrivacyProxyManager()
    route_a = _route("/a")
    route_b = _route("/b")
    config = InferencePrivacyProxyConfig(
        listen_port=18080,
        routes=[route_a, route_b],
    )
    proxy = InferencePrivacyProxy(config)
    proxy.enable_route(route_a.path_prefix)

    async def _fail_stop() -> None:
        raise RuntimeError("stop failed")

    monkeypatch.setattr(proxy, "stop", _fail_stop)
    instance = ProxyInstance(
        config=config,
        state=ProxyState.RUNNING,
        proxy=proxy,
        route_states={"a": ProxyState.RUNNING, "b": ProxyState.STOPPED},
    )
    monkeypatch.setattr(manager, "_proxies", {"default": instance})

    await manager.delete_proxy("a")

    assert instance.proxy is proxy
    assert instance.state is ProxyState.ERROR
    assert instance.error_message == "stop failed"
    assert instance.route_states == {"b": ProxyState.STOPPED}

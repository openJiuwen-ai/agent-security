# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Regression tests for control-plane credential masking."""

from __future__ import annotations

import pytest

from jiuwenbox.proxy.inference_privacy_proxy import (
    InferencePrivacyProxyConfig,
    ProxyRoute,
)
from jiuwenbox.proxy.inference_privacy_proxy_manager import (
    InferencePrivacyProxyManager,
    ProxyInstance,
    mask_api_key,
)


def _api_key(*parts: str) -> str:
    """Join test credential fragments (avoids a hardcoded-key literal)."""
    return "".join(parts)


SECRET = _api_key("sk-", "proj-SUPERSECRETKEY1234567890")


def _seed_manager(monkeypatch, api_key: str = SECRET) -> InferencePrivacyProxyManager:
    """Install a manager holding one route, bypassing the listen_port guard."""
    manager = InferencePrivacyProxyManager()
    manager.reset()
    config = InferencePrivacyProxyConfig(
        listen_port=0,
        routes=[
            ProxyRoute(
                path_prefix="/openai",
                target_endpoint="https://api.openai.com",
                api_key=api_key,
            )
        ],
    )
    monkeypatch.setattr(manager, "_proxies", {"default": ProxyInstance(config=config)})
    return manager


class TestApiKeyMasking:
    @staticmethod
    def test_long_key_keeps_only_a_short_prefix():
        masked = mask_api_key(SECRET)
        assert masked != SECRET
        assert SECRET not in masked
        assert masked.startswith(_api_key("sk-", "pro"))

    @staticmethod
    def test_short_key_is_fully_masked():
        """A short secret must not leak its prefix either."""
        assert mask_api_key(_api_key("sk-", "abc")) == "***"

    @staticmethod
    def test_empty_key_stays_empty():
        assert mask_api_key("") == ""

    @staticmethod
    @pytest.mark.asyncio
    async def test_list_proxies_never_returns_the_raw_key(monkeypatch):
        manager = _seed_manager(monkeypatch)
        listed = await manager.list_proxies()
        rendered = repr(listed)
        assert SECRET not in rendered

    @staticmethod
    @pytest.mark.asyncio
    async def test_get_proxy_never_returns_the_raw_key(monkeypatch):
        """``GET /proxies/{name}`` used to return the key verbatim."""
        manager = _seed_manager(monkeypatch)
        detail = await manager.get_proxy("openai")
        assert detail is not None
        assert SECRET not in repr(detail)
        assert detail["route"]["api_key"] != SECRET

    @staticmethod
    @pytest.mark.asyncio
    async def test_update_with_masked_key_keeps_existing(monkeypatch):
        """A masked key PUT back must not overwrite the stored credential."""
        manager = _seed_manager(monkeypatch)
        config = InferencePrivacyProxyConfig(
            listen_port=0,
            routes=[
                ProxyRoute(
                    path_prefix="/openai",
                    target_endpoint="https://api.openai.com",
                    # Exactly what GET returns: the masked form, not a raw key.
                    api_key=mask_api_key(SECRET),
                )
            ],
        )
        await manager.update_proxy("openai", config)
        stored = getattr(manager, "_proxies")["default"].config.routes[0].api_key
        assert stored == SECRET

    @staticmethod
    @pytest.mark.asyncio
    async def test_update_with_real_key_replaces(monkeypatch):
        """A genuine key (not ending in ``***``) still replaces the old one."""
        manager = _seed_manager(monkeypatch)
        new_key = _api_key("sk-", "replacement")
        config = InferencePrivacyProxyConfig(
            listen_port=0,
            routes=[
                ProxyRoute(
                    path_prefix="/openai",
                    target_endpoint="https://api.openai.com",
                    api_key=new_key,
                )
            ],
        )
        await manager.update_proxy("openai", config)
        stored = getattr(manager, "_proxies")["default"].config.routes[0].api_key
        assert stored == new_key

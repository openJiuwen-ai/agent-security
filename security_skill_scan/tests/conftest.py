"""Shared test setup.

Tests are meant to be hermetic: the LLM client tests mock every request
through ``respx``.  But ``httpx`` reads the ambient proxy configuration when it
builds a client, so a developer (or CI) behind a SOCKS proxy sees those tests
fail with an unrelated ``ImportError`` even though no request is ever made.

Clearing the proxy variables keeps the suite independent of where it runs,
without adding a ``httpx[socks]`` extra the runtime does not need.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

_PROXY_VARS = (
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "no_proxy",
    "NO_PROXY",
)


@pytest.fixture(autouse=True)
def _isolate_proxy_config(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Drop the ambient proxy configuration for the duration of each test."""
    for var in _PROXY_VARS:
        monkeypatch.delenv(var, raising=False)
    yield

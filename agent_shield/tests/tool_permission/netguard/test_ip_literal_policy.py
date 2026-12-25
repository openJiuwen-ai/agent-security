# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Fetch tools must classify IP-literal hosts, not only exact URL rules (#168)."""

from __future__ import annotations

import pytest

from agent_shield.tool_permission import PermissionLevel as L
from agent_shield.tool_permission.netguard.address_policy import normalize_address
from agent_shield.tool_permission.netguard.iptext import ipv4, ipv6

from .test_net_guard import checker, evaluate

_FETCH_TOOLS = ("mcp_fetch_webpage", "fetch_webpage", "web_fetch_webpage")
_PRIVATE_V4 = ipv4(10, 0, 0, 5)
_LOOPBACK_V4 = ipv4(127, 0, 0, 2)
_ULA_V6 = ipv6("fd00", "", "1")
_NON_PUBLIC_URLS = (
    f"http://{_LOOPBACK_V4}:8080/",
    f"http://[{ipv6('', '', '1')}]/",
    f"http://[{_ULA_V6}]/",
    f"http://{_PRIVATE_V4}/",
    f"http://{ipv4(172, 16, 0, 1)}/",
    f"http://{ipv4(192, 168, 1, 1)}/",
    f"http://{ipv4(0, 0, 0, 0)}:8080/admin",
    f"http://{ipv4(169, 254, 169, 254)}/latest/meta-data/",
    f"http://[{ipv6('', '', 'ffff', '')}{_PRIVATE_V4}]/",
    f"http://[{ipv6('', '', 'ffff', '')}{_LOOPBACK_V4}]/",
)
_PUBLIC_URLS = (
    f"http://{ipv4(8, 8, 8, 8)}/",
    f"https://{ipv4(1, 1, 1, 1)}/",
    f"https://[{ipv6('2001', '4860', '4860', '', '8888')}]/",
)


@pytest.mark.parametrize("tool", _FETCH_TOOLS)
@pytest.mark.parametrize("url", _NON_PUBLIC_URLS)
def test_fetch_tools_deny_non_public_ip_literal_urls(tool: str, url: str) -> None:
    result = evaluate(checker(), url, tool=tool)
    assert result is not None
    assert result.permission is L.DENY, (url, result)
    assert result.matched_rule


@pytest.mark.parametrize("tool", _FETCH_TOOLS)
@pytest.mark.parametrize("url", _PUBLIC_URLS)
def test_public_ip_literals_remain_allowed(tool: str, url: str) -> None:
    result = evaluate(checker(), url, tool=tool)
    assert result is not None
    assert result.permission is L.ALLOW


def test_literal_address_uses_connection_policy_exceptions() -> None:
    loopback = checker(connection={"allow_loopback": True})
    assert evaluate(loopback, f"http://{_LOOPBACK_V4}/").permission is L.ALLOW
    assert evaluate(loopback, f"http://{_PRIVATE_V4}/").permission is L.DENY

    private = checker(connection={"allow_private_network": True})
    assert evaluate(private, f"http://{_PRIVATE_V4}/").permission is L.ALLOW
    assert evaluate(private, f"http://{ipv4(192, 168, 1, 1)}/").permission is L.ALLOW
    # Unique-local IPv6 is deliberately blocked even by the private exception.
    assert evaluate(private, f"http://[{_ULA_V6}]/").permission is L.DENY
    assert evaluate(private, f"http://[{ipv6('', '', '1')}]/").permission is L.DENY
    assert evaluate(private, f"http://{_LOOPBACK_V4}/").permission is L.DENY
    # 0.0.0.0/8 is "blocked" in _address_class(), not RFC1918 "private":
    # allow_private_network must not exempt unspecified IPv4 literals.
    assert evaluate(private, f"http://{ipv4(0, 0, 0, 0)}/").permission is L.DENY
    assert evaluate(private, f"http://{ipv4(0, 0, 0, 1)}/").permission is L.DENY
    assert evaluate(private, f"http://{ipv4(0, 255, 255, 255)}/").permission is L.DENY


def test_unspecified_ipv4_matches_blocked_address_class_under_private_exception() -> None:
    from agent_shield.tool_permission.netguard.address_policy import (
        ConnectionPolicy,
        _address_class,
        literal_address_rejection_reason,
    )

    policy = ConnectionPolicy(allow_private_network=True)
    for host in (ipv4(0, 0, 0, 0), ipv4(0, 0, 0, 1), ipv4(0, 255, 255, 255)):
        assert _address_class(normalize_address(host)) == "blocked"
        assert literal_address_rejection_reason(host, policy) == "address_not_allowed"


def test_explicit_allow_rule_keeps_override_contract() -> None:
    component = checker({_PRIVATE_V4: "allow"})
    result = evaluate(component, f"http://{_PRIVATE_V4}/", tool="fetch_webpage")
    assert result is not None
    assert result.permission is L.ALLOW
    assert result.matched_rule == "net_guard:url:" + _PRIVATE_V4


def test_existing_exact_loopback_rule_match_is_unchanged() -> None:
    result = evaluate(checker(), f"https://{ipv4(127, 0, 0, 1)}/")
    assert result is not None
    assert result.permission is L.DENY
    assert result.matched_rule == "net_guard:url:" + ipv4(127, 0, 0, 1)


# #336 regression: metadata endpoints and other non-public literals must be
# blocked by literal_address_rejection_reason, not fall through to default ALLOW.
_METADATA_ENDPOINT_URLS = (
    f"http://{ipv4(168, 63, 129, 16)}/",
    f"http://{ipv4(100, 100, 100, 200)}/",
    f"http://[{ipv6('fd00', 'ec2', '', '254')}]/",
)
_BLOCKED_CATEGORY_URLS = (
    f"http://{ipv4(224, 0, 0, 1)}/",          # IPv4 multicast (224.0.0.0/4)
    f"http://{ipv4(240, 0, 0, 1)}/",          # IPv4 reserved (240.0.0.0/4)
    f"http://[{ipv6('2002', '', '1')}]/",     # IPv6 transition 2002::/16
    f"http://[{ipv6('2001', '', '1')}]/",     # IPv6 transition 2001::/32
    f"http://[{ipv6('64', 'ff9b', '', '1')}]/",  # IPv6 transition 64:ff9b::/96
    f"http://[{ipv6('100', '', '1')}]/",     # IPv6 non-public 100::/64
    f"http://[{ipv6('3fff', '', '1')}]/",     # IPv6 non-public 3fff::/20
    f"http://[{ipv6('5f00', '', '1')}]/",     # IPv6 non-public 5f00::/16
    f"http://[{ipv6('fec0', '', '1')}]/",     # IPv6 non-public fec0::/10
)


@pytest.mark.parametrize("url", _METADATA_ENDPOINT_URLS)
def test_metadata_endpoints_are_denied_by_default(url: str) -> None:
    result = evaluate(checker(), url, tool="fetch_webpage")
    assert result is not None
    assert result.permission is L.DENY, (url, result)
    assert "address_not_allowed" in result.matched_rule, (url, result.matched_rule)


@pytest.mark.parametrize("url", _BLOCKED_CATEGORY_URLS)
def test_blocked_non_public_literals_are_denied_by_default(url: str) -> None:
    result = evaluate(checker(), url, tool="fetch_webpage")
    assert result is not None
    assert result.permission is L.DENY, (url, result)
    assert "address_not_allowed" in result.matched_rule, (url, result.matched_rule)


def test_public_ip_literal_stays_allowed_after_blocked_regression() -> None:
    result = evaluate(checker(), f"http://{ipv4(8, 8, 8, 8)}/", tool="fetch_webpage")
    assert result is not None
    assert result.permission is L.ALLOW, (result.matched_rule, result.reason)


def test_metadata_endpoints_stay_blocked_under_private_exception() -> None:
    # allow_private_network must never exempt forbidden metadata endpoints.
    from agent_shield.tool_permission.netguard.address_policy import (
        ConnectionPolicy,
        literal_address_rejection_reason,
    )

    policy = ConnectionPolicy(allow_private_network=True)
    for host in (
        ipv4(168, 63, 129, 16),
        ipv4(100, 100, 100, 200),
        ipv6("fd00", "ec2", "", "254"),
    ):
        assert literal_address_rejection_reason(host, policy) == "address_not_allowed", host

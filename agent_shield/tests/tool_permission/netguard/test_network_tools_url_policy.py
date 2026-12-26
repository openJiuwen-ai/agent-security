# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Regression tests ensuring every canonical network tool enforces NetGuard URL policy (#170)."""

from __future__ import annotations

import asyncio

import pytest

from agent_shield.tool_permission import PermissionLevel
from agent_shield.tool_permission.netguard.component import FETCH_TOOLS, NetGuardComponent
from agent_shield.tool_permission.netguard.iptext import ipv4
from agent_shield.tool_permission.routing import NETWORK_TOOLS
from agent_shield.tool_permission.runtime.grants import operation_subject


def _configured_component(default: str = "allow") -> NetGuardComponent:
    comp = NetGuardComponent()
    comp.configure(
        {
            "net_guard": {"enabled": True, "defaults": default},
            "tools": {tool: "allow" for tool in NETWORK_TOOLS if tool != "network_connect"},
        }
    )
    return comp


def test_fetch_tools_are_derived_from_canonical_network_tools() -> None:
    assert FETCH_TOOLS == NETWORK_TOOLS - {
        "mcp_free_search",
        "mcp_paid_search",
        "network_connect",
    }
    assert "fetch" in FETCH_TOOLS


@pytest.mark.parametrize("tool", sorted(NETWORK_TOOLS - {"network_connect"}))
def test_all_network_tools_deny_metadata_url(tool: str) -> None:
    comp = _configured_component()
    metadata_ip = ipv4(169, 254, 169, 254)
    url = f"http://{metadata_ip}/latest/meta-data/"
    result = asyncio.run(comp.evaluate(tool, {"url": url}))
    assert result is not None
    assert result.permission is PermissionLevel.DENY
    assert metadata_ip in (result.matched_rule or "")


@pytest.mark.parametrize("tool", ("FETCH", "FETCH_WEBPAGE", "/fetch_webpage", "MCP_FREE_SEARCH"))
def test_canonicalized_network_tool_names_enforce_url_policy(tool: str) -> None:
    comp = _configured_component()
    metadata_ip = ipv4(169, 254, 169, 254)
    url = f"http://{metadata_ip}/latest/meta-data/"
    result = asyncio.run(comp.evaluate(tool, {"url": url}))
    assert result is not None
    assert result.permission is PermissionLevel.DENY
    assert metadata_ip in (result.matched_rule or "")


@pytest.mark.parametrize("tool", ("mcp_free_search", "mcp_paid_search"))
def test_search_tools_without_url_abstain_from_url_policy(tool: str) -> None:
    comp = _configured_component(default="deny")
    assert comp.evaluate_url_policy(tool, {"query": "openjiuwen security"}) is None
    result = asyncio.run(comp.evaluate(tool, {"query": "openjiuwen security"}))
    assert result is not None
    assert result.permission is PermissionLevel.ALLOW
    assert result.matched_rule == f"tools.{tool}"


def test_fetch_without_url_still_falls_back_to_net_guard_defaults() -> None:
    comp = _configured_component(default="deny")
    url_res = comp.evaluate_url_policy("fetch", {})
    assert url_res is not None
    assert url_res.permission is PermissionLevel.DENY
    assert url_res.matched_rule == "net_guard:defaults"


@pytest.mark.parametrize("tool", ("fetch", "mcp_free_search", "mcp_paid_search"))
def test_operation_subject_extracts_url_for_all_canonical_network_tools(tool: str) -> None:
    url = "https://example.com/resource"
    subject = operation_subject(tool, {"url": url}, {})
    assert subject == {"kind": "url", "url": url}


def test_operation_subject_preserves_full_arguments_for_network_connect() -> None:
    addr = ipv4(8, 8, 8, 8)
    args = {
        "url": "https://example.com/resource",
        "resolved_addresses": [addr],
        "connect_address": addr,
    }
    subject = operation_subject("network_connect", args, {})
    assert subject == {"kind": "arguments", "arguments": args}

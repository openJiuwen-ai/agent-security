# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Package network rules are explicit, isolated and configurable."""

import asyncio

import pytest

from agent_shield.tool_permission import PermissionLevel
from agent_shield.tool_permission.engine import PermissionEngine
from agent_shield.tool_permission.netguard import NetGuardComponent
from agent_shield.tool_permission.netguard.builtin_rules import package_net_urls
from agent_shield.tool_permission.netguard.iptext import ipv4


def test_package_network_rules_are_the_four_migrated_defaults():
    expected = {
        ipv4(169, 254, 169, 254): "deny",
        "metadata.google.internal": "deny",
        "localhost": "deny",
        ipv4(127, 0, 0, 1): "deny",
    }
    rules = package_net_urls()
    assert rules == expected
    rules["localhost"] = "allow"
    rules["extra.example"] = "deny"
    assert package_net_urls() == expected


@pytest.mark.parametrize("host", tuple(package_net_urls()))
def test_each_package_rule_reaches_the_production_component(host):
    engine = PermissionEngine(
        {
            "tools": {"mcp_fetch_webpage": "allow"},
            "net_guard": {"enabled": True},
        }
    )
    result = asyncio.run(engine.check_permission("mcp_fetch_webpage", {"url": f"https://{host}/"}))
    assert result.permission is PermissionLevel.DENY
    assert result.matched_rule == "net_guard:url:" + host


def test_disabling_package_rules_does_not_disable_connection_address_checks():
    engine = PermissionEngine(
        {
            "package_builtin_rules": False,
            "tools": {"mcp_fetch_webpage": "allow"},
            "net_guard": {"enabled": True},
        }
    )
    args = {
        "url": "https://example.com/",
        "resolved_addresses": [ipv4(169, 254, 169, 254)],
        "connect_address": ipv4(169, 254, 169, 254),
    }
    assert (
        asyncio.run(engine.check_permission("mcp_fetch_webpage", args)).permission
        is PermissionLevel.ALLOW
    )
    assert (
        asyncio.run(engine.check_permission("network_connect", args)).permission
        is PermissionLevel.DENY
    )


@pytest.mark.parametrize("value", (False, " false ", "0", "NO", "off", None, True))
def test_component_owns_package_switch_parsing(value):
    config = {
        "package_builtin_rules": value,
        "tools": {"mcp_fetch_webpage": "allow"},
        "net_guard": {"enabled": True},
    }
    component = NetGuardComponent()
    component.configure(config)
    args = {"url": "https://localhost/"}
    result = asyncio.run(component.evaluate("mcp_fetch_webpage", args))
    expected = PermissionLevel.DENY if value is None or value is True else PermissionLevel.ALLOW
    assert result.permission is expected
    engine_result = asyncio.run(
        PermissionEngine(config).check_permission("mcp_fetch_webpage", args)
    )
    assert (engine_result.permission, engine_result.matched_rule) == (
        result.permission,
        result.matched_rule,
    )


def test_upstream_builtin_urls_replace_the_package_set():
    engine = PermissionEngine(
        {
            "tools": {"mcp_fetch_webpage": "allow"},
            "builtin": {"net_urls": {"localhost": "deny", "internal.example": "deny"}},
            "net_guard": {"enabled": True},
        }
    )
    # Package-only patterns stay inert: the upstream set replaced them.
    result = asyncio.run(
        engine.check_permission("mcp_fetch_webpage", {"url": "https://metadata.google.internal/"})
    )
    assert result.permission is PermissionLevel.ALLOW
    # Upstream patterns are enforced.
    result = asyncio.run(
        engine.check_permission("mcp_fetch_webpage", {"url": "https://internal.example/"})
    )
    assert result.permission is PermissionLevel.DENY
    assert result.matched_rule == "net_guard:url:internal.example"
    result = asyncio.run(
        engine.check_permission("mcp_fetch_webpage", {"url": "https://localhost/"})
    )
    assert result.permission is PermissionLevel.DENY


def test_empty_upstream_urls_fall_back_to_the_package_set():
    engine = PermissionEngine(
        {
            "tools": {"mcp_fetch_webpage": "allow"},
            "builtin": {"net_urls": {}},
            "net_guard": {"enabled": True},
        }
    )
    result = asyncio.run(
        engine.check_permission("mcp_fetch_webpage", {"url": "https://localhost/"})
    )
    assert result.permission is PermissionLevel.DENY
    assert "localhost" in result.matched_rule


def test_switch_off_keeps_the_upstream_url_channel():
    # The switch governs the package floors only: upstream data the host
    # explicitly supplied still applies, and the package fallback stays off.
    engine = PermissionEngine(
        {
            "package_builtin_rules": False,
            "tools": {"mcp_fetch_webpage": "allow"},
            "builtin": {"net_urls": {"localhost": "deny"}},
            "net_guard": {"enabled": True},
        }
    )
    result = asyncio.run(
        engine.check_permission("mcp_fetch_webpage", {"url": "https://localhost/"})
    )
    assert result.permission is PermissionLevel.DENY
    # Without upstream data the switch-off disables the package floors too.
    open_engine = PermissionEngine(
        {
            "package_builtin_rules": False,
            "tools": {"mcp_fetch_webpage": "allow"},
            "net_guard": {"enabled": True},
        }
    )
    result = asyncio.run(
        open_engine.check_permission("mcp_fetch_webpage", {"url": "https://localhost/"})
    )
    assert result.permission is PermissionLevel.ALLOW


def test_host_urls_override_the_upstream_channel_on_identical_patterns():
    # Documented engine contract: a host entry may override an identical
    # builtin pattern's action (the runtime profile relaxes loopback floors
    # exactly this way); independent patterns stay strict.
    engine = PermissionEngine(
        {
            "tools": {"mcp_fetch_webpage": "allow"},
            "builtin": {"net_urls": {"internal.example": "deny"}},
            "net_guard": {"enabled": True, "urls": {"internal.example": "ask"}},
        }
    )
    result = asyncio.run(
        engine.check_permission("mcp_fetch_webpage", {"url": "https://internal.example/"})
    )
    assert result.permission is PermissionLevel.ASK
    assert result.matched_rule == "net_guard:url:internal.example"


def test_invalid_upstream_url_action_fails_closed():
    with pytest.raises(ValueError):
        PermissionEngine(
            {
                "tools": {"mcp_fetch_webpage": "allow"},
                "builtin": {"net_urls": {"internal.example": "maybe"}},
                "net_guard": {"enabled": True},
            }
        )


def test_upstream_url_duplicate_after_trimming_fails_closed():
    with pytest.raises(ValueError):
        PermissionEngine(
            {
                "tools": {"mcp_fetch_webpage": "allow"},
                "builtin": {"net_urls": {"internal.example": "deny", "internal.example ": "ask"}},
                "net_guard": {"enabled": True},
            }
        )

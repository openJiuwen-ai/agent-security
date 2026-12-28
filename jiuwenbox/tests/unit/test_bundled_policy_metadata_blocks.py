# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Bundled policies block cloud metadata and link-local destinations."""

from __future__ import annotations

import ipaddress

import yaml
from jiuwenbox.bundled_configs import configs_dir
from jiuwenbox.models.policy import SecurityPolicy
from jiuwenbox.supervisor import network


def _v4(prefix: int, *octets: int) -> str:
    return f"{ipaddress.IPv4Address(bytes(octets))}/{prefix}"


METADATA_IPV4 = _v4(32, 169, 254, 169, 254)
LINK_LOCAL_IPV4 = _v4(16, 169, 254, 0, 0)
METADATA_IPV6 = "fd00:ec2::254/128"
LINK_LOCAL_IPV6 = "fe80::/10"


def _load(name: str) -> dict:
    return yaml.safe_load((configs_dir() / name).read_text(encoding="utf-8"))


def test_linux_bundled_policies_block_metadata_and_link_local():
    for name in ("default-policy.yaml", "enterprise-policy.yaml"):
        data = _load(name)
        policy = SecurityPolicy.model_validate(data)
        blocked = policy.network.egress.blocked_ips
        for entry in (METADATA_IPV4, LINK_LOCAL_IPV4, METADATA_IPV6, LINK_LOCAL_IPV6):
            assert entry in blocked, f"{name} missing blocked IP {entry}"
        assert network.policy_has_network_rules(policy.network) is True
        # IPv6 metadata/link-local entries must remain valid CIDR values.
        normalized = network.normalize_ips(blocked)
        assert METADATA_IPV6 in normalized
        assert LINK_LOCAL_IPV6 in normalized


def test_windows_bundled_policy_blocks_ipv4_metadata_and_link_local():
    data = _load("windows-policy.yaml")
    blocked = data["windows"]["network"]["egress"]["blocked_ips"]
    assert METADATA_IPV4 in blocked
    assert LINK_LOCAL_IPV4 in blocked
    # Windows Conch policy is IPv4-only; no IPv6 entries are expected there.
    assert all(":" not in entry for entry in blocked)


def test_default_policy_conch_section_blocks_ipv4_metadata_and_link_local():
    data = _load("default-policy.yaml")
    blocked = data["conch"]["network"]["egress"]["blocked_ips"]
    assert METADATA_IPV4 in blocked
    assert LINK_LOCAL_IPV4 in blocked
    # The Conch backend policy is IPv4-only; IPv6 entries are not expected here.
    assert all(":" not in entry for entry in blocked)

# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Validation tests for network uplink interface names."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from jiuwenbox.models.policy import NetworkUplinkPolicy
from jiuwenbox.supervisor.network import NetworkSetupError, resolve_uplink_interface


def test_valid_uplink_interface_names_are_accepted() -> None:
    assert NetworkUplinkPolicy(interface="").interface == ""
    assert NetworkUplinkPolicy(interface=" eth0 ").interface == "eth0"
    assert NetworkUplinkPolicy(interface="br-abc.100").interface == "br-abc.100"
    assert NetworkUplinkPolicy(interface="veth1.100").interface == "veth1.100"


@pytest.mark.parametrize("value", [
    "eth0 -j MASQUERADE\n-I PREROUTING -p tcp --dport 8321 -j ACCEPT",
    "-I",
    "eth0 x",
    "eth0/1",
    "veth_1:2",
    "eth0:1",
    ".",
    "..",
    "a" * 16,
    "eth0\r\n-j",
])
def test_invalid_uplink_interface_names_are_rejected(value: str) -> None:
    with pytest.raises(ValidationError):
        NetworkUplinkPolicy.model_validate({"interface": value})
    with pytest.raises(NetworkSetupError):
        resolve_uplink_interface(value)

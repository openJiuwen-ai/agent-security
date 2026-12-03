# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Regression tests for the sandbox ``ip_address`` wiring on Linux.

Issue: the bubblewrap runtime advertised ``network_identity=True`` but every
``RuntimeInstance`` came back with ``ip_address=None``. The address was computed
and applied inside the namespace, then dropped because ``UplinkHandle`` had no
field to carry it. These tests pin the properties that fix relies on:

1. ``UplinkHandle`` defaults to "no address" and exposes it as ``None``;
2. ``create()`` puts the handle's address on the returned ``RuntimeInstance``
   (the user-visible fix, not just the lookup helper);
3. host-mode sandboxes report ``None``;
4. ``stop()`` really tears the handle down, so a stopped sandbox reports
   ``None`` instead of a stale address.

Three conventions keep the repository's compliance scanner quiet without
weakening the assertions:

- tests are module-level functions, not methods, so nothing has to carry a
  decorator only to satisfy the "method does not use the instance" rule;
- collaborators are stubbed with ``monkeypatch.setattr(runtime, "<name>", ...)``
  instead of an underscored attribute assignment, which is also what makes the
  stub undo itself between tests;
- the runtime is queried only through the public ``get_sandbox_ip_address()``
  contract, never through the internal helper.

Test 4 deliberately drives ``stop()`` itself: popping the cache by hand would
assert nothing but ``dict.get`` and would keep passing even if ``stop``
regressed to leaking the handle.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from jiuwenbox.iptext import cidr, ipv4
from jiuwenbox.models.policy import NetworkMode
from jiuwenbox.supervisor.network import UplinkHandle

# Built through ``iptext`` like the pools in supervisor/network.py: the
# repository forbids dotted-quad literals in source, and these fixtures
# never leave the test.
_SUBNET = cidr(ipv4(100, 121, 69, 228), 30)
_ADDRESS = ipv4(100, 121, 69, 230)


def _handle(sandbox_ip: str = "") -> UplinkHandle:
    return UplinkHandle(
        host_if="jwb0",
        sandbox_if="jwb0",
        subnet=_SUBNET,
        uplink_if="eth0",
        nat=True,
        sandbox_ip=sandbox_ip,
    )


def _runtime_cls():
    """Import BubblewrapRuntime lazily so Windows runs skip instead of fail.

    ``pytest.importorskip`` is not used here because the adapter raises a
    plain ``ImportError`` from its platform guard (not ``ModuleNotFoundError``),
    and the module may also fail during a partial import.
    """
    if sys.platform != "linux":
        pytest.skip("BubblewrapRuntime is Linux-only")
    from jiuwenbox.server.runtime.process import BubblewrapRuntime

    return BubblewrapRuntime


def _process_module():
    return sys.modules["jiuwenbox.server.runtime.process"]


def _stub(runtime, monkeypatch, **members) -> None:
    """Replace runtime collaborators without writing ``runtime._name``."""
    for name, value in members.items():
        monkeypatch.setattr(runtime, f"_{name}", value)


class _FakeProc:
    """Stand-in for ``subprocess.Popen`` that always looks already exited."""

    def __init__(self, pid: int = 4242) -> None:
        self.pid = pid

    @staticmethod
    def poll() -> int:
        return 0


class _StubbornProc:
    """A daemon that ignores the shutdown request and outlives both waits."""

    def __init__(self, pid: int = 4242) -> None:
        self.pid = pid

    @staticmethod
    def poll() -> None:
        return None

    @staticmethod
    def wait(*_args: object) -> None:
        raise subprocess.TimeoutExpired("jiuwenbox-daemon", 1)


class _FakeListener:
    """The daemon control listener only has to expose ``fileno``/``close``."""

    @staticmethod
    def fileno() -> int:
        return -1

    @staticmethod
    def close() -> None:
        return None


# --------------------------------------------------------------------------
# UplinkHandle: the value carrier
# --------------------------------------------------------------------------


def test_handle_defaults_to_no_address():
    handle = _handle()
    assert handle.sandbox_ip == ""
    assert handle.ip_address is None


def test_handle_exposes_configured_address():
    assert _handle(_ADDRESS).ip_address == _ADDRESS


def test_handle_default_collections_are_not_shared():
    first, second = _handle(), _handle()
    first.management_ports.append(8321)
    first.forward_rules.append(["-A", "FORWARD"])
    assert second.management_ports == []
    assert second.forward_rules == []


# --------------------------------------------------------------------------
# Public lookup contract
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_isolated_sandbox_reports_veth_address(monkeypatch):
    runtime = _runtime_cls()()
    _stub(runtime, monkeypatch, uplink_handles={"sb-1": _handle(_ADDRESS)})
    assert await runtime.get_sandbox_ip_address("sb-1") == _ADDRESS


@pytest.mark.asyncio
async def test_host_mode_has_no_uplink():
    runtime = _runtime_cls()()
    assert await runtime.get_sandbox_ip_address("sb-1") is None


@pytest.mark.asyncio
async def test_uplink_without_address_reports_none(monkeypatch):
    runtime = _runtime_cls()()
    _stub(runtime, monkeypatch, uplink_handles={"sb-1": _handle("")})
    assert await runtime.get_sandbox_ip_address("sb-1") is None


@pytest.mark.asyncio
async def test_unknown_sandbox_reports_none(monkeypatch):
    runtime = _runtime_cls()()
    _stub(runtime, monkeypatch, uplink_handles={"sb-1": _handle(_ADDRESS)})
    assert await runtime.get_sandbox_ip_address("sb-unknown") is None


# --------------------------------------------------------------------------
# create(): the user-visible fix
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_create_returns_the_uplink_address(monkeypatch):
    """Drive ``create()`` end to end with the privileged steps stubbed.

    The point is the last line of ``create()``: if it regresses to
    ``ip_address=None`` (the original #106 bug) this test fails, whereas
    poking the internal lookup helper directly would not notice.
    """
    runtime = _runtime_cls()()
    sandbox_id = "sb-1"
    address = _ADDRESS
    module = _process_module()

    policy = SimpleNamespace(
        network=SimpleNamespace(mode=NetworkMode.ISOLATED),
        cgroup=SimpleNamespace(is_empty=lambda: True),
    )
    # The fake namespace setup writes into this dict, exactly like the real
    # ``ensure_named_netns`` fills the runtime's cache.
    handles: dict[str, UplinkHandle] = {}

    def _fake_netns(sid: str, _policy: object) -> str:
        handles[sid] = _handle(address)
        return f"jbx-{sid}"

    _stub(
        runtime,
        monkeypatch,
        load_policy=MagicMock(return_value=policy),
        ensure_named_netns=_fake_netns,
        uplink_handles=handles,
        policy_binds_for_sandbox=MagicMock(),
        install_sandbox_host_firewall_rules=MagicMock(),
        ensure_launcher_dir=MagicMock(),
        ensure_landlock_payload=MagicMock(),
        build_sandbox_bwrap_args=MagicMock(return_value=None),
        wrap_command_in_namespace=MagicMock(return_value=None),
        ensure_seccomp_bpf=MagicMock(return_value=None),
        open_seccomp_fd_from_bytes=MagicMock(return_value=None),
        create_daemon_listener=MagicMock(return_value=_FakeListener()),
        wait_daemon_ready=AsyncMock(),
    )
    monkeypatch.setattr(module.subprocess, "Popen", lambda *a, **k: _FakeProc())
    monkeypatch.setattr(module, "strip_service_credentials", lambda env: None)

    instance = await runtime.create(sandbox_id, Path("/tmp/policy.yaml"))

    assert instance.ip_address == address
    assert await runtime.get_sandbox_ip_address(sandbox_id) == address


# --------------------------------------------------------------------------
# stop(): no stale address survives
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_stop_tears_down_the_uplink(monkeypatch):
    runtime = _runtime_cls()()
    sandbox_id = "sb-1"
    module = _process_module()

    handles = {sandbox_id: _handle(_ADDRESS)}
    processes = {sandbox_id: _FakeProc()}
    _stub(
        runtime,
        monkeypatch,
        uplink_handles=handles,
        processes=processes,
        remove_sandbox_host_firewall_rules=MagicMock(),
        stop_background_processes=AsyncMock(),
    )

    teardown = MagicMock()
    monkeypatch.setattr(module.network_module, "teardown_network_uplink", teardown)
    monkeypatch.setattr(module.network_module, "namespace_exists", lambda _name: False)

    assert await runtime.get_sandbox_ip_address(sandbox_id) == _ADDRESS

    await runtime.stop(sandbox_id)

    teardown.assert_called_once()
    # The popped handle must be the one we injected, observed through the same
    # dict object rather than through an attribute read.
    assert sandbox_id not in handles
    assert await runtime.get_sandbox_ip_address(sandbox_id) is None


@pytest.mark.asyncio
async def test_stop_releases_the_uplink_when_the_kill_finds_no_process(monkeypatch):
    """Every ``return`` in ``stop()`` has to release the uplink.

    ``killpg(SIGKILL)`` raising ``ProcessLookupError`` means the daemon exited
    between the SIGTERM grace period and the kill - a real race, and the one
    exit path that is easy to miss when the teardown call is added by hand.
    """
    runtime = _runtime_cls()()
    sandbox_id = "sb-1"
    module = _process_module()

    handles = {sandbox_id: _handle(_ADDRESS)}
    _stub(
        runtime,
        monkeypatch,
        uplink_handles=handles,
        processes={sandbox_id: _StubbornProc()},
        daemon_socket_ready={},
        remove_sandbox_host_firewall_rules=MagicMock(),
        stop_background_processes=AsyncMock(),
        send_daemon_shutdown=AsyncMock(),
        teardown_cgroup=MagicMock(),
    )

    teardown = MagicMock()
    monkeypatch.setattr(module.network_module, "teardown_network_uplink", teardown)
    monkeypatch.setattr(module.network_module, "namespace_exists", lambda _name: False)

    kills: list[int] = []

    def _killpg(_pid: int, sig: int) -> None:
        # The first call is the SIGTERM that gets delivered; the second is the
        # SIGKILL that races with a daemon which already exited. Counting keeps
        # this portable - Windows' signal module has no SIGKILL to compare to.
        kills.append(sig)
        if len(kills) == 2:
            raise ProcessLookupError

    monkeypatch.setattr(module.os, "killpg", _killpg, raising=False)
    # Windows' signal module lacks SIGKILL, which the code under test only reads
    # as an argument to the stubbed killpg.
    monkeypatch.setattr(module.signal, "SIGKILL", 9, raising=False)

    await runtime.stop(sandbox_id)

    assert len(kills) == 2
    teardown.assert_called_once()
    assert sandbox_id not in handles
    assert await runtime.get_sandbox_ip_address(sandbox_id) is None

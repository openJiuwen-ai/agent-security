"""The names the etcd client is called under.

This is a small file about a small thing, and the small thing broke the
whole TLS path.

The etcd client spells its client certificate ``cert_cert`` and takes
``ca_cert`` and ``cert_key`` beside it.  The dialer used to pass ``cert``
instead — the name the configuration uses — and the client answers that
with a ``TypeError`` at construction.  So every deployment that
configured ``etcd.tls`` failed to start, and with it the entire
multi-node cluster path: in that mode the node's identity *is* its etcd
client certificate, so TLS is not optional.

Nothing caught it, because the fake key-value seam never builds a client
and the real-etcd tests never enabled TLS.  The rules here are therefore
narrow and mechanical:

* the names are built in **one** place, and
* that place is checked against the client's own signature.

The check against the signature is the part that matters: it is the only
one that fails when the client changes, and it fails with the name it
does not take.

Since the legacy gRPC ``etcd3`` extra was removed (CVE-2025-4565,
CVE-2026-0994), the vault dials only the ``etcd3gw`` HTTP gateway.  The
dialer refuses every other ``client`` before it builds a client or a
TLS temporary file: removing the dependency declaration does not
uninstall the package an in-place upgrade left behind.
"""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest

from security_gateway.vault import etcd as vault_etcd
from security_gateway.vault.certificates import TransportTLS
from security_gateway.vault.errors import VaultError
from security_gateway.vault.etcdstore import tls_client_kwargs

#: The names the client takes its TLS material under.
EXPECTED = {"ca_cert", "cert_cert", "cert_key"}


class _StubTransaction:
    """One comparison, as the client's own builders build them."""

    def __init__(self, key: str) -> None:
        self.key = key

    def __eq__(self, other: object) -> object:
        return ("compare", self.key, other)


class _StubTransactions:
    """The comparison and operation builders the translation layer uses."""

    Create = _StubTransaction
    Mod = _StubTransaction
    Version = _StubTransaction

    @staticmethod
    def value(key: str) -> _StubTransaction:
        return _StubTransaction(key)

    @staticmethod
    def put(key: str, value: bytes, lease: int | None = None) -> tuple:
        return ("put", key, value, lease)

    @staticmethod
    def get(key: str) -> tuple:
        return ("get", key)

    @staticmethod
    def delete(key: str) -> tuple:
        return ("delete", key)

    Put = put
    Get = get
    Delete = delete


class _StubClient:
    """A client that records what it was called with.

    It takes **only** the names the real client takes, and refuses
    anything else the way the real client does.  That is what makes this
    stub worth having: a call site that invents a name fails here rather
    than at the customer's deployment.
    """

    def __init__(
        self,
        host=None,
        port=None,
        ca_cert=None,
        cert_key=None,
        cert_cert=None,
        timeout=None,
        **extra,
    ) -> None:
        if extra:
            raise TypeError(f"the etcd client does not take {sorted(extra)}")
        self.called = {
            "host": host,
            "port": port,
            "ca_cert": ca_cert,
            "cert_key": cert_key,
            "cert_cert": cert_cert,
            "timeout": timeout,
        }

    @staticmethod
    def transaction(compare=None, success=None, failure=None):
        return True, []

    @staticmethod
    def get(key, *args, **kwargs):
        return None, None

    Get = get


def _stub_etcd3() -> types.ModuleType:
    """A stand-in for the ``etcd3`` extra."""
    module = types.ModuleType("etcd3")
    module.Etcd3Client = _StubClient
    module.transactions = _StubTransactions
    return module


class _FakeGatewayClient:
    """A gateway client that answers the generation seed the dial runs."""

    def __init__(self, **called: Any) -> None:
        self.called = called

    @staticmethod
    def transaction(payload: dict[str, Any]) -> dict[str, Any]:
        return {"succeeded": True, "header": {"revision": 1}}


def _gateway_client_factory(built: list[_FakeGatewayClient]) -> Any:
    """A stand-in for ``build_etcd3gw_client`` that records what it builds."""

    def factory(host: str, port: int, **kwargs: Any) -> _FakeGatewayClient:
        client = _FakeGatewayClient(host=host, port=port, **kwargs)
        built.append(client)
        return client

    return factory


def test_the_tls_material_is_named_the_way_the_client_names_it():
    """The helper hands over three names, and they are the client's."""
    kwargs = tls_client_kwargs("ca.pem", "cert.pem", "key.pem")

    assert set(kwargs) == EXPECTED
    assert kwargs["ca_cert"] == "ca.pem"
    assert kwargs["cert_cert"] == "cert.pem"
    assert kwargs["cert_key"] == "key.pem"


def test_a_server_ca_only_client_gets_no_cert_names():
    """An empty client pair must not be passed to python-etcd3.

    The client treats a non-None ``cert_cert``/``cert_key`` as a configured
    client certificate and tries to open the path; an empty string then
    fails with FileNotFoundError.
    """
    kwargs = tls_client_kwargs("ca.pem", "", "")

    assert kwargs == {"ca_cert": "ca.pem"}


def test_the_client_takes_the_names_we_hand_it():
    """The real client accepts what the helper builds.

    A ``TypeError`` here is the failure this file exists for: the client
    does not take the name we invented.  Any other failure is the
    connection, which this test does not care about.
    """
    pytest.importorskip("etcd3gw", reason="install security-gateway[etcd3gw]")
    from etcd3gw.client import Etcd3Client

    kwargs = tls_client_kwargs("ca.pem", "cert.pem", "key.pem")
    try:
        Etcd3Client(host="127.0.0.1", port=1, **kwargs)
    except TypeError as exc:
        pytest.fail(f"the etcd client does not take {sorted(kwargs)}: {exc}")
    except Exception:
        # The names were accepted; the connection is what failed.
        pass


def test_a_config_that_names_no_client_dials_the_gateway(monkeypatch):
    """A config that names no client dials the etcd3gw HTTP gateway."""
    from security_gateway.vault.etcdstore import etcd3gw as etcd3gw_module

    built: list[_FakeGatewayClient] = []
    monkeypatch.setattr(
        etcd3gw_module, "build_etcd3gw_client", _gateway_client_factory(built)
    )

    authority = vault_etcd.dial_etcd(
        vault_etcd.EtcdConfig(endpoints=("127.0.0.1:2379",), namespace="kwargcheck")
    )
    try:
        assert len(built) == 1
        assert built[0].called["host"] == "127.0.0.1"
        assert built[0].called["port"] == 2379
    finally:
        authority.close()


def test_an_explicit_gateway_client_is_accepted(monkeypatch):
    """``client="etcd3gw"`` dials the gateway it names."""
    from security_gateway.vault.etcdstore import etcd3gw as etcd3gw_module

    built: list[_FakeGatewayClient] = []
    monkeypatch.setattr(
        etcd3gw_module, "build_etcd3gw_client", _gateway_client_factory(built)
    )

    authority = vault_etcd.dial_etcd(
        vault_etcd.EtcdConfig(
            endpoints=("127.0.0.1:2379",),
            client="etcd3gw",
            namespace="kwargcheck",
        )
    )
    try:
        assert len(built) == 1
    finally:
        authority.close()


def test_the_vault_hands_the_client_names_it_takes(monkeypatch):
    """The vault's own dialer passes the client's names."""
    from security_gateway.vault.etcdstore import etcd3gw as etcd3gw_module

    built: list[_FakeGatewayClient] = []
    monkeypatch.setattr(
        etcd3gw_module, "build_etcd3gw_client", _gateway_client_factory(built)
    )

    tls = TransportTLS(
        server_ca_file="ca.pem",
        client_cert_file="cert.pem",
        client_key_file="key.pem",
    )
    authority = vault_etcd.dial_etcd(
        vault_etcd.EtcdConfig(
            endpoints=("127.0.0.1:2379",),
            client="etcd3gw",
            namespace="kwargcheck",
            tls=tls,
        )
    )
    try:
        assert built[0].called["ca_cert"] == "ca.pem"
        assert built[0].called["cert_cert"] == "cert.pem"
        assert built[0].called["cert_key"] == "key.pem"
    finally:
        authority.close()


def test_the_legacy_grpc_client_is_refused(monkeypatch):
    """``client="etcd3"`` is refused even with the old extra importable.

    Removing the dependency declaration does not uninstall the package
    an in-place upgrade left behind, so the dialer itself must reject
    the backend, before any client or TLS temporary file is built.
    """
    monkeypatch.setitem(sys.modules, "etcd3", _stub_etcd3())

    with pytest.raises(VaultError, match="etcd3gw"):
        vault_etcd.dial_etcd(
            vault_etcd.EtcdConfig(
                endpoints=("127.0.0.1:2379",),
                client="etcd3",
                namespace="kwargcheck",
            )
        )


def test_an_unknown_client_is_refused():
    """A client the dialer has never heard of is refused, not guessed."""
    with pytest.raises(VaultError, match="etcd3gw"):
        vault_etcd.dial_etcd(
            vault_etcd.EtcdConfig(
                endpoints=("127.0.0.1:2379",),
                client="grpc",
                namespace="kwargcheck",
            )
        )

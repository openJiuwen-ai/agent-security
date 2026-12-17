"""Provisioning writes what the runtime later reads."""

from __future__ import annotations

from tests.integration.vault.test_etcd_smoke import _identity

from security_gateway.vault.key_store import (
    NodeKeyStore,
    etcd_client_record,
    node_identity_record,
)
from security_gateway.vault.provision import main


def _pair(directory, name: str):
    target = directory / name
    target.mkdir()
    cert, key, _pin = _identity(target)
    return cert, key


def test_provisioning_writes_the_node_identity(tmp_path):
    cert, key = _pair(tmp_path, "node")
    store = tmp_path / "keys"

    assert (
        main(
            [
                "--store",
                str(store),
                "--logical",
                "router",
                "--cert",
                str(cert),
                "--key",
                str(key),
            ]
        )
        == 0
    )

    with NodeKeyStore.open(str(store)) as opened:
        assert opened.has(node_identity_record("router")) is True
        assert opened.has(etcd_client_record("router")) is False


def test_replacing_an_identity_needs_force(tmp_path):
    cert, key = _pair(tmp_path, "node")
    store = tmp_path / "keys"
    args = [
        "--store",
        str(store),
        "--logical",
        "router",
        "--cert",
        str(cert),
        "--key",
        str(key),
    ]

    assert main(args) == 0
    assert main(args) == 2
    assert main(args + ["--force"]) == 0


def test_a_partial_etcd_client_pair_is_refused(tmp_path):
    cert, key = _pair(tmp_path, "node")
    client_cert, _client_key = _pair(tmp_path, "client")

    assert (
        main(
            [
                "--store",
                str(tmp_path / "keys"),
                "--logical",
                "router",
                "--cert",
                str(cert),
                "--key",
                str(key),
                "--etcd-client-cert",
                str(client_cert),
            ]
        )
        == 2
    )


def test_a_bad_client_pair_leaves_no_partial_identity(tmp_path):
    cert, key = _pair(tmp_path, "node")
    client_cert, client_key = _pair(tmp_path, "client-a")
    _other_cert, other_key = _pair(tmp_path, "client-b")
    store_dir = tmp_path / "keys"
    args = [
        "--store",
        str(store_dir),
        "--logical",
        "router",
        "--cert",
        str(cert),
        "--key",
        str(key),
    ]

    assert (
        main(
            args
            + [
                "--etcd-client-cert",
                str(client_cert),
                "--etcd-client-key",
                str(other_key),
            ]
        )
        == 2
    )
    assert not store_dir.exists()

    with NodeKeyStore.open(str(store_dir)) as opened:
        assert opened.has(node_identity_record("router")) is False
        assert opened.has(etcd_client_record("router")) is False

    assert (
        main(
            args
            + [
                "--etcd-client-cert",
                str(client_cert),
                "--etcd-client-key",
                str(client_key),
            ]
        )
        == 0
    )

"""The standalone vault that holds a node's identities."""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from security_gateway.vault.certificates import (
    CertificateError,
    NodeCredentials,
    load_identity_pem,
)
from security_gateway.vault.etcd import EtcdConfig
from security_gateway.vault.key_store import (
    MissingNodeIdentity,
    NodeKeyStore,
    etcd_client_record,
    node_identity_record,
)


def _pair(cn: str, key=None) -> tuple[bytes, bytes]:
    key = key or ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc))
        .not_valid_after(datetime.now(timezone.utc))
        .sign(key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )


def test_a_provisioned_identity_round_trips(tmp_path):
    cert, key = _pair("node-a")
    with NodeKeyStore.open(str(tmp_path / "keys")) as store:
        record = node_identity_record("router")
        store.put(record, cert, key)

        assert store.has(record) is True
        stored_cert, stored_key = store.credentials(record)
        assert stored_cert == cert
        assert stored_key == key

        identity = load_identity_pem("node-a", stored_cert, stored_key)
        assert identity.cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[
            0
        ].value == "node-a"


def test_the_client_record_is_separate(tmp_path):
    node_cert, node_key = _pair("node")
    client_cert, client_key = _pair("client")
    with NodeKeyStore.open(str(tmp_path / "keys")) as store:
        store.put(node_identity_record("router"), node_cert, node_key)
        store.put(etcd_client_record("router"), client_cert, client_key)

        assert store.credentials(node_identity_record("router")) == (
            node_cert,
            node_key,
        )
        assert store.credentials(etcd_client_record("router")) == (
            client_cert,
            client_key,
        )


def test_a_missing_record_is_a_clear_error(tmp_path):
    with NodeKeyStore.open(str(tmp_path / "keys")) as store:
        with pytest.raises(MissingNodeIdentity, match="node_identity"):
            store.credentials(node_identity_record("router"))
        assert store.has(node_identity_record("router")) is False


def test_a_mismatched_pair_is_refused(tmp_path):
    cert, _key = _pair("node")
    _other_cert, other_key = _pair("node")
    with NodeKeyStore.open(str(tmp_path / "keys")) as store:
        with pytest.raises(CertificateError, match="not a pair"):
            store.put(node_identity_record("router"), cert, other_key)
        assert store.has(node_identity_record("router")) is False


def test_an_rsa_etcd_client_certificate_is_accepted(tmp_path):
    """Transport TLS may use RSA; only node sealing needs ECDSA."""
    node_cert, node_key = _pair("node")
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    client_cert, client_key = _pair("client", rsa_key)
    with NodeKeyStore.open(str(tmp_path / "keys")) as store:
        store.put(node_identity_record("router"), node_cert, node_key)
        store.put(etcd_client_record("router"), client_cert, client_key)

        assert store.credentials(etcd_client_record("router")) == (
            client_cert,
            client_key,
        )


def test_a_mismatched_etcd_client_pair_is_refused(tmp_path):
    client_cert, _client_key = _pair("client")
    _other_cert, other_key = _pair("other")
    with NodeKeyStore.open(str(tmp_path / "keys")) as store:
        with pytest.raises(CertificateError, match="not a pair"):
            store.put(etcd_client_record("router"), client_cert, other_key)
        assert store.has(etcd_client_record("router")) is False


def test_the_node_identity_still_requires_ecdsa(tmp_path):
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert, key = _pair("node", rsa_key)
    with NodeKeyStore.open(str(tmp_path / "keys")) as store:
        with pytest.raises(CertificateError, match="ECDSA"):
            store.put(node_identity_record("router"), cert, key)
        assert store.has(node_identity_record("router")) is False


def test_the_store_persists_across_opens(tmp_path):
    cert, key = _pair("node")
    path = str(tmp_path / "keys")
    with NodeKeyStore.open(path) as store:
        store.put(node_identity_record("router"), cert, key)
    with NodeKeyStore.open(path) as store:
        assert store.credentials(node_identity_record("router")) == (cert, key)


def test_the_vault_reads_its_identity_from_the_store(tmp_path):
    cert, key = _pair("node")
    client_cert, client_key = _pair("client")
    store_dir = tmp_path / "keys"
    with NodeKeyStore.open(str(store_dir)) as store:
        store.put(node_identity_record("router"), cert, key)
        store.put(etcd_client_record("router"), client_cert, client_key)

    etcd = EtcdConfig(
        endpoints=("http://127.0.0.1:2379",), node_id="node", node=NodeCredentials()
    )
    cfg = SimpleNamespace(
        etcd=etcd,
        node_key_store=SimpleNamespace(
            data_dir=str(store_dir), logical_name="router"
        ),
    )

    from security_gateway.vault.vault import _load_node_key_store

    _load_node_key_store(cfg)

    assert etcd.node.cert_pem == cert
    assert etcd.node.key_pem == key
    assert etcd.tls is not None
    assert etcd.tls.client_cert_pem == client_cert
    assert etcd.tls.client_key_pem == client_key

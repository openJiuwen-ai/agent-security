"""Provisioning writes what the runtime later reads."""

from __future__ import annotations

from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from security_gateway.vault.key_store import (
    NodeKeyStore,
    etcd_client_record,
    node_identity_record,
)
from security_gateway.vault.provision import main


def _pair(directory, name: str):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc))
        .not_valid_after(datetime.now(timezone.utc))
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / f"{name}.pem"
    key_path = directory / f"{name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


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

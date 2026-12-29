# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Exercise AgentOS range and watch through HTTP, HTTPS and mTLS loopback endpoints."""

import asyncio
import ipaddress
import json
import ssl
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from jiuwenbox.server.etcd_sync import (
    ETCD_ENDPOINTS_ENV,
    ETCD_TLS_CA_ENV,
    ETCD_TLS_CERT_ENV,
    ETCD_TLS_KEY_ENV,
)
from jiuwenbox.server.etcd_sync.client import EtcdError, etcd_tls_from_env
from jiuwenbox.server.etcd_sync.service import PolicySyncService

_HOST = str(ipaddress.ip_address(0x7F000001))
_TLS_KEYS = (ETCD_TLS_CA_ENV, ETCD_TLS_CERT_ENV, ETCD_TLS_KEY_ENV)


@pytest.fixture(autouse=True)
def agentos(monkeypatch):
    monkeypatch.setenv("JIUWENBOX_RUNTIME_PROFILE", "agentos")
    monkeypatch.setenv(ETCD_ENDPOINTS_ENV, "https://etcd.example.test")
    for key in _TLS_KEYS:
        monkeypatch.delenv(key, raising=False)


def test_tls_is_optional_and_scoped_to_agentos(monkeypatch):
    assert PolicySyncService.from_env(None).enabled
    monkeypatch.setenv(ETCD_TLS_CA_ENV, "missing")
    with pytest.raises(EtcdError, match="together"):
        PolicySyncService.from_env(None)
    monkeypatch.setenv("JIUWENBOX_RUNTIME_PROFILE", "personal")
    assert not PolicySyncService.from_env(None).enabled


def test_no_plaintext_fallback_or_unreadable_cert(monkeypatch, tmp_path):
    for name in _TLS_KEYS:
        monkeypatch.setenv(name, str(tmp_path / name))
    with pytest.raises(EtcdError, match="Cannot load"):
        PolicySyncService.from_env(None)
    monkeypatch.setenv(ETCD_ENDPOINTS_ENV, "https://one.test,http://two.test")
    with pytest.raises(EtcdError, match="HTTPS"):
        PolicySyncService.from_env(None)


def _issue(tmp_path, name, issuer=None):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer[0].subject if issuer else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=issuer is None, path_length=None), critical=True)
    )
    if issuer:
        identifier = x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer[1].public_key())
        builder = builder.add_extension(identifier, critical=False)
    else:
        identifier = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
        builder = builder.add_extension(identifier, critical=False)
        usage = x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
            encipher_only=False, decipher_only=False,
        )
        builder = builder.add_extension(usage, critical=True)
    if name == "server":
        san = x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(_HOST))])
        builder = builder.add_extension(san, critical=False)
    cert = builder.sign(issuer[1] if issuer else key, hashes.SHA256())
    pem = serialization.Encoding.PEM
    (tmp_path / name).write_bytes(cert.public_bytes(pem))
    if issuer:
        (tmp_path / f"{name}.key").write_bytes(
            key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        )
    return cert, key


@pytest.mark.asyncio
@pytest.mark.parametrize("transport", ["http", "https", "mtls"])
async def test_agentos_range_and_watch_after_restart(monkeypatch, tmp_path, transport):
    monkeypatch.setenv("NO_PROXY", "*")
    context = None
    expected_peer = None
    if transport != "http":
        ca = _issue(tmp_path, "ca")
        _issue(tmp_path, "server", ca)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(tmp_path / "server", tmp_path / "server.key")
        context.load_verify_locations(cafile=tmp_path / "ca")
        if transport == "mtls":
            context.verify_mode = ssl.CERT_REQUIRED
            client_cert, _ = _issue(tmp_path, "client", ca)
            expected_peer = client_cert.public_bytes(serialization.Encoding.DER)
            for key, filename in zip(_TLS_KEYS, ("ca", "client", "client.key"), strict=True):
                monkeypatch.setenv(key, str(tmp_path / filename))
        else:
            context.verify_mode = ssl.CERT_OPTIONAL
            monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "ca"))
    requests = asyncio.Queue()

    async def handle(reader, writer):
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            tls = writer.get_extra_info("ssl_object")
            peer = tls.getpeercert(binary_form=True) if tls else None
            requests.put_nowait((head.split()[1], peer))
            body = json.dumps({"header": {"revision": "3"}}).encode() + b"\n"
            writer.write(
                b"HTTP/1.1 200 OK\r\nConnection: close\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode() + body
            )
            await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(handle, _HOST, 0, ssl=context)
    async with server:
        scheme = "https" if context else "http"
        endpoint = f"{scheme}://{_HOST}:{server.sockets[0].getsockname()[1]}"
        monkeypatch.setenv(ETCD_ENDPOINTS_ENV, endpoint)
        verify = etcd_tls_from_env([endpoint])
        if transport == "mtls":
            assert verify.check_hostname and verify.verify_mode == ssl.CERT_REQUIRED
            assert verify.minimum_version >= ssl.TLSVersion.TLSv1_2
        else:
            assert verify is None
        service = PolicySyncService.from_env(None)
        for _ in range(2):
            await service.start()
            try:
                for path in (b"/v3/kv/range", b"/v3/watch"):
                    assert await asyncio.wait_for(requests.get(), 5) == (path, expected_peer)
            finally:
                await service.stop()

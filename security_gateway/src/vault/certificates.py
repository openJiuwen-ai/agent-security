"""The vault's certificate material, split by the role each file plays.

A deployment can involve four different certificates, and confusing them
is the failure this module exists to prevent:

* the CA that signs the etcd *server's* certificate,
* the client certificate and key the node presents *to* etcd,
* the node certificate and key it uses as its handover identity,
* the CA or the fingerprint pins that decide which node certificates
  may receive the fleet's key.

They are deliberately separate: a TLS-terminating proxy means the etcd
client certificate is not the node's identity, and the CA that signs the
etcd server is not necessarily the CA that signs the node certificates.

Every type here keeps explicit paths. There is no ``tls_dir`` or
``identity_dir`` convention: the caller names each file, and a missing
one is an error rather than a guess.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .clusterdek import Anchor, new_anchor, new_roster_anchor, public_key_of

__all__ = [
    "CertificateError",
    "Identity",
    "NodeCredentials",
    "PeerTrust",
    "TransportTLS",
    "anchor_for",
    "load_identity",
    "load_identity_pem",
    "validate_tls_client_pem",
]


class CertificateError(ValueError):
    """The certificate material is incomplete or inconsistent."""


@dataclass(frozen=True)
class TransportTLS:
    """The TLS material for the etcd connection.

    ``server_ca_file`` authenticates the etcd server. The client pair
    authenticates this node to etcd and is optional: a deployment that
    only validates the server names the CA alone. When the pair is used,
    both files are required - a certificate without its key (or the
    reverse) would silently fall back to plaintext.
    """

    #: The CA that signed the etcd server's certificate.
    server_ca_file: str = ""

    #: The certificate this node presents to etcd.
    client_cert_file: str = ""

    #: The private key that belongs to :attr:`client_cert_file`.
    client_key_file: str = ""

    #: The client certificate, when it comes from the node key store.
    client_cert_pem: bytes = b""

    #: The client key, when it comes from the node key store.
    client_key_pem: bytes = b""

    def configured(self) -> bool:
        """Whether any TLS material was named."""
        return bool(
            self.server_ca_file
            or self.client_cert_file
            or self.client_key_file
            or self.client_cert_pem
            or self.client_key_pem
        )

    def client_configured(self) -> bool:
        """Whether a client certificate or key was named."""
        return bool(
            self.client_cert_file or self.client_key_file
            or self.client_cert_pem or self.client_key_pem
        )

    def mtls_configured(self) -> bool:
        """Whether a verified server CA comes with a complete client pair."""
        has_cert = bool(self.client_cert_file or self.client_cert_pem)
        has_key = bool(self.client_key_file or self.client_key_pem)
        return bool(self.server_ca_file.strip()) and has_cert and has_key

    def validate(self) -> None:
        """Refuse a client certificate without its key, or the reverse."""
        has_cert = bool(self.client_cert_file or self.client_cert_pem)
        has_key = bool(self.client_key_file or self.client_key_pem)
        if has_cert != has_key:
            raise CertificateError(
                "vault: etcd.tls.client_cert_file and etcd.tls.client_key_file "
                "must be set together"
            )
        if has_cert and not self.server_ca_file:
            raise CertificateError(
                "vault: etcd.tls.client_cert_file/client_key_file require "
                "etcd.tls.server_ca_file"
            )


@dataclass(frozen=True)
class NodeCredentials:
    """The keypair this node answers handover requests under.

    It is the node's own identity, not the etcd client certificate. Both
    files are required together; naming neither leaves cluster mode
    without an identity, which the caller must reject explicitly.
    """

    #: The node certificate the roster vouches for.
    cert_file: str = ""

    #: The private key that belongs to :attr:`cert_file`.
    key_file: str = ""

    #: The node certificate, when it comes from the node key store.
    cert_pem: bytes = b""

    #: The node key, when it comes from the node key store.
    key_pem: bytes = b""

    def configured(self) -> bool:
        """Whether any identity material was named."""
        return bool(self.cert_file or self.key_file or self.cert_pem or self.key_pem)

    def validate(self) -> None:
        """Refuse a certificate without its key, or the reverse."""
        has_cert = bool(self.cert_file or self.cert_pem)
        has_key = bool(self.key_file or self.key_pem)
        if has_cert != has_key:
            raise CertificateError(
                "vault: cluster.node_cert_file and cluster.node_key_file "
                "must be set together"
            )

    def load(self, node_id: str) -> "Identity":
        """Load the pair as the identity this node answers under."""
        self.validate()
        if self.cert_pem or self.key_pem:
            return load_identity_pem(node_id, self.cert_pem, self.key_pem)
        return load_identity(node_id, self.cert_file, self.key_file)


@dataclass(frozen=True)
class PeerTrust:
    """Which node certificates may receive the fleet's key.

    Either a CA that signs them, or a list of SHA-256 fingerprints. The
    two are alternatives; naming both is an error.
    """

    #: The CA that signs the fleet's node certificates.
    ca_file: str = ""

    #: The certificates the key may be handed to, by SHA-256 fingerprint.
    fingerprints: tuple[str, ...] = dataclasses.field(default_factory=tuple)

    #: Explicitly trust the etcd roster instead of a node CA or pin list.
    #: Requires etcd mutual TLS on https:// endpoints.
    trust_roster: bool = False

    def configured(self) -> bool:
        """Whether the trust anchor names anything."""
        return bool(self.ca_file or self.fingerprints or self.trust_roster)

    def validate(self) -> None:
        """Refuse competing trust sources."""
        if self.ca_file and self.fingerprints:
            raise CertificateError(
                "vault: cluster.node_ca_file and cluster.trusted_peer_fingerprints "
                "are alternatives; set exactly one"
            )
        if self.trust_roster and (self.ca_file or self.fingerprints):
            raise CertificateError(
                "vault: cluster.trust_roster is an alternative to "
                "cluster.node_ca_file and cluster.trusted_peer_fingerprints; "
                "set exactly one"
            )

    def anchor(self) -> Anchor | None:
        """Build the anchor, or ``None`` when nothing was configured."""
        self.validate()
        if self.trust_roster:
            return new_roster_anchor()
        return anchor_for(self.ca_file, list(self.fingerprints))


@dataclass(frozen=True)
class Identity:
    """A node's wrapping keypair."""

    #: The identity this node answers requests under.
    node_id: str = ""

    #: The private half. It never leaves this process.
    private: ec.EllipticCurvePrivateKey | None = None

    #: The public half.
    public: ec.EllipticCurvePublicKey | None = None

    #: The node certificate the roster vouches for.
    cert: x509.Certificate | None = None


def load_identity(node_id: str, cert_file: str, key_file: str) -> Identity:
    """Read a node's wrapping keypair from its node certificate."""
    if not cert_file or not key_file:
        raise CertificateError(
            "vault: a node certificate and key are required to seal the fleet's key to this node"
        )
    try:
        cert_pem = Path(cert_file).read_bytes()
    except OSError as exc:
        raise CertificateError(f"vault: load the node keypair: {exc}") from exc
    try:
        key_pem = Path(key_file).read_bytes()
    except OSError as exc:
        raise CertificateError(f"vault: load the node keypair: {exc}") from exc
    return load_identity_pem(node_id, cert_pem, key_pem, key_name=key_file)


def load_identity_pem(
    node_id: str,
    cert_pem: bytes,
    key_pem: bytes,
    *,
    key_name: str = "<memory>",
) -> Identity:
    """Build the node's wrapping keypair from PEM bytes."""
    try:
        cert = x509.load_pem_x509_certificate(cert_pem)
    except ValueError as exc:
        raise CertificateError(f"vault: parse the node certificate: {exc}") from exc
    try:
        private = serialization.load_pem_private_key(key_pem, password=None)
    except (ValueError, TypeError) as exc:
        raise CertificateError(f"vault: load the node keypair: {exc}") from exc
    if not isinstance(private, ec.EllipticCurvePrivateKey):
        raise CertificateError(
            f"vault: the node key {key_name} is {type(private).__name__}, "
            "but sealing needs ECDSA"
        )
    try:
        public = public_key_of(cert)
    except Exception as exc:
        raise CertificateError(f"vault: node certificate: {exc}") from exc
    if public.public_numbers() != private.public_key().public_numbers():
        raise CertificateError(
            "vault: the node certificate and the node key are not a pair"
        )
    return Identity(node_id=node_id, private=private, public=public, cert=cert)


def validate_tls_client_pem(
    cert_pem: bytes,
    key_pem: bytes,
    *,
    key_name: str = "<memory>",
) -> None:
    """Check that a TLS client certificate and key are a usable pair.

    Unlike the node identity, the etcd client key only has to be a
    private key TLS accepts and match the certificate; it need not be
    ECDSA (RSA client certificates are common).
    """
    try:
        cert = x509.load_pem_x509_certificate(cert_pem)
    except ValueError as exc:
        raise CertificateError(f"vault: parse the etcd client certificate: {exc}") from exc
    try:
        private = serialization.load_pem_private_key(key_pem, password=None)
    except (ValueError, TypeError) as exc:
        raise CertificateError(f"vault: load the etcd client keypair: {exc}") from exc
    try:
        cert_public = cert.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        key_public = private.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    except Exception as exc:  # noqa: BLE001 - malformed key material
        raise CertificateError(
            f"vault: the etcd client key {key_name} is not a usable TLS key: {exc}"
        ) from exc
    if cert_public != key_public:
        raise CertificateError(
            "vault: the etcd client certificate and key are not a pair"
        )


def anchor_for(ca_file: str | None, pins: list[str] | None) -> Anchor | None:
    """Build the trust anchor deciding who may hold the fleet's key.

    An anchor that *is* configured but cannot be built - an unreadable
    CA file, a malformed pin - is an error, not a missing anchor.
    """
    if not ca_file and not pins:
        return None
    return new_anchor(ca_file, pins)

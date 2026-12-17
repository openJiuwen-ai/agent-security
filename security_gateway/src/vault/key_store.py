"""The node's own key store.

A node's handover identity and its etcd client credentials are files the
deployment provisions, not secrets the vault's records carry. They still
need to be protected at rest, so they live in a standalone, single-node
vault of their own: the *node key store*.

The store is node-scoped and shared by every logical vault on the node.
Each logical vault gets its own records, named after it:

* ``<logical>/node_identity`` - the node certificate and private key it
  answers handover requests under;
* ``<logical>/etcd_client`` - optionally, the client certificate and key
  it presents to etcd.

The store is opened before any cluster vault, and the runtime only reads
it. Provisioning writes the records; see :mod:`security_gateway.vault.provision`.
"""

from __future__ import annotations

from .certificates import (
    CertificateError,
    load_identity_pem,
    validate_tls_client_pem,
)
from .errors import VaultError
from .schema import FieldDef, Schema, Type
from .vault import Config as VaultConfig
from .vault import Vault

__all__ = [
    "KEY_STORE_SCHEMA",
    "MissingNodeIdentity",
    "NodeKeyStore",
    "etcd_client_record",
    "node_identity_record",
    "validate_material",
]

KEY_STORE_SCHEMA = Schema(
    version=1,
    fields=[
        FieldDef(name="certificate", type=Type.BYTES, encrypted=True),
        FieldDef(name="private_key", type=Type.BYTES, encrypted=True),
    ],
)


class MissingNodeIdentity(VaultError):
    """The node key store has no record for a logical vault."""

    code = "missing_node_identity"


def _logical_name(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("vault: the logical vault name must not be empty")
    if value.startswith("/") or value.endswith("/") or "//" in value:
        raise ValueError("vault: the logical vault name must not contain empty segments")
    return value.strip()


def node_identity_record(logical: str) -> str:
    """The record id holding a logical vault's handover identity."""
    return f"{_logical_name(logical)}/node_identity"


def etcd_client_record(logical: str) -> str:
    """The record id holding a logical vault's etcd client certificate."""
    return f"{_logical_name(logical)}/etcd_client"


def validate_material(record: str, certificate: bytes, private_key: bytes) -> None:
    """Validate a record's pair the way :meth:`NodeKeyStore.put` will.

    The node identity is a sealing key and must be ECDSA; the etcd client
    certificate is transport TLS and may use any key type TLS accepts.
    """
    if not isinstance(certificate, bytes) or not isinstance(private_key, bytes):
        raise TypeError("vault: key store material must be bytes")
    try:
        if record.endswith("/etcd_client"):
            validate_tls_client_pem(certificate, private_key, key_name=record)
        else:
            load_identity_pem("provisioning", certificate, private_key, key_name=record)
    except CertificateError as exc:
        raise CertificateError(f"vault: key store {record!r}: {exc}") from exc


class NodeKeyStore:
    """The standalone vault holding this node's identities."""

    def __init__(self, vault: Vault) -> None:
        self._vault = vault

    @classmethod
    def open(cls, data_dir: str) -> "NodeKeyStore":
        return cls(Vault.open(VaultConfig(data_dir=data_dir), KEY_STORE_SCHEMA))

    def close(self) -> None:
        self._vault.close()

    def __enter__(self) -> "NodeKeyStore":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def put(self, record: str, certificate: bytes, private_key: bytes) -> None:
        """Provision one identity, validating that the pair belongs together."""
        validate_material(record, certificate, private_key)
        from .record import Record, Value

        self._vault.put(
            Record(
                id=record,
                fields={
                    "certificate": Value.new_bytes(certificate),
                    "private_key": Value.new_bytes(private_key),
                },
            )
        )

    def credentials(self, record: str) -> tuple[bytes, bytes]:
        """Return ``(certificate, private_key)``, or a clear missing error."""
        try:
            stored = self._vault.get(record)
        except Exception as exc:  # noqa: BLE001 - remapped to a store error
            from .errors import NotFoundError

            if isinstance(exc, NotFoundError):
                raise MissingNodeIdentity(
                    f"vault: the node key store has no {record!r}; provision it "
                    "before starting a cluster vault"
                ) from exc
            raise
        return (
            stored.get("certificate").as_bytes(),
            stored.get("private_key").as_bytes(),
        )

    def has(self, record: str) -> bool:
        """Whether a record was provisioned."""
        try:
            self._vault.get(record)
        except Exception as exc:  # noqa: BLE001
            from .errors import NotFoundError

            if isinstance(exc, NotFoundError):
                return False
            raise
        return True

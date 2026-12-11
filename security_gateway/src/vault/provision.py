"""Write a node's identity into its key store.

The runtime only reads the node key store. Provisioning is a separate,
write-only step so a compromised running service cannot mint its own
identity:

    python -m security_gateway.vault.provision \
        --store /var/lib/security-gateway/node-keys \
        --logical router \
        --cert /etc/security-gateway/node.pem \
        --key /etc/security-gateway/node.key

The etcd client certificate is optional and goes in a second record.
Replacing an existing record requires ``--force``.
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from .certificates import CertificateError
from .errors import VaultError
from .key_store import (
    MissingNodeIdentity,
    NodeKeyStore,
    etcd_client_record,
    node_identity_record,
    validate_material,
)

__all__ = ["main"]

_log = logging.getLogger(__name__)


def _read(path: str, what: str) -> bytes:
    try:
        return Path(path).read_bytes()
    except OSError as exc:
        raise ValueError(f"read {what} {path!r}: {exc}") from exc


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(format="%(message)s", level=logging.ERROR)
    parser = argparse.ArgumentParser(
        prog="python -m security_gateway.vault.provision",
        description="Provision a node identity into a standalone key store.",
    )
    parser.add_argument("--store", required=True, help="the key store's data directory")
    parser.add_argument("--logical", required=True, help="the logical vault's name")
    parser.add_argument("--cert", required=True, help="the node certificate (PEM)")
    parser.add_argument("--key", required=True, help="the node private key (PEM)")
    parser.add_argument("--etcd-client-cert", help="optional etcd client certificate")
    parser.add_argument("--etcd-client-key", help="optional etcd client private key")
    parser.add_argument(
        "--force",
        action="store_true",
        help="replace an identity that is already provisioned",
    )
    args = parser.parse_args(argv)

    try:
        node_record = node_identity_record(args.logical)
        client_record = etcd_client_record(args.logical)
        node_cert = _read(args.cert, "node certificate")
        node_key = _read(args.key, "node key")
        if bool(args.etcd_client_cert) != bool(args.etcd_client_key):
            raise ValueError(
                "--etcd-client-cert and --etcd-client-key must be given together"
            )
        client_cert = (
            _read(args.etcd_client_cert, "etcd client certificate")
            if args.etcd_client_cert
            else b""
        )
        client_key = (
            _read(args.etcd_client_key, "etcd client key")
            if args.etcd_client_key
            else b""
        )
        # Validate every pair before writing anything, so a bad client
        # key cannot leave half the identity provisioned.
        validate_material(node_record, node_cert, node_key)
        if client_cert:
            validate_material(client_record, client_cert, client_key)

        with NodeKeyStore.open(args.store) as store:
            if not args.force and store.has(node_record):
                raise ValueError(
                    f"node identity {node_record!r} is already provisioned; "
                    "pass --force to replace it"
                )
            if client_cert and not args.force and store.has(client_record):
                raise ValueError(
                    f"etcd client identity {client_record!r} is already "
                    "provisioned; pass --force to replace it"
                )
            store.put(node_record, node_cert, node_key)
            if client_cert:
                store.put(client_record, client_cert, client_key)
    except (ValueError, VaultError, CertificateError, MissingNodeIdentity) as exc:
        _log.error("provision: %s", exc)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

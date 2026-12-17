"""A new node cannot declare a schema the cluster is not on."""

from __future__ import annotations

import os
import uuid

import pytest

from security_gateway.vault import Config, Record, Schema, Type, Vault, Value
from security_gateway.vault.certificates import NodeCredentials, PeerTrust
from security_gateway.vault.etcd import EtcdConfig
from security_gateway.vault.errors import SchemaMismatchError
from security_gateway.vault.schema import FieldDef

from ._etcd import drop_namespace
from .test_etcd_smoke import _identity

pytestmark = pytest.mark.skipif(
    not os.environ.get("CRED_ROUTER_ETCD_ENDPOINT"),
    reason="set CRED_ROUTER_ETCD_ENDPOINT",
)


def _schema(version: int) -> Schema:
    fields = [FieldDef(name="secret", type=Type.BYTES, encrypted=True)]
    if version > 1:
        fields.append(FieldDef(name="extra", type=Type.STRING, encrypted=False))
    return Schema(version=version, fields=fields)


def _cfg(directory, cert, key, pin, namespace, node_id="schema-node-a"):
    return Config(
        data_dir=str(directory),
        multi_process=True,
        etcd=EtcdConfig(
            endpoints=(os.environ["CRED_ROUTER_ETCD_ENDPOINT"],),
            namespace=namespace,
            node_id=node_id,
            node=NodeCredentials(cert_file=str(cert), key_file=str(key)),
            trust=PeerTrust(ca_file="", fingerprints=(pin,)),
            fetch_timeout=2.0,
        ),
    )


def test_a_fresh_node_cannot_declare_a_newer_schema(tmp_path):
    cert, key, pin = _identity(tmp_path)
    namespace = "schema-" + uuid.uuid4().hex[:12]
    try:
        first = Vault.open(
            _cfg(tmp_path / "first", cert, key, pin, namespace), _schema(1)
        )
        try:
            first.put(
                Record(id="one", fields={"secret": Value.new_bytes(b"x")})
            )
        finally:
            first.close()

        with pytest.raises(SchemaMismatchError, match="cluster is on schema v1"):
            Vault.open(
                _cfg(
                    tmp_path / "second",
                    cert,
                    key,
                    pin,
                    namespace,
                    node_id="schema-node-b",
                ),
                _schema(2),
            )

        existing = Vault.open(
            _cfg(tmp_path / "first", cert, key, pin, namespace), _schema(1)
        )
        try:
            assert existing.get("one").get("secret").as_bytes() == b"x"
        finally:
            existing.close()
    finally:
        drop_namespace(os.environ["CRED_ROUTER_ETCD_ENDPOINT"], namespace)


def test_a_node_id_with_a_separator_is_refused(tmp_path):
    from security_gateway.vault.errors import InvalidError
    from security_gateway.vault.etcdstore.errors import InvalidValueError

    cert, key, pin = _identity(tmp_path)
    namespace = "nodeid-" + uuid.uuid4().hex[:12]
    cfg = _cfg(tmp_path / "bad", cert, key, pin, namespace)
    cfg.etcd.node_id = "node/a"
    try:
        with pytest.raises((InvalidValueError, InvalidError)):
            Vault.open(cfg, _schema(1))
    finally:
        drop_namespace(os.environ["CRED_ROUTER_ETCD_ENDPOINT"], namespace)

"""The close guard and the cluster-wide schema watermark."""

from __future__ import annotations

import posixpath
import random
import uuid
from types import SimpleNamespace

import pytest

from security_gateway.vault import Config, FieldDef, Record, Schema, Type, Vault, Value
from security_gateway.vault.errors import (
    ClosedError,
    SchemaMismatchError,
    StoreNotReadyError,
)
from security_gateway.vault.etcdstore.protocol import KVValue, TxnResult


def _schema(version: int = 1) -> Schema:
    return Schema(
        version=version,
        fields=[FieldDef(name="secret", type=Type.BYTES, encrypted=True)],
    )


class FakeKV:
    def __init__(self):
        self.values: dict[str, bytes] = {}

    def get(self, key: str):
        value = self.values.get(key)
        if value is None:
            return None
        return KVValue(key=key.encode("utf-8"), value=value, mod_revision=1)

    def transaction(self, compare, success, failure=()):
        for condition in compare:
            if condition.target == "create" and condition.key in self.values:
                return TxnResult(succeeded=False)
        for operation in success:
            self.values[operation.key] = operation.value
        return TxnResult(succeeded=True, revision=1)


class FakeStore:
    def __init__(self, kv: FakeKV, schema_version: int | None = None):
        self.kv = kv
        self.schema_version = schema_version

    def list_records(self, limit: int = 0):
        if self.schema_version is None:
            return [], 1
        record = SimpleNamespace(entry=SimpleNamespace(schema_version=self.schema_version))
        return [record][:limit or 1], 1


class FakeAuthority:
    def __init__(self, kv: FakeKV, schema_version: int | None = None):
        self.ns = "cluster"
        self.store = FakeStore(kv, schema_version)

    def close(self) -> None:
        pass


def _open(tmp_path, version: int) -> Vault:
    return Vault.open(Config(data_dir=str(tmp_path)), _schema(version))


def test_get_after_close_raises_the_vault_error(tmp_path):
    vault = _open(tmp_path, 1)
    vault.close()

    with pytest.raises(ClosedError, match="closed"):
        vault.get("record")


def test_the_first_node_publishes_the_schema_watermark(tmp_path):
    vault = _open(tmp_path, 1)
    kv = FakeKV()
    vault.authority = FakeAuthority(kv)
    declared = _schema(1)
    try:
        vault.validate_cluster_schema(declared, [], {}, declared.hash())
    finally:
        vault.close()

    assert len(kv.values) == 1


def test_a_newer_node_is_refused_by_the_watermark(tmp_path):
    first = _open(tmp_path / "first", 1)
    kv = FakeKV()
    first.authority = FakeAuthority(kv)
    try:
        first.validate_cluster_schema(_schema(1), [], {}, _schema(1).hash())
    finally:
        first.close()

    second = _open(tmp_path / "second", 2)
    second.authority = FakeAuthority(kv)
    try:
        with pytest.raises(SchemaMismatchError, match="cluster is on schema v1"):
            second.validate_cluster_schema(_schema(2), [], {}, _schema(2).hash())
    finally:
        second.close()


def test_records_without_a_watermark_pin_the_schema(tmp_path):
    vault = _open(tmp_path, 2)
    kv = FakeKV()
    vault.authority = FakeAuthority(kv, schema_version=1)
    try:
        with pytest.raises(SchemaMismatchError, match="cluster holds records"):
            vault.validate_cluster_schema(_schema(2), [], {}, _schema(2).hash())
    finally:
        vault.close()


def test_a_watermark_race_loses_to_the_existing_value(tmp_path):
    vault = _open(tmp_path, 2)
    kv = FakeKV()
    # The other node created v1 between this node's read and its CAS.
    kv.values["/security_gateway/cluster/schema"] = (
        b'{"definition":"{}","hash":"x","version":1}'
    )
    vault.authority = FakeAuthority(kv)
    try:
        with pytest.raises(SchemaMismatchError, match="cluster is on schema v1"):
            vault.validate_cluster_schema(_schema(2), [], {}, _schema(2).hash())
    finally:
        vault.close()


def test_node_keys_refuse_a_segment_break():
    from security_gateway.vault.clusterkey.authority import handover_req_key, node_key
    from security_gateway.vault.etcdstore.errors import InvalidValueError

    for bad in ("node/a", "node a", "node\tb", "node\x00c", ""):
        with pytest.raises(InvalidValueError):
            node_key("cluster", bad)
        with pytest.raises(InvalidValueError):
            handover_req_key("cluster", bad, "nonce")

    assert node_key("cluster", "node-a") == "/security_gateway/cluster/nodes/node-a"


class RaceKV(FakeKV):
    """The first read sees no watermark; the CAS loses to another node."""

    def __init__(self):
        super().__init__()
        self.cas_attempted = False

    def get(self, key: str):
        if not self.cas_attempted:
            return None
        return super().get(key)

    def transaction(self, compare, success, failure=()):
        self.cas_attempted = True
        return TxnResult(succeeded=False)


def test_a_watermark_race_hits_the_cas_loser_path(tmp_path):
    vault = _open(tmp_path, 2)
    kv = RaceKV()
    kv.values["/security_gateway/cluster/schema"] = (
        b'{"definition":"{}","hash":"x","version":1}'
    )
    vault.authority = FakeAuthority(kv)
    try:
        with pytest.raises(SchemaMismatchError, match="cluster is on schema v1"):
            vault.validate_cluster_schema(_schema(2), [], {}, _schema(2).hash())
    finally:
        vault.close()
    assert kv.cas_attempted is True


def test_a_local_upgrade_is_still_refused_with_a_watermark(tmp_path):
    from security_gateway.vault.store import read_schema_entries

    watermark = _open(tmp_path / "watermark", 2)
    kv = FakeKV()
    watermark.authority = FakeAuthority(kv)
    watermark.validate_cluster_schema(_schema(2), [], {}, _schema(2).hash())
    watermark.close()

    local = _open(tmp_path / "local", 1)
    entries = read_schema_entries(local.db)
    local.authority = FakeAuthority(kv)
    try:
        with pytest.raises(SchemaMismatchError, match="local store is schema v1"):
            local.validate_cluster_schema(
                _schema(2), entries, {}, _schema(2).hash()
            )
    finally:
        local.close()


def test_a_local_store_newer_than_the_declaration_is_refused(tmp_path):
    from security_gateway.vault.store import read_schema_entries

    local = _open(tmp_path, 3)
    entries = read_schema_entries(local.db)
    local.authority = FakeAuthority(FakeKV())
    try:
        with pytest.raises(SchemaMismatchError, match="data is newer"):
            local.validate_cluster_schema(_schema(2), entries, {}, _schema(2).hash())
    finally:
        local.close()


def test_reload_after_close_is_a_vault_error(tmp_path):
    vault = _open(tmp_path, 1)
    vault.close()
    with pytest.raises(ClosedError, match="closed"):
        vault.reload_snapshot()


def test_a_malformed_watermark_is_refused(tmp_path):
    vault = _open(tmp_path, 1)
    kv = FakeKV()
    kv.values["/security_gateway/cluster/schema"] = b"not json"
    vault.authority = FakeAuthority(kv)
    try:
        with pytest.raises(SchemaMismatchError, match="not readable"):
            vault.validate_cluster_schema(_schema(1), [], {}, _schema(1).hash())
    finally:
        vault.close()


def test_a_watermark_hash_mismatch_is_refused(tmp_path):
    vault = _open(tmp_path, 1)
    kv = FakeKV()
    kv.values["/security_gateway/cluster/schema"] = (
        b'{"definition":"{}","hash":"x","version":1}'
    )
    vault.authority = FakeAuthority(kv)
    try:
        with pytest.raises(SchemaMismatchError, match="does not match"):
            vault.validate_cluster_schema(_schema(1), [], {}, _schema(1).hash())
    finally:
        vault.close()


def test_existing_records_at_the_declared_version_are_accepted(tmp_path):
    vault = _open(tmp_path, 1)
    kv = FakeKV()
    vault.authority = FakeAuthority(kv, schema_version=1)
    try:
        vault.validate_cluster_schema(_schema(1), [], {}, _schema(1).hash())
    finally:
        vault.close()
    assert len(kv.values) == 1


def test_public_writers_and_readers_after_close_are_refused(tmp_path):
    vault = _open(tmp_path, 1)
    vault.close()
    record = Record(id="x", fields={"secret": Value.new_bytes(b"x")})
    for call in (
        lambda: vault.put(record),
        lambda: vault.delete("x"),
        lambda: vault.list(""),
        lambda: vault.status(),
    ):
        with pytest.raises(ClosedError, match="closed"):
            call()


def test_a_missing_key_is_not_reported_as_closed(tmp_path, monkeypatch):
    vault = _open(tmp_path, 1)
    vault.authority = FakeAuthority(FakeKV())
    monkeypatch.setattr(vault.keys, "cur", lambda: None)
    monkeypatch.setattr(vault.keys, "pend", lambda: None)
    try:
        with pytest.raises(StoreNotReadyError, match="no key"):
            vault.put(
                Record(id="x", fields={"secret": Value.new_bytes(b"x")})
            )
    finally:
        vault.close()


def test_node_id_fuzz_never_escapes_a_key_segment():
    from security_gateway.vault.clusterkey.authority import (
        handover_req_key,
        handover_sealed_key,
        node_key,
    )
    from security_gateway.vault.etcdstore.cluster_keys import (
        host_leader_key,
        pending_dek_key,
        presence_key,
        rotation_marker_key,
    )
    from security_gateway.vault.etcdstore.errors import InvalidValueError

    builders = (
        lambda value: node_key("ns", value),
        lambda value: presence_key("ns", value),
        lambda value: rotation_marker_key("ns", value),
        lambda value: host_leader_key("ns", value),
        lambda value: pending_dek_key("ns", 1, value),
        lambda value: handover_req_key("ns", value, "nonce"),
        lambda value: handover_sealed_key("ns", value, "nonce"),
    )
    bad_values = [
        "",
        ".",
        "..",
        "node/a",
        "node a",
        "node\tb",
        "node\nb",
        "node\x00b",
        "node\u00a0b",
    ]
    rng = random.Random(20261212)
    for _ in range(300):
        bad_values.append(
            "node" + rng.choice(["/", " ", "\t", "\n", "\x00"]) + "x"
        )
    for value in bad_values:
        for build in builders:
            with pytest.raises(InvalidValueError):
                build(value)

    for _ in range(50):
        value = str(uuid.uuid4())
        assert node_key("ns", value) == posixpath.join("/security_gateway/ns/nodes", value)
        assert node_key("ns", value).count("/") == 4

def test_a_newer_node_is_refused_before_minting(tmp_path, monkeypatch):
    from security_gateway.vault.cluster import EtcdConfig

    class FakeLeader:
        def start(self) -> None:
            pass

        def release(self) -> None:
            pass

        def stop(self) -> None:
            pass

    kv = FakeKV()
    kv.values["/security_gateway/cluster/schema"] = (
        b'{"definition":"{}","hash":"x","version":1}'
    )
    class FakeClusterAuthority(FakeAuthority):
        def generation(self) -> int:
            return 1

    authority = FakeClusterAuthority(kv)
    authority.store.leases = None
    mint_calls = []

    def fake_obtain(*args, **kwargs):
        mint_calls.append((args, kwargs))
        raise AssertionError("obtain_cluster_dek ran before schema validation")

    monkeypatch.setattr(
        "security_gateway.vault.etcd.dial_etcd", lambda cfg: authority
    )
    monkeypatch.setattr(
        "security_gateway.vault.cluster.load_cluster_identity", lambda cfg: object()
    )
    monkeypatch.setattr(
        "security_gateway.vault.cluster.cluster_anchor_for", lambda cfg: None
    )
    monkeypatch.setattr(
        "security_gateway.vault.cluster.obtain_cluster_dek", fake_obtain
    )
    monkeypatch.setattr(
        "security_gateway.vault.etcdstore.leader.acquire_host_leader",
        lambda *args, **kwargs: FakeLeader(),
    )
    cfg = Config(
        data_dir=str(tmp_path / "new"),
        multi_process=True,
        etcd=EtcdConfig(
            endpoints=("http://127.0.0.1:2379",),
            node_id="new-node",
        ),
    )
    with pytest.raises(SchemaMismatchError, match="cluster is on schema v1"):
        Vault.open(cfg, _schema(2))
    assert mint_calls == []
    assert set(kv.values) == {"/security_gateway/cluster/schema"}

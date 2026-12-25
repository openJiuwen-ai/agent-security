# security_gateway

English | [简体中文](./README_CN.md)

A Python implementation of the `credential_router` storage layer: an encrypted
field store built on a schema declared in code. It ports the Go service's
`crypto`, `platform`, and `vault` packages; the Go service itself is an external
reference and is not vendored in this repository.

The client and the LLM-gateway integration live in the consuming application;
this package provides the cryptographic primitives, the platform layer, and the
vault.

## Layout

```
src/                  the security_gateway package (package-dir maps src -> security_gateway)
  crypto/             the cryptographic primitives and the on-disk formats
  platform/           the error envelope, configuration and process-level guards
  vault/              the generic encrypted field store (schema, records, keys, rotation)
tests/
  unit/               one directory per package
```

Each package mirrors a Go package one for one. The upstream Go implementation
is a behavioral reference and is not in this repository; each Python module's
docstring records the rules and reasoning it ports, so use the docstrings and
this README as the primary reference.

## What it does

- Records are addressed by an indexed id and carry fields described by a
  `Schema` the host declares in code.
- A field is either stored as-is or encrypted under the store's data encryption
  key (DEK). The schema is authoritative; the stored bytes carry a flag that is
  cross-checked on read.
- The DEK is wrapped by a key encryption key (KEK) derived with PBKDF2 from the
  XOR of three shards: a file, SQLite, and a built-in constant. The built-in
  shard ships with the package and must be treated as public. The security
  boundary is that an attacker who obtains only the file shard or only the
  SQLite shard cannot recover the KEK; that protects against offline data
  theft, not a local privilege escalation that can read both.
- A record's fields are encoded into a `VREC` container and stored in the
  `vault_record.data` column. The schema, key metadata, and sync state live in
  `vault_schema`, `vault_key_metadata`, and `vault_sync_state`.
- DEK rotation, automatic rotation, and takeover of an interrupted rotation are
  supported. A newer schema is accepted only when the change is additive: every
  existing field keeps its type and encryption state. Renames, removals, type
  changes, or encryption changes are refused and need an explicit migration.
  The store keeps the earlier schema versions it has seen so old records stay
  readable.
- Records are keyed by id. The only bulk read is `Vault.list(prefix)`, which
  lists the records whose id starts with the prefix; there is no query-by-field
  API and no secondary index.

## Installing

```sh
pip install -e .
pip install -e '.[dev]'
```

The core package imports nothing beyond `cryptography` and `PyYAML`.

## Testing

```sh
pip install -e '.[dev]'
pytest tests -q
```

The current suite is under `tests/unit/` and covers `crypto`, `platform`, and
`vault`. The Go service's tests remain the reference for behavior that has not
been ported yet.

## Reading and writing records

```python
from security_gateway.vault import (
    Config as VaultConfig,
    FieldDef,
    Record,
    Schema,
    Type,
    Value,
    Vault,
)

schema = Schema(version=1, fields=[
    FieldDef(name="kind", type=Type.STRING),
    FieldDef(name="secret", type=Type.BYTES, encrypted=True),
])
vault = Vault.open(VaultConfig(data_dir="/var/lib/credential-router/vault"), schema)

record = Record(id="some/record/id")
record.set("kind", Value.new_string("api_key"))
record.set("secret", Value.new_bytes(b"..."))
vault.put(record)
secret = vault.get("some/record/id").get_bytes("secret")
```

## etcd and the cluster

etcd is the write authority for the vault. With no `etcd` section, the vault
is a local single-machine store.

### Client

`etcd.client` selects the backend. The only supported backend is the
`etcd3gw` optional extra; the legacy gRPC `etcd3` extra was removed because
upstream `etcd3` 0.12 ships generated code that cannot load on any
CVE-fixed protobuf runtime, which would pin protobuf to the unpatched 3.x
line (CVE-2025-4565, CVE-2026-0994):

```sh
pip install "security-gateway[etcd3gw]"   # HTTP/JSON gateway, no protobuf
```

`etcd3gw` needs the server's `/v3/*` HTTP gateway and Python 3.11+. If it is
not installed, connecting fails.

### Migrating an existing gRPC (`etcd3`) deployment

Removing the extra does not touch a running cluster, but a configuration that
still selects `etcd3` is now rejected at validation time (`Config._validate_etcd`
in `platform/config.py`) and by the dial entry (`dial_etcd` in `vault/etcd.py`),
even when the old packages are still installed. Deployments without etcd, or
already on the default `etcd3gw` backend, are not affected. For an in-place
upgrade:

1. Confirm the etcd server exposes the `/v3/*` HTTP/JSON gateway, and check
   the endpoint scheme (`http://` / `https://`) and TLS / mTLS settings; if the
   server listens for the gateway on a separate address, point `etcd.endpoints`
   at it.
2. `pip install "security-gateway[etcd3gw]"`.
3. Set `etcd.client: etcd3gw` in the configuration, or remove the key to use
   the default.
4. Keep the existing node identity, open a vault in etcd mode with the migrated
   configuration, write an isolated verification record and read it back to confirm
   cluster reads and writes, then remove the record. Do not re-run `vault.provision`
   on an existing node: it only writes the identity into the local node key store,
   exits with an error (return code 2) when the identity already exists, and never
   touches the cluster, so it is neither an upgrade step nor proof that the gateway
   can read and write the target cluster. Only a node that actually lacks an identity
   runs `vault.provision` once first, as described under *Node identity*.
5. Removing the extra does not uninstall packages that are already present.
   Check the environment with `pip list` for leftover `etcd3`, `grpcio`, and
   `protobuf<4`, and remove them once nothing else depends on them.

### Node identity

The node id is no longer configured. The first etcd-mode open generates and
persists a UUID in `<data_dir>/node-id`; losing the data directory makes the
node new. An old deployment may use `cluster.node_id` as a one-time migration
seed; once the file exists it is not read again.

The identity keypair belongs in the node key store: a standalone, single-node
vault whose path is outside every vault's data directory.

```yaml
node_key_store:
  data_dir: /var/lib/security-gateway/node-keys
  logical_name: vault
cluster:
  node_ca_file: /etc/security-gateway/node-ca.pem
```

```sh
python -m security_gateway.vault.provision \
  --store /var/lib/security-gateway/node-keys \
  --logical vault \
  --cert /etc/security-gateway/node.pem \
  --key /etc/security-gateway/node.key
```

The router's own credential vault uses `--logical credentials`. The runtime
only reads the store; it never writes it.

### The four certificate roles

| Setting | Role |
|---|---|
| `etcd.tls.server_ca_file` | Authenticates the etcd server |
| `etcd.tls.client_cert_file` / `client_key_file` | The certificate this node presents to etcd (mTLS) |
| `cluster.node_cert_file` / `node_key_file` | The node's handover identity; must be ECDSA (or supplied by `node_key_store`) |
| `cluster.node_ca_file` / `trusted_peer_fingerprints` / `trust_roster` | Which node certificates may receive the fleet key; set either the CA or the pins, or set `trust_roster: true` with etcd mTLS |

`etcd.tls.server_ca_file` may stand alone; the client certificate and key must
be set together. The node identity and the etcd client certificate are
different material and are never substituted for each other.

The cluster trust anchor may be replaced by explicit roster trust: set
`cluster.trust_roster: true` together with etcd mutual TLS
(`etcd.tls.server_ca_file` plus `client_cert_file`/`client_key_file`) and every
endpoint using `https://`. Merely configuring mTLS does not switch the trust
policy: without `trust_roster` a missing anchor is still refused. In roster
mode the node trusts a valid client-auth certificate from the etcd roster,
assuming etcd itself enforces `--client-cert-auth` and RBAC and that only
trusted fleet nodes hold etcd client certificates. Plaintext etcd and
server-only TLS still require exactly one of `cluster.node_ca_file` or
`cluster.trusted_peer_fingerprints`. `platform.Config.validate()` recognizes mTLS from the explicit `etcd.tls` files,
or from `node_key_store` when it is enabled (the vault verifies the stored
client pair when opening); when opening the vault `Config` directly, a client
pair supplied by `node_key_store` also counts.

Three configurations:

```yaml
# 1. Plaintext etcd
etcd:
  endpoints: ["http://127.0.0.1:2379"]
  namespace: credential-router
  client: etcd3gw
cluster:
  node_ca_file: /etc/security-gateway/node-ca.pem
node_key_store:
  data_dir: /var/lib/security-gateway/node-keys
```

```yaml
# 2. Server authentication only
etcd:
  endpoints: ["https://etcd.example:2379"]
  tls:
    server_ca_file: /etc/etcd/ca.pem
```

```yaml
# 3. mTLS
etcd:
  endpoints: ["https://etcd.example:2379"]
  tls:
    server_ca_file: /etc/etcd/ca.pem
    client_cert_file: /etc/etcd/client.pem
    client_key_file: /etc/etcd/client.key
```

> Examples 2 and 3 show only the `etcd` section. A real configuration also needs the `cluster` identity and `node_key_store` (or `cluster.node_cert_file`/`node_key_file`). Examples 1 and 2 also need a `cluster` trust anchor; to omit it, example 3 must also set `cluster.trust_roster: true` (mTLS on `https://` endpoints is a prerequisite, not an implicit switch), otherwise `validate()` refuses it.

### Departing nodes

Each node refreshes its roster `last_seen`. A node with neither presence nor a
refresh for `ROSTER_GRACE_SECONDS` (one hour today) is pruned from the roster.
The grace is far longer than the 15-second presence lease, so a short
partition never deletes a live node.

## Current scope

- The package does not open a port and does not implement a UDS server. HTTP
  APIs, credential routing, and the LLM-gateway integration belong to the
  consuming application.
- The on-disk VREC container, the wrapped DEK, the key snapshot file, the SQLite
  DDL, and the key derivation parameters are compatibility contracts. Changing
  one requires a migration on both sides.

## Compatibility rules

These are not style preferences. Breaking one breaks a deployment that is
reading data written by the other implementation.

1. **The on-disk formats do not change.** The VREC container, the wrapped
   DEK and the key snapshot file are all fixed by the format. A change needs
   a migration on both sides.
2. **The SQLite DDL does not change.** Same tables, same columns, same
   indexes, same defaults.
3. **The key derivation does not change.** Same three shards, same XOR, same
   salt, same iteration count, same PRF per mode.
4. **The etcd keyspace does not change.** Same prefixes, same value
   encodings, same generation fence.
5. **The UDS frame format does not change.** Same length prefix, same JSON
   shape, same error codes. This package implements neither a UDS listener nor
   the frame codec; the frame format belongs to the external service wrapper and
   the upstream implementation, and nothing here encodes or decodes it.

"""The vault's half of the cluster handover protocol.

A fleet of nodes shares one data encryption key, and a node that joins
later gets that key from a peer through a handover that is sealed to a
one-shot key and signed with the node's own identity certificate. The
arrangement itself belongs to the ``clusterkey`` package.

What is different here is *which* key and *where* it lives.

**The key is the vault's own.** The vault's key material is a separate
system from the credential store's keystore: its own shards, its own
salt, its own domain separation. Nothing here may be taken from the
router's keystore, and nothing in the router's keystore may be taken
from here.

**The namespace is the vault's own.** The router's credentials and the
vault's records live in one etcd keyspace, and the two also share the
cluster handover keys: the roster, the mint record and the sealed
answers. A shared namespace would have the vault's handover and the
router's handover fight over the same keys, and two fleets claiming one
keyspace is a failure that only shows up in a cluster deployment. The
vault therefore works under the operator's ``etcd.namespace`` plus
:data:`VAULT_NAMESPACE_SUFFIX`.

**The identity is the node's own certificate.** It is provisioned in
``cluster.node_cert_file``/``node_key_file`` or the node key store, and
is separate from the etcd transport TLS certificate. Which node
certificates may receive the key is decided by the cluster trust anchor
(a node CA or a pin list); a node may explicitly opt into trusting the
etcd roster with ``cluster.trust_roster: true`` when etcd uses mutual TLS
on https endpoints.
"""

from __future__ import annotations

import logging
import queue
import threading
from dataclasses import dataclass, field, replace
from typing import Any, Callable

from security_gateway.vault.clusterdek import Anchor, Fingerprint, new_roster_anchor
from security_gateway.vault.clusterkey.clusterkey import (
    Config as ClusterKeyConfig,
)
from security_gateway.vault.clusterkey.clusterkey import (
    HeldDEK,
    obtain_pair,
)
from security_gateway.vault.clusterkey.handover import (
    answer_requests,
    ask_for_newer_key,
)
from security_gateway.vault.clusterkey.wake import (
    start_rounds,
    start_ticks,
    wake,
)

from .certificates import (
    Identity,
    NodeCredentials,
    PeerTrust,
    TransportTLS,
    anchor_for,
)
from .errors import InvalidError, KeyMismatchError
from .keys import AdoptedDEK, KeySnapshot

_log = logging.getLogger(__name__)

__all__ = [
    "CLUSTER_WRAP_INTERVAL",
    "VAULT_NAMESPACE_SUFFIX",
    "EtcdConfig",
    "cluster_anchor_for",
    "held_deks",
    "load_cluster_identity",
    "obtain_cluster_dek",
    "serve_cluster_wrapping",
    "vault_etcd_config",
    "vault_namespace",
]

#: The suffix that separates the vault's keys from the router's.
#:
#: A suffix keeps the two apart without a second etcd to point at.
VAULT_NAMESPACE_SUFFIX = "-vault"

#: How often a node holding the vault's key answers the requests that are
#: waiting for it.
#:
#: Joining is rare and a joining node waits out its fetch timeout, so a
#: coarse interval costs nothing.
CLUSTER_WRAP_INTERVAL = 5.0

#: How often a waiting loop checks whether it has been asked to stop.
#:
#: It is short enough that a shutdown is not held up by the tick and long
#: enough that a loop waiting on nothing does not spin.
_ROUND_POLL_SECONDS = 0.25


# -- the vault's own view of the etcd deployment ---------------------------


@dataclass
class EtcdConfig:
    """The vault's own view of the etcd deployment.

    It is *not* the router's platform configuration: the namespace here
    is the vault's own, and the node credentials and trust anchor are
    the ones the vault hands the vault's key over under.
    """

    #: The etcd endpoints.
    endpoints: tuple[str, ...] = ()

    #: The wire client: ``"etcd3gw"`` (HTTP/JSON, no protobuf) or
    #: ``"etcd3"`` (gRPC, needs the protobuf pin). Exactly one is
    #: installed and this selects it; there is no automatic fallback.
    client: str = "etcd3gw"

    #: The keyspace the vault keeps its records *and* its handover keys in.
    #: It is the operator's namespace plus :data:`VAULT_NAMESPACE_SUFFIX`.
    namespace: str = ""

    #: How long the dial may take.
    dial_timeout: float = 0.0

    #: The identity this node answers requests under.
    node_id: str = ""

    #: The keypair used for the fleet's key handover. It is separate from
    #: the transport TLS certificate, which only protects the etcd
    #: connection.
    node: NodeCredentials = field(default_factory=NodeCredentials)

    #: The CA or pins that decide which node certificates may receive the
    #: vault's key. It is separate from the transport server CA.
    trust: PeerTrust = field(default_factory=PeerTrust)

    #: Bounds how long this node waits for a peer to seal the vault's key
    #: before it gives up, in seconds.
    fetch_timeout: float = 30.0

    #: The TLS material, or ``None`` when the deployment has none.
    tls: TransportTLS | None = None


def vault_namespace(namespace: str) -> str:
    """Return the keyspace the vault keeps its keys in.

    It is the operator's namespace plus :data:`VAULT_NAMESPACE_SUFFIX`.
    The vault's records and the router's credentials share one etcd, so
    the two must not share one keyspace.
    """
    return f"{namespace or ''}{VAULT_NAMESPACE_SUFFIX}"


def vault_etcd_config(cfg: Any) -> EtcdConfig:
    """Map the operator's configuration onto the vault's own."""
    etcd = cfg.etcd
    cluster = cfg.cluster
    tls = getattr(etcd, "tls", None)
    fetch_timeout = cluster.fetch_timeout
    if hasattr(fetch_timeout, "total_seconds"):
        fetch_timeout = fetch_timeout.total_seconds()
    # The platform holds a duration; the vault holds seconds. A timedelta is
    # not a number, and float() on one is a TypeError.
    dial_timeout = getattr(etcd, "dial_timeout", 0.0)
    if hasattr(dial_timeout, "total_seconds"):
        dial_timeout = dial_timeout.total_seconds()
    out = EtcdConfig(
        endpoints=tuple(etcd.endpoints or ()),
        client=getattr(etcd, "client", "etcd3gw") or "etcd3gw",
        namespace=vault_namespace(getattr(etcd, "namespace", "") or ""),
        dial_timeout=dial_timeout,
        node_id=cluster.node_id,
        node=NodeCredentials(
            cert_file=getattr(cluster, "node_cert_file", "") or "",
            key_file=getattr(cluster, "node_key_file", "") or "",
        ),
        trust=PeerTrust(
            ca_file=getattr(cluster, "node_ca_file", "") or "",
            fingerprints=tuple(
                getattr(cluster, "trusted_peer_fingerprints", ()) or ()
            ),
            trust_roster=bool(getattr(cluster, "trust_roster", False)),
        ),
        fetch_timeout=float(fetch_timeout or 0.0),
    )
    # The TLS material only when there is any: an empty set of paths handed
    # to the client is a FileNotFoundError on "".
    if tls is not None and tls.any_set():
        out = replace(
            out,
            tls=TransportTLS(
                server_ca_file=tls.server_ca_file or "",
                client_cert_file=tls.client_cert_file or "",
                client_key_file=tls.client_key_file or "",
            ),
        )
    return out


# -- the cluster identity and the trust anchor ----------------------------


def load_cluster_identity(cfg: EtcdConfig) -> Identity:
    """Read this node's wrapping keypair from its configured node certificate."""
    has_cert = bool(cfg.node.cert_file or cfg.node.cert_pem)
    has_key = bool(cfg.node.key_file or cfg.node.key_pem)
    if not has_cert or not has_key:
        raise InvalidError(
            "vault: cluster mode needs an explicit node identity: provision a "
            "node_identity record, or set both cluster.node_cert_file and "
            "cluster.node_key_file; the etcd client certificate is transport "
            "security, not the node's identity"
        )
    identity = cfg.node.load(cfg.node_id)
    _log.info(
        "cluster identity ready",
        extra={
            "node_id": identity.node_id,
            "cert_fingerprint_sha256": Fingerprint(identity.cert),
        },
    )
    return identity


def _endpoints_use_https(endpoints: Any) -> bool:
    """Whether every configured endpoint actually speaks TLS."""
    items = list(endpoints or ())
    if not items:
        return False
    for endpoint in items:
        text = str(endpoint).strip()
        scheme = text.split("://", 1)[0].lower() if "://" in text else "http"
        if scheme != "https":
            return False
    return True


def cluster_anchor_for(cfg: EtcdConfig) -> Anchor | None:
    """Build the trust anchor that decides which certificates the vault's key may be handed to.

    A cluster node must name one: either the CA that signs the fleet's
    node certificates, or the pins it will accept. A node may instead set
    ``cluster.trust_roster: true`` to trust the etcd roster on the strength
    of etcd mutual TLS (a verified server CA plus a client certificate pair)
    on https endpoints. Merely configuring mTLS never switches the policy.
    Plaintext etcd and server-only TLS still require an anchor.
    """
    ca_file = (cfg.trust.ca_file or "").strip()
    pins = list(cfg.trust.fingerprints or ())
    trust_roster = bool(getattr(cfg.trust, "trust_roster", False))
    try:
        cfg.trust.validate()
    except ValueError as exc:
        text = str(exc)
        raise InvalidError(text if text.startswith("vault: ") else f"vault: {text}") from exc
    if ca_file == "" and not pins:
        if not trust_roster:
            raise InvalidError(
                "vault: cluster mode needs either cluster.node_ca_file or "
                "cluster.trusted_peer_fingerprints; or set "
                "cluster.trust_roster: true with etcd mTLS on https endpoints"
            )
        tls = getattr(cfg, "tls", None)
        if tls is not None:
            try:
                tls.validate()
            except ValueError as exc:
                text = str(exc)
                raise InvalidError(
                    text if text.startswith("vault: ") else f"vault: {text}"
                ) from exc
            if tls.mtls_configured() and _endpoints_use_https(cfg.endpoints):
                _log.warning(
                    "cluster.trust_roster is enabled; relying on etcd mTLS "
                    "to authenticate the node roster",
                    extra={"endpoint_count": len(cfg.endpoints)},
                )
                return new_roster_anchor()
        raise InvalidError(
            "vault: cluster.trust_roster requires etcd mTLS (server CA plus "
            "a client certificate pair) on https:// endpoints"
        )
    anchor = anchor_for(ca_file, pins)
    if anchor is None:
        # anchor_for only returns None when both inputs were empty, which
        # the check above already rejected.
        raise InvalidError("vault: cluster mode has no usable trust anchor")
    return anchor


# -- the fleet's key -------------------------------------------------------


def obtain_cluster_dek(
    cfg: EtcdConfig,
    authority: Any,
    self_identity: Identity | None,
    anchor: Anchor | None,
) -> AdoptedDEK | None:
    """Return the key this node must use, and the one it replaces.

    It never mints unless this node wins the one-node election, and it
    never falls back to minting on failure: a node that invented its own
    key would be unable to read anything the rest of the fleet
    published.
    """
    if authority is None or self_identity is None:
        return None
    try:
        pending = []
        dek, generation, previous = obtain_pair(
            ClusterKeyConfig(
                node_id=self_identity.node_id,
                fetch_timeout=cfg.fetch_timeout,
            ),
            authority,
            self_identity,
            anchor,
            pending=pending,
        )
    except Exception as exc:
        from security_gateway.vault.clusterkey.clusterkey import ErrNoPeerSealed

        if isinstance(exc, ErrNoPeerSealed):
            raise KeyMismatchError(f"{exc}") from exc
        raise
    return AdoptedDEK(
        dek=dek,
        version=int(generation),
        previous=previous,
        commit=pending[0].commit if pending else None,
    )


def held_deks(
    current: KeySnapshot | None, previous: KeySnapshot | None
) -> list[HeldDEK]:
    """List the generations of the vault's key this node can hand over."""
    held: list[HeldDEK] = []
    for snap in (current, previous):
        if snap is None:
            continue
        dek = snap.dek_bytes()
        if not dek:
            continue
        held.append(HeldDEK(dek=dek, generation=int(snap.version)))
    return held


# -- the background loop ---------------------------------------------------


def serve_cluster_wrapping(
    stop: threading.Event,
    authority: Any,
    self_identity: Identity,
    snapshot: Callable[[], KeySnapshot | None],
    previous: Callable[[], KeySnapshot | None],
    anchor: Anchor | None = None,
    adopt: Callable[[bytes, int], None] | None = None,
    interval: float = CLUSTER_WRAP_INTERVAL,
    watch_store: Any | None = None,
) -> None:
    """Answer the handover requests this node can serve, and ask for a newer generation when it holds an old one."""
    if anchor is None:
        # Nothing here would ever be handed over, so running the loop
        # would only produce a warning every few seconds. Serve traffic
        # regardless: a node that holds the key can decrypt every record
        # it is asked for without handing anything to anyone.
        _log.warning(
            "serving without a trust anchor: the vault's key will not be "
            "handed to new peers",
            extra={"node_id": self_identity.node_id},
        )
        return

    # asked_generation is the generation the outstanding standing request
    # names. It changes when the node adopts one, which is when a new
    # request has to go out.
    ticks = start_ticks(interval, stop)
    rounds = start_rounds(ticks, wake(watch_store))

    asked_generation = -1
    while not stop.is_set():
        # The round comes first and the work afterwards: a round that starts
        # before the wake channel is opened would answer requests nobody
        # has published yet, and the node would then sit on its answer until
        # the next tick.
        if not _wait_for_round(rounds):
            continue

        current = snapshot()
        if current is None:
            # A node with no key has nothing to seal for anybody and no
            # generation to announce.
            _log.warning(
                "the vault holds no key; the handover loop stops here",
                extra={"node_id": self_identity.node_id},
            )
            return
        dek_version = int(current.version)

        # Answer the requests that name a generation this node holds. The
        # answer is sealed to the requester's one-shot key and opens for the
        # requester and for nobody else, which is what makes the copy the
        # write-ahead log keeps inert.
        #
        # Both generations go in: a node that joins during a rotation asks
        # for the older one after taking the newer, and the older one is
        # what lets it read the records the rewrite has not reached.
        try:
            answered = int(
                answer_requests(
                    authority,
                    self_identity,
                    anchor,
                    held_deks(current, previous()),
                )
            )
        except Exception as exc:  # noqa: BLE001 - the next round retries
            _log.warning("could not answer the handover requests", extra={"error": exc})
            answered = 0
        if answered > 0:
            _log.info(
                "answered the handover requests",
                extra={"answered": answered, "generation": dek_version},
            )

        # The node's standing request: "I hold generation N, give me
        # something newer". It is published once and answered whenever a
        # holder has something newer, so the node does not have to notice
        # that the fleet moved on before it can ask for the result of it.
        if dek_version != asked_generation:
            asked_generation = dek_version
            try:
                ask_for_newer_key(
                    authority,
                    self_identity,
                    asked_generation,
                    lambda dek, generation: _adopt_newer_generation(
                        self_identity, dek_version, dek, generation, adopt
                    ),
                )
            except Exception as exc:  # noqa: BLE001 - the next round retries
                _log.warning(
                    "could not ask the fleet for a newer key generation",
                    extra={"error": exc, "generation": asked_generation},
                )


def _wait_for_round(rounds: Any) -> bool:
    """Wait for the next round, and say whether one arrived.

    A timeout is not a round: the timer and the watch are the two things
    that start a round, and a loop that did work on a timeout would be
    running rounds it should not.
    """
    try:
        rounds.get(timeout=_ROUND_POLL_SECONDS)
    except queue.Empty:
        return False
    return True


def _adopt_newer_generation(
    self_identity: Identity,
    local_generation: int,
    dek: bytes,
    fleet_generation: int,
    adopt: Callable[[bytes, int], None] | None,
) -> None:
    """Take the fleet's newer key, in place.

    A failure is logged and the standing request stays put: the next
    round asks again, and the node keeps serving under the generation it
    holds.
    """
    if adopt is None:
        _log.warning(
            "the vault's key has advanced and this node cannot adopt it",
            extra={
                "node_id": self_identity.node_id,
                "local_generation": local_generation,
                "fleet_generation": fleet_generation,
            },
        )
        return
    try:
        adopt(dek, fleet_generation)
    except Exception as exc:  # noqa: BLE001 - reported, not fatal
        _log.warning(
            "could not adopt the fleet's newer key generation",
            extra={
                "node_id": self_identity.node_id,
                "local_generation": local_generation,
                "fleet_generation": fleet_generation,
                "error": str(exc),
            },
        )
        return
    _log.info(
        "adopted the fleet's newer key generation",
        extra={
            "node_id": self_identity.node_id,
            "local_generation": local_generation,
            "fleet_generation": fleet_generation,
        },
    )

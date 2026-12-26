"""Small helpers for tests that talk to a real etcd."""

from __future__ import annotations

import base64
from urllib.parse import urlparse

from security_gateway.vault.etcdstore.cluster_keys import generation_key, prefix_end
from security_gateway.vault.etcdstore.etcd3gw import (
    Etcd3gwFailoverClient,
    Etcd3gwKV,
    Etcd3gwLeases,
    Etcd3gwWatcherSource,
)
from security_gateway.vault.etcdstore.store import Store


def host_port(endpoint: str) -> tuple[str, int]:
    """Split an etcd endpoint into the host and port the client expects."""
    parsed = urlparse(endpoint if "://" in endpoint else f"http://{endpoint}")
    return parsed.hostname or "127.0.0.1", parsed.port or 2379


def open_gateway_client(
    endpoint: str,
    *,
    ca: str | None = None,
    cert: str | None = None,
    key: str | None = None,
    timeout: float = 5.0,
) -> Etcd3gwFailoverClient:
    """Open an ``etcd3gw`` client against ``endpoint``."""
    target = endpoint.strip()
    if ca and "://" not in target:
        target = f"https://{target}"
    kwargs: dict[str, str] = {}
    if ca:
        kwargs["ca_cert"] = ca
    if cert:
        kwargs["cert_cert"] = cert
    if key:
        kwargs["cert_key"] = key
    return Etcd3gwFailoverClient([target], timeout=timeout, **kwargs)


def open_gateway_store(
    endpoint: str,
    namespace: str,
    *,
    timeout: float = 5.0,
) -> tuple[Etcd3gwFailoverClient, Store]:
    """Open an ``etcd3gw`` client and matching :class:`Store` for ``namespace``."""
    client = open_gateway_client(endpoint, timeout=timeout)
    store = Store(
        kv=Etcd3gwKV(client),
        ns=namespace,
        generation_key=generation_key(namespace),
        watch_source=Etcd3gwWatcherSource(client),
        leases=Etcd3gwLeases(client),
    )
    return client, store


def delete_prefix(client: Etcd3gwFailoverClient, prefix: str) -> None:
    """Delete every key starting with ``prefix`` via the HTTP/JSON gateway."""
    end = prefix_end(prefix)
    if end is None:
        raise ValueError(f"refusing to delete unbounded prefix {prefix!r}")
    client.request(
        "/kv/deleterange",
        {
            "key": base64.b64encode(prefix.encode("utf-8")).decode("ascii"),
            "range_end": base64.b64encode(end.encode("utf-8")).decode("ascii"),
        },
    )


def drop_namespace(
    endpoint: str,
    namespace: str,
    *,
    ca: str | None = None,
    cert: str | None = None,
    key: str | None = None,
) -> None:
    """Delete every key a test wrote under ``namespace``.

    Every test uses a unique namespace, so this is safe to call after its
    Vaults are closed.  Leaving the keys behind makes a long-running soak
    fill the etcd data directory and eventually the filesystem.
    """
    client = open_gateway_client(endpoint, ca=ca, cert=cert, key=key)
    try:
        delete_prefix(client, f"/security_gateway/{namespace}/")
    finally:
        client.close()

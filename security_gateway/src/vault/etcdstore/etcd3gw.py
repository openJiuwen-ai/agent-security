"""The etcd HTTP/JSON gateway backend.

``etcd3gw`` speaks the v3 API over the HTTP/JSON gateway, so it needs no
protobuf. It is the default backend: a process that already carries a
different protobuf build (the agent host does) cannot use the gRPC
client, and this one has no protobuf dependency at all.

The seam is still :class:`~.protocol.KV`, :class:`~.protocol.Lease` and
:class:`~.watch.WatcherSource`; this module is the translation. The two
things that must not be got wrong:

* a transaction's ``succeeded`` is the verdict, not an error;
* the revision a range and its header came from must be read together,
  so the watcher resumes past a write that landed between two reads.
"""

from __future__ import annotations

import base64
import json
import queue
import threading
from dataclasses import dataclass
from typing import Any, Sequence
from urllib.parse import urlsplit

from .cluster import LeasePutOp
from .errors import CompactedError, InvalidValueError
from .cluster_keys import prefix_end
from .keys import creds_prefix, handover_request_prefix, records_prefix
from .protocol import (
    Compare,
    DeleteOp,
    KVValue,
    Operation,
    PutOp,
    TxnResult,
)
from .watch import (
    WatchEvent,
    WatchResponse,
    _event_type,
    responses_from_item,
)

__all__ = [
    "Etcd3gwFailoverClient",
    "Etcd3gwKV",
    "Etcd3gwLease",
    "Etcd3gwLeases",
    "Etcd3gwWatcherSource",
    "build_etcd3gw_client",
]


def _encode(value: str | bytes) -> str:
    raw = value.encode("utf-8") if isinstance(value, str) else bytes(value)
    return base64.b64encode(raw).decode("ascii")


def _decode(value: str | bytes | None) -> bytes:
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    if not value:
        return b""
    return base64.b64decode(value)


def _as_bytes(value: Any) -> bytes:
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    return str(value).encode("utf-8")


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _header_revision(response: dict[str, Any]) -> int:
    header = response.get("header") or {}
    return _int(header.get("revision"))


def _kv_value(item: dict[str, Any]) -> KVValue:
    return KVValue(
        key=_decode(item.get("key")),
        value=_decode(item.get("value")),
        mod_revision=_int(item.get("mod_revision")),
        create_revision=_int(item.get("create_revision")),
        version=_int(item.get("version")),
        lease=_int(item.get("lease")),
    )


def _endpoint_parts(endpoint: str) -> tuple[str, str, int]:
    """Return ``(protocol, host, port)`` for one configured endpoint."""
    text = str(endpoint).strip()
    protocol = "http"
    if "://" in text:
        protocol, _, text = text.partition("://")
    if not text:
        raise InvalidValueError("etcdstore: empty etcd endpoint")
    parsed = urlsplit(f"//{text}")
    host = parsed.hostname or ""
    port = parsed.port or 2379
    if not host:
        raise InvalidValueError(f"etcdstore: bad etcd endpoint {endpoint!r}")
    return protocol, host, port


def build_etcd3gw_client(
    host: str,
    port: int,
    *,
    protocol: str = "http",
    timeout: float = 5.0,
    **kwargs: Any,
) -> Any:
    """Build one real gateway client."""
    try:
        from etcd3gw.client import Etcd3Client  # noqa: PLC0415 - optional extra
    except ImportError as exc:
        raise ImportError(
            "the etcd3gw client is an optional extra; install it with "
            "'pip install security-gateway[etcd3gw]'"
        ) from exc
    tls = {
        name: kwargs[name]
        for name in ("ca_cert", "cert_cert", "cert_key")
        if kwargs.get(name)
    }
    return Etcd3Client(
        host=host,
        port=port,
        protocol=protocol,
        timeout=timeout,
        **tls,
    )


def _is_ambiguous_lease_error(exc: Exception) -> bool:
    """Whether a lease grant may have reached etcd before the failure.

    A timeout leaves the outcome unknown: retrying on another endpoint
    could create a second lease. A refused connection never sent the
    request, so failing over is safe.
    """
    try:
        from etcd3gw.exceptions import ConnectionTimeoutError  # noqa: PLC0415
    except ImportError:
        return False
    return isinstance(exc, ConnectionTimeoutError)


class Etcd3gwFailoverClient:
    """One gateway client per endpoint, with the same failover semantics."""

    def __init__(
        self, endpoints: Sequence[str], *, timeout: float = 5.0, **kwargs: Any
    ) -> None:
        self._endpoints = tuple(str(endpoint) for endpoint in endpoints)
        if not self._endpoints:
            raise ValueError("etcdstore: at least one endpoint is required")
        self._timeout = float(timeout or 5.0)
        self._kwargs = dict(kwargs)
        self._lock = threading.Lock()
        self._clients: dict[int, Any] = {}
        self._current = 0

    @property
    def endpoints(self) -> tuple[str, ...]:
        return self._endpoints

    def _client_at(self, index: int) -> Any:
        with self._lock:
            client = self._clients.get(index)
            if client is None:
                protocol, host, port = _endpoint_parts(self._endpoints[index])
                client = build_etcd3gw_client(
                    host,
                    port,
                    protocol=protocol,
                    timeout=self._timeout,
                    **self._kwargs,
                )
                self._clients[index] = client
            return client

    def _mark_failed(self, index: int) -> None:
        with self._lock:
            if self._current == index:
                self._current = (index + 1) % len(self._endpoints)

    def current_client(self) -> Any:
        """The client for the endpoint that last worked."""
        with self._lock:
            index = self._current
        return self._client_at(index)

    def request(self, path: str, payload: dict[str, Any]) -> Any:
        """POST one JSON request, failing over with its own URL.

        The URL must be built by the same client that sends it; building
        it on one endpoint and retrying on another would pin every retry
        to the first endpoint.
        """
        with self._lock:
            start = self._current
        last: Exception | None = None
        for offset in range(len(self._endpoints)):
            index = (start + offset) % len(self._endpoints)
            try:
                client = self._client_at(index)
                return client.post(client.get_url(path), json=payload)
            except Exception as exc:  # noqa: BLE001 - retried on the next endpoint
                last = exc
                self._mark_failed(index)
        if last is None:
            raise RuntimeError("etcd3gw: no endpoint accepted the request")
        raise last

    def open_watch(self, create_request: dict[str, Any]) -> Any:
        """Open the watch stream on one endpoint, failing over on HTTP errors."""
        with self._lock:
            start = self._current
        last: Exception | None = None
        for offset in range(len(self._endpoints)):
            index = (start + offset) % len(self._endpoints)
            try:
                client = self._client_at(index)
                response = client.session.post(
                    client.get_url("/watch"),
                    json={"create_request": create_request},
                    stream=True,
                )
                status = getattr(response, "status_code", 200)
                if isinstance(status, int) and status >= 400:
                    try:
                        response.close()
                    except Exception:  # noqa: BLE001 - closing anyway
                        pass
                    raise RuntimeError(
                        f"etcd3gw: watch on {self._endpoints[index]} "
                        f"answered HTTP {status}"
                    )
                return response
            except Exception as exc:  # noqa: BLE001 - retried on the next endpoint
                last = exc
                self._mark_failed(index)
        if last is None:
            raise RuntimeError("etcd3gw: no endpoint accepted the watch")
        raise last

    def _run(self, name: str, args: tuple[Any, ...], kwargs: dict[str, Any]) -> Any:
        with self._lock:
            start = self._current
        last: Exception | None = None
        for offset in range(len(self._endpoints)):
            index = (start + offset) % len(self._endpoints)
            try:
                client = self._client_at(index)
                return getattr(client, name)(*args, **kwargs)
            except Exception as exc:  # noqa: BLE001 - retried on the next endpoint
                last = exc
                self._mark_failed(index)
                if name == "lease" and _is_ambiguous_lease_error(exc):
                    break
        if last is None:
            raise RuntimeError("etcd3gw: no endpoint accepted the call")
        raise last

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)

        def call(*args: Any, **kwargs: Any) -> Any:
            return self._run(name, args, kwargs)

        return call

    def close(self) -> None:
        with self._lock:
            clients = list(self._clients.values())
            self._clients.clear()
        for client in clients:
            closer = getattr(client, "close", None)
            if closer is not None:
                try:
                    closer()
                except Exception:  # noqa: BLE001 - best effort
                    pass
                continue
            session = getattr(client, "session", None)
            if session is not None:
                try:
                    session.close()
                except Exception:  # noqa: BLE001 - best effort
                    pass


@dataclass
class Etcd3gwKV:
    """The gateway's JSON API behind the :class:`KV` seam."""

    client: Any

    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        requester = getattr(self.client, "request", None)
        if requester is not None:
            response = requester(path, payload)
        else:
            response = self.client.post(self.client.get_url(path), json=payload)
        if not isinstance(response, dict):
            raise InvalidValueError(
                f"etcd3gw: {path} answered with {type(response).__name__}"
            )
        return response

    def get(self, key: str) -> KVValue | None:
        response = self._post("/kv/range", {"key": _encode(key), "limit": 1})
        values = response.get("kvs") or []
        return _kv_value(values[0]) if values else None

    def get_range(
        self, range_start: str, range_end: str | None, limit: int = 0
    ) -> tuple[int, list[KVValue]]:
        payload: dict[str, Any] = {"key": _encode(range_start)}
        if range_end is not None:
            payload["range_end"] = _encode(range_end)
        if limit > 0:
            payload["limit"] = limit
        response = self._post("/kv/range", payload)
        return (
            _header_revision(response),
            [_kv_value(item) for item in response.get("kvs") or []],
        )

    def put(self, key: str, value: bytes, lease: int = 0) -> int:
        payload: dict[str, Any] = {"key": _encode(key), "value": _encode(value)}
        if lease:
            payload["lease"] = int(lease)
        return _header_revision(self._post("/kv/put", payload))

    def delete(self, key: str) -> int:
        return _header_revision(self._post("/kv/deleterange", {"key": _encode(key)}))

    def transaction(
        self,
        compare: Sequence[Compare],
        success: Sequence[Operation],
        failure: Sequence[Operation] = (),
    ) -> TxnResult:
        response = self.client.transaction(
            {
                "compare": [_compare(condition) for condition in compare],
                "success": [_operation(item) for item in success],
                "failure": [_operation(item) for item in failure],
            }
        )
        if not isinstance(response, dict):
            raise InvalidValueError("etcd3gw: a transaction answered with a non-object")
        return TxnResult(
            succeeded=bool(response.get("succeeded")),
            revision=_header_revision(response),
        )


def _compare(condition: Compare) -> dict[str, Any]:
    target = str(condition.target).lower()
    if target not in ("create", "mod", "version", "value"):
        raise InvalidValueError(f"etcd3gw: unknown compare target {condition.target!r}")
    payload: dict[str, Any] = {
        "key": _encode(condition.key),
        "target": target.upper(),
        "result": "EQUAL",
    }
    if target == "value":
        payload["value"] = _encode(condition.value)  # type: ignore[arg-type]
    else:
        payload[f"{target}_revision" if target != "version" else "version"] = int(
            condition.value  # type: ignore[arg-type]
        )
    return payload


def _operation(item: Operation) -> dict[str, Any]:
    if isinstance(item, LeasePutOp):
        return {
            "request_put": {
                "key": _encode(item.key),
                "value": _encode(item.value),
                "lease": int(item.lease),
            }
        }
    if isinstance(item, PutOp):
        return {
            "request_put": {"key": _encode(item.key), "value": _encode(item.value)}
        }
    if isinstance(item, DeleteOp):
        return {"request_delete_range": {"key": _encode(item.key)}}
    raise InvalidValueError(f"etcd3gw: unknown operation {type(item).__name__}")


class Etcd3gwLease:
    """A gateway lease behind the :class:`Lease` seam."""

    def __init__(self, client: Any, ttl_seconds: int, lease_id: int = 0) -> None:
        self._client = client
        self._ttl = int(ttl_seconds)
        self._id = int(lease_id)

    @property
    def lease_id(self) -> int:
        return self._id

    def _post(self, path: str, payload: dict[str, Any]) -> Any:
        requester = getattr(self._client, "request", None)
        if requester is not None:
            return requester(path, payload)
        return self._client.post(self._client.get_url(path), json=payload)

    def grant(self) -> int:
        lease = self._client.lease(self._ttl)
        self._id = int(lease.id)
        return self._id

    def revoke(self) -> Any:
        self._post("/kv/lease/revoke", {"ID": self._id})
        return True

    def keepalive(self) -> int:
        result = self._post("/lease/keepalive", {"ID": self._id})
        return int(result["result"].get("TTL", -1))


class Etcd3gwLeases:
    """The lease factory over a live gateway client."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def lease(self, ttl_seconds: int, lease_id: int | None = None) -> Etcd3gwLease:
        return Etcd3gwLease(self._client, int(ttl_seconds), int(lease_id or 0))


def _gateway_event(item: dict[str, Any]) -> WatchEvent:
    kv = item.get("kv") or {}
    value = _decode(kv.get("value"))
    previous = item.get("prev_kv") or {}
    return WatchEvent(
        key=_decode(kv.get("key")),
        value=value,
        mod_revision=_int(kv.get("mod_revision")),
        type=_event_type(item.get("type"), value),
        version=_int(kv.get("version")),
        prev_value=_decode(previous.get("value")) if previous else None,
    )


def _responses_from_result(result: dict[str, Any]) -> tuple[WatchResponse, ...]:
    """Turn one gateway watch result into the store's response shape."""
    header = result.get("header") or {}
    revision = _int(header.get("revision"))
    if result.get("canceled"):
        compacted = _int(result.get("compact_revision"))
        return (
            WatchResponse(
                header_revision=revision,
                error=CompactedError(
                    f"etcdstore: watch canceled (compact revision {compacted})"
                ),
            ),
        )
    if result.get("created"):
        return (WatchResponse(header_revision=revision, created=True),)
    events = result.get("events")
    if events is None:
        if "kv" in result:
            events = [result]
        else:
            return (WatchResponse(header_revision=revision, progress_notify=True),)
    if not events:
        return (WatchResponse(header_revision=revision, progress_notify=True),)
    parsed = tuple(_gateway_event(event) for event in events)
    return (
        WatchResponse(
            header_revision=revision
            or max((event.mod_revision for event in parsed), default=0),
            events=parsed,
        ),
    )


def _responses_from_gateway_item(item: Any) -> tuple[WatchResponse, ...]:
    """Turn one client watch item into the store's response shape."""
    if not isinstance(item, dict):
        return responses_from_item(item)
    result = item.get("result")
    if not isinstance(result, dict):
        result = item
    return _responses_from_result(result)


class _GatewayWatcher:
    """A watch stream over the gateway's raw JSON response."""

    def __init__(self, response: Any) -> None:
        self._response = response
        self._queue: queue.Queue[WatchResponse | None] = queue.Queue()
        self._ended = threading.Event()
        self._closed = threading.Event()
        self._thread = threading.Thread(
            target=self._read, name="etcd3gw-watch", daemon=True
        )
        self._thread.start()

    def _read(self) -> None:
        buffer = b""
        try:
            for chunk in self._response.iter_content(
                chunk_size=None, decode_unicode=False
            ):
                if self._closed.is_set():
                    break
                if not chunk:
                    continue
                buffer += chunk
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    line = line.strip()
                    if not line:
                        continue
                    payload = json.loads(line.decode("utf-8"))
                    result = payload.get("result") if isinstance(payload, dict) else None
                    if not isinstance(result, dict):
                        continue
                    for response in _responses_from_result(result):
                        self._queue.put(response)
        except BaseException as exc:  # noqa: BLE001 - the failure is data
            self._queue.put(WatchResponse(error=exc))
        finally:
            self._ended.set()
            self._queue.put(None)

    def recv(self, timeout: float | None = None) -> WatchResponse | None:
        try:
            return self._queue.get(timeout=timeout)
        except queue.Empty:
            return None

    @property
    def ended(self) -> bool:
        return self._ended.is_set()

    def close(self) -> None:
        self._closed.set()
        self._ended.set()
        self._queue.put(None)
        try:
            self._response.close()
        except Exception:  # noqa: BLE001 - closing anyway
            pass


class Etcd3gwWatcherSource:
    """Open watch streams over the gateway client."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def watch_creds(self, ns: str, rev: int = 0) -> _GatewayWatcher:
        return self.watch_prefix(creds_prefix(ns), rev)

    def watch_records(self, ns: str, rev: int = 0) -> _GatewayWatcher:
        return self.watch_prefix(records_prefix(ns), rev)

    def watch_generation(self, ns: str) -> _GatewayWatcher:
        from .cluster import generation_key

        return self.watch_key(generation_key(ns))

    def watch_handover_requests(self, ns: str) -> _GatewayWatcher:
        return self.watch_prefix(handover_request_prefix(ns))

    def watch_key(self, key: str, rev: int = 0) -> _GatewayWatcher:
        return self._open(key, None, rev)

    def watch_prefix(self, prefix: str, rev: int = 0) -> _GatewayWatcher:
        return self._open(prefix, prefix_end(prefix), rev)

    def _open(self, key: str, end: str | None, rev: int) -> _GatewayWatcher:
        create: dict[str, Any] = {
            "key": _encode(key),
            "progress_notify": True,
            "prev_kv": True,
        }
        if end is not None:
            create["range_end"] = _encode(end)
        if rev > 0:
            create["start_revision"] = rev
        opener = getattr(self._client, "open_watch", None)
        if opener is not None:
            response = opener(create)
        else:
            response = self._client.session.post(
                self._client.get_url("/watch"),
                json={"create_request": create},
                stream=True,
            )
        return _GatewayWatcher(response)

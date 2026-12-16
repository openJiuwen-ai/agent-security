"""etcd3gw-backed etcd client for the store seam.

This module is a drop-in replacement for :mod:`security_gateway.vault.etcdstore.etcd3`
that speaks the etcd v3 HTTP/JSON gateway instead of gRPC.  It exists so a host
whose Python already carries protobuf 6 can keep one Python environment: the
``etcd3`` package embeds protobuf-3-generated stubs and cannot be imported with
protobuf 6.

The public names intentionally match the gRPC implementation.  ``Store`` and the
vault only see the ``KV``/``Lease`` seam; the transport is an implementation
detail.
"""

from __future__ import annotations

import base64
import json
import threading
from dataclasses import dataclass
from typing import Any, Iterator, Sequence

from .protocol import Compare, DeleteOp, KVValue, Lease, Operation, PutOp, TxnResult

# etcd 3.5 exposes the JSON gateway at /v3/; the etcd3gw default /v3alpha/ is
# not present on the openEuler etcd 3.5 build.
DEFAULT_API_PATH = "/v3/"


def _b64(value: bytes | str) -> str:
    if isinstance(value, str):
        value = value.encode("utf-8")
    return base64.b64encode(value).decode("ascii")


def _unb64(value: Any) -> bytes:
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    if not isinstance(value, str):
        return bytes(value)
    return base64.b64decode(value)


def _int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _prefix_end(prefix: str) -> bytes:
    raw = prefix.encode("utf-8")
    buf = bytearray(raw)
    for index in range(len(buf) - 1, -1, -1):
        if buf[index] != 0xFF:
            buf[index] += 1
            return bytes(buf[: index + 1])
    return b"\x00"


@dataclass
class _Header:
    revision: int = 0


@dataclass
class _KV:
    key: bytes = b""
    value: bytes = b""
    mod_revision: int = 0
    create_revision: int = 0
    version: int = 0
    lease: int = 0


@dataclass
class _RangeResponse:
    header: _Header
    kvs: list[_KV]


@dataclass
class _WriteResponse:
    header: _Header


@dataclass
class _TxnResponse:
    header: _Header
    succeeded: bool
    responses: list[Any]


@dataclass
class _WatchEvent:
    key: bytes = b""
    value: bytes = b""
    mod_revision: int = 0
    version: int = 0
    type: str = "put"
    prev_value: bytes | None = None
    created: bool = False
    progress_notify: bool = False


def _clone_kv(raw: dict[str, Any]) -> _KV:
    return _KV(
        key=_unb64(raw.get("key")),
        value=_unb64(raw.get("value")),
        mod_revision=_int(raw.get("mod_revision")),
        create_revision=_int(raw.get("create_revision")),
        version=_int(raw.get("version")),
        lease=_int(raw.get("lease")),
    )


def _watch_event(raw: dict[str, Any], revision: int = 0) -> _WatchEvent:
    item = raw.get("kv", raw)
    value = _unb64(item.get("value"))
    # etcd reports a delete with no value in the kv object.  The gateway's
    # event type is not included in the JSON we consume here, so the same
    # rule the watcher already uses applies: an empty value is a delete.
    return _WatchEvent(
        key=_unb64(item.get("key")),
        value=value,
        mod_revision=_int(item.get("mod_revision")) or revision,
        version=_int(item.get("version")),
        type="delete" if not value else "put",
        prev_value=(
            _unb64(item.get("prev_kv", {}).get("value"))
            if isinstance(item.get("prev_kv"), dict) and "value" in item.get("prev_kv", {})
            else None
        ),
    )


class _Client:
    """The small client surface ``Etcd3KV``/the watcher consume."""

    def __init__(self, raw: Any):
        self._raw = raw
        self._leases: dict[int, Any] = {}
        self._lock = threading.Lock()

    @property
    def raw(self) -> Any:
        return self._raw

    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self._raw.post(self._raw.get_url(path), json=payload)

    def _range(
        self, key: str | bytes, range_end: str | bytes | None, limit: int = 0
    ) -> _RangeResponse:
        payload: dict[str, Any] = {"key": _b64(key)}
        if range_end is not None:
            payload["range_end"] = _b64(range_end)
        if limit > 0:
            payload["limit"] = int(limit)
        result = self._post("/kv/range", payload)
        header = _Header(_int((result.get("header") or {}).get("revision")))
        kvs = [_clone_kv(item or {}) for item in result.get("kvs", ())]
        return _RangeResponse(header=header, kvs=kvs)

    def get(self, key: str) -> tuple[bytes | None, _KV | None]:
        response = self._range(key, None)
        if not response.kvs:
            return None, None
        item = response.kvs[0]
        return item.value, item

    def get_prefix_response(self, key_prefix: str) -> _RangeResponse:
        return self._range(key_prefix, _prefix_end(key_prefix))

    def get_range_response(
        self, range_start: str, range_end: str | None = None, limit: int = 0
    ) -> _RangeResponse:
        return self._range(range_start, range_end, limit)

    def put(self, key: str, value: bytes, lease: int | None = None) -> _WriteResponse:
        payload: dict[str, Any] = {"key": _b64(key), "value": _b64(value)}
        if lease:
            payload["lease"] = int(lease)
        result = self._post("/kv/put", payload)
        return _WriteResponse(_Header(_int((result.get("header") or {}).get("revision"))))

    def delete(self, key: str) -> _WriteResponse:
        result = self._post("/kv/deleterange", {"key": _b64(key)})
        return _WriteResponse(_Header(_int((result.get("header") or {}).get("revision"))))

    def transaction(
        self,
        compare: Sequence[Any] | None = None,
        success: Sequence[Any] | None = None,
        failure: Sequence[Any] | None = None,
    ) -> _TxnResponse:
        payload = {
            "compare": [_compare_json(item) for item in (compare or ())],
            "success": [_operation_json(item) for item in (success or ())],
            "failure": [_operation_json(item) for item in (failure or ())],
        }
        result = self._post("/kv/txn", payload)
        return _TxnResponse(
            header=_Header(_int((result.get("header") or {}).get("revision"))),
            succeeded=bool(result.get("succeeded", False)),
            responses=list(result.get("responses", ())),
        )

    def lease(self, ttl: int, lease_id: int | None = None) -> Any:
        if lease_id:
            raise ValueError("etcd3gw: attaching an existing lease id is not supported")
        lease = self._raw.lease(int(ttl))
        with self._lock:
            self._leases[int(lease.id)] = lease
        return lease

    def refresh_lease(self, lease_id: int) -> Iterator[int]:
        from etcd3gw.lease import Lease  # noqa: PLC0415 - optional extra

        lease = Lease(int(lease_id), client=self._raw)
        ttl = lease.refresh()
        yield int(ttl) if ttl is not None else 0

    def revoke_lease(self, lease_id: int) -> Any:
        from etcd3gw.lease import Lease  # noqa: PLC0415 - optional extra

        with self._lock:
            self._leases.pop(int(lease_id), None)
        return Lease(int(lease_id), client=self._raw).revoke()

    def _watch_stream(
        self, key: str, range_end: bytes | None, **kwargs: Any
    ) -> tuple[Iterator[Any], Any]:
        create: dict[str, Any] = {
            "key": _b64(key),
            "progress_notify": bool(kwargs.pop("progress_notify", False)),
        }
        if range_end is not None:
            create["range_end"] = _b64(range_end)
        start = kwargs.pop("start_revision", 0)
        if start:
            create["start_revision"] = int(start)
        for name in ("filters", "prev_kv"):
            if name in kwargs:
                create[name] = kwargs.pop(name)
        response = self._raw.session.post(
            self._raw.get_url("/watch"),
            json={"create_request": create},
            stream=True,
            timeout=None,
        )
        response.raise_for_status()

        def events() -> Iterator[Any]:
            try:
                for raw_line in response.iter_lines():
                    if not raw_line:
                        continue
                    if isinstance(raw_line, bytes):
                        raw_line = raw_line.decode("utf-8")
                    payload = json.loads(raw_line)
                    result = payload.get("result") or {}
                    header_revision = _int((result.get("header") or {}).get("revision"))
                    if result.get("created"):
                        yield _WatchEvent(
                            created=True, mod_revision=header_revision
                        )
                        continue
                    if result.get("canceled"):
                        raise RuntimeError(
                            "etcd3gw: watch canceled "
                            f"(compact revision {_int(result.get('compact_revision'))})"
                        )
                    changes = result.get("events") or ()
                    for change in changes:
                        yield _watch_event(change, header_revision)
                    if not changes and result.get("progress_notify"):
                        yield _WatchEvent(
                            progress_notify=True, mod_revision=header_revision
                        )
            finally:
                response.close()

        def cancel() -> None:
            response.close()

        return events(), cancel

    def watch(self, key: str, **kwargs: Any) -> tuple[Iterator[Any], Any]:
        return self._watch_stream(key, None, **kwargs)

    def watch_prefix(self, prefix: str, **kwargs: Any) -> tuple[Iterator[Any], Any]:
        return self._watch_stream(prefix, _prefix_end(prefix), **kwargs)

    def close(self) -> None:
        session = getattr(self._raw, "session", None)
        closer = getattr(session, "close", None)
        if closer is not None:
            closer()


def _wrap_events(events: Iterator[Any]) -> Iterator[_WatchEvent]:
    for event in events:
        if isinstance(event, dict):
            yield _watch_event(event)
        else:
            yield event


def _compare_json(compare: Compare) -> dict[str, Any]:
    if compare.op != "==":
        raise ValueError(f"etcdstore: unsupported compare op {compare.op!r}")
    target = compare.target.lower()
    if target == "create":
        result = {"target": "CREATE", "create_revision": str(int(compare.value))}
    elif target == "mod":
        result = {"target": "MOD", "mod_revision": str(int(compare.value))}
    elif target == "version":
        result = {"target": "VERSION", "version": str(int(compare.value))}
    elif target == "value":
        result = {"target": "VALUE", "value": _b64(compare.value)}
    else:
        raise ValueError(f"etcdstore: unknown compare target {compare.target!r}")
    result["key"] = _b64(compare.key)
    result["result"] = "EQUAL"
    return result


def _operation_json(operation: Operation) -> dict[str, Any]:
    if isinstance(operation, PutOp):
        return {
            "request_put": {
                "key": _b64(operation.key),
                "value": _b64(operation.value),
            }
        }
    if isinstance(operation, DeleteOp):
        return {"request_delete_range": {"key": _b64(operation.key)}}
    # LeasePutOp lives beside the cluster half; importing it lazily keeps
    # this module usable before that half is installed.
    from .cluster import LeasePutOp

    if isinstance(operation, LeasePutOp):
        return {
            "request_put": {
                "key": _b64(operation.key),
                "value": _b64(operation.value),
                "lease": int(operation.lease),
            }
        }
    raise ValueError(f"etcdstore: unknown operation {type(operation).__name__}")


class Etcd3Lease:
    """The :class:`Lease` seam over an etcd3gw lease."""

    def __init__(self, client: Any, ttl_seconds: int, lease_id: int = 0) -> None:
        self._client = client
        self._ttl = int(ttl_seconds)
        self._id = int(lease_id)

    @property
    def lease_id(self) -> int:
        return self._id

    def grant(self) -> int:
        lease = self._client.lease(self._ttl, self._id or None)
        self._id = int(lease.id)
        return self._id

    def revoke(self) -> Any:
        return self._client.revoke_lease(self._id)

    def keepalive(self) -> int:
        responses = self._client.refresh_lease(self._id)
        try:
            return int(next(iter(responses)))
        except StopIteration:
            return 0


class Etcd3Leases:
    """The lease factory over the etcd3gw client."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def lease(self, ttl_seconds: int, lease_id: int | None = None) -> Lease:
        return Etcd3Lease(self._client, int(ttl_seconds), int(lease_id or 0))


class Etcd3KV:
    """The :class:`KV` seam over the etcd3gw client."""

    def __init__(self, client: Any) -> None:
        self._client = client

    @property
    def client(self) -> Any:
        return self._client

    def get(self, key: str) -> KVValue | None:
        value, meta = self._client.get(key)
        if meta is None:
            return None
        return KVValue(
            key=meta.key,
            value=value or b"",
            mod_revision=meta.mod_revision,
            create_revision=meta.create_revision,
            version=meta.version,
            lease=meta.lease,
        )

    def get_range(
        self, range_start: str, range_end: str | None, limit: int = 0
    ) -> tuple[int, list[KVValue]]:
        response = (
            self._client.get_prefix_response(range_start)
            if range_end is None
            else self._client.get_range_response(range_start, range_end, limit)
        )
        values = [
            KVValue(
                key=item.key,
                value=item.value,
                mod_revision=item.mod_revision,
                create_revision=item.create_revision,
                version=item.version,
                lease=item.lease,
            )
            for item in response.kvs
        ]
        if limit > 0:
            values = values[:limit]
        return response.header.revision, values

    def put(self, key: str, value: bytes, lease: int = 0) -> int:
        return self._client.put(key, value, lease=lease or None).header.revision

    def delete(self, key: str) -> int:
        return self._client.delete(key).header.revision

    def transaction(
        self,
        compare: Sequence[Compare],
        success: Sequence[Operation],
        failure: Sequence[Operation] = (),
    ) -> TxnResult:
        response = self._client.transaction(
            compare=list(compare), success=list(success), failure=list(failure)
        )
        return TxnResult(
            succeeded=response.succeeded, revision=response.header.revision
        )


class Etcd3FailoverClient:
    """A multi-endpoint wrapper around the etcd3gw client."""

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
                host, port = split_endpoint(self._endpoints[index])
                protocol = (
                    "https"
                    if self._endpoints[index].startswith("https://")
                    or self._kwargs.get("ca_cert")
                    or self._kwargs.get("cert_cert")
                    else "http"
                )
                client = build_etcd_client(
                    host,
                    port,
                    timeout=self._timeout,
                    protocol=protocol,
                    **self._kwargs,
                )
                self._clients[index] = client
            return client

    def _mark_failed(self, index: int) -> None:
        with self._lock:
            if self._current == index:
                self._current = (index + 1) % len(self._endpoints)

    def _run(
        self,
        name: str,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        *,
        kind: str = "plain",
    ) -> Any:
        with self._lock:
            start = self._current
        last: Exception | None = None
        for offset in range(len(self._endpoints)):
            index = (start + offset) % len(self._endpoints)
            try:
                client = self._client_at(index)
                result = getattr(client, name)(*args, **kwargs)
            except Exception as exc:  # noqa: BLE001 - retried on the next endpoint
                last = exc
                self._mark_failed(index)
                continue
            if kind == "watch":
                return self._wrap_watch(result, index)
            if kind == "range":
                return self._wrap_iterator(result, index)
            return result
        if last is None:
            raise RuntimeError("etcd3gw: no endpoint accepted the call")
        raise last

    def _wrap_watch(self, result: Any, index: int) -> Any:
        if isinstance(result, tuple) and len(result) == 2:
            events, cancel = result
            return self._wrap_iterator(events, index), cancel
        return self._wrap_iterator(result, index)

    def _wrap_iterator(self, result: Any, index: int) -> Iterator[Any]:
        def walk() -> Iterator[Any]:
            try:
                yield from result
            except Exception:  # noqa: BLE001 - the next watch reopen takes over
                self._mark_failed(index)
                raise

        if isinstance(result, (list, tuple)):
            return iter(result)
        return walk()

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        kind = (
            "watch"
            if name in ("watch", "watch_prefix")
            else ("range" if name in ("get_prefix", "get_range") else "plain")
        )

        def call(*args: Any, **kwargs: Any) -> Any:
            return self._run(name, args, kwargs, kind=kind)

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


def build_etcd_client(
    host: str = "127.0.0.1",
    port: int = 2379,
    *,
    timeout: float = 5.0,
    protocol: str = "http",
    **kwargs: Any,
) -> Any:
    """Build an etcd3gw client using the etcd v3 HTTP gateway."""
    try:
        from etcd3gw.client import Etcd3Client  # noqa: PLC0415 - optional extra
    except ImportError as exc:
        raise ImportError(
            "the etcd3gw client is an optional extra; install it with "
            "'pip install security_gateway[etcd3gw]'"
        ) from exc
    return _Client(
        Etcd3Client(
            host=host,
            port=port,
            protocol=protocol,
            api_path=DEFAULT_API_PATH,
            timeout=timeout,
            **kwargs,
        )
    )


def build_failover_client(
    endpoints: Sequence[str], *, timeout: float = 5.0, **kwargs: Any
) -> Etcd3FailoverClient:
    """Build a client that fails over across ``endpoints``."""
    return Etcd3FailoverClient(endpoints, timeout=timeout, **kwargs)


def transaction_revision(response: Any) -> int:
    header = getattr(response, "header", None)
    return int(getattr(header, "revision", 0) or 0)


def split_endpoint(endpoint: str, default_port: int = 2379) -> tuple[str, int]:
    """Compatibility import; the endpoint spelling is shared with the gRPC path."""
    from .etcd3 import split_endpoint as _split

    return _split(endpoint, default_port)


def tls_client_kwargs(ca_file: str, cert_file: str, key_file: str) -> dict[str, Any]:
    """TLS keyword arguments accepted by etcd3gw."""
    return {"ca_cert": ca_file, "cert_cert": cert_file, "cert_key": key_file}

"""The HTTP gateway backend speaks the same seam as the gRPC one."""

from __future__ import annotations

import base64
import json

from security_gateway.vault.etcdstore.cluster import LeasePutOp
from security_gateway.vault.etcdstore.etcd3gw import (
    Etcd3gwKV,
    _responses_from_gateway_item,
)
from security_gateway.vault.etcdstore.protocol import (
    Compare,
    DeleteOp,
    PutOp,
)
from security_gateway.vault.etcdstore.watch import WatchEventType


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


class FakeClient:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    @staticmethod
    def get_url(path):
        return path

    def post(self, url, body=None, data=None, **kwargs):
        payload = body if body is not None else kwargs.get("json")
        self.calls.append((url, payload))
        return self.responses.pop(0)

    def transaction(self, txn):
        self.calls.append(("txn", txn))
        return self.responses.pop(0)


def test_a_put_returns_the_header_revision():
    client = FakeClient({"header": {"revision": "5"}})
    kv = Etcd3gwKV(client)

    assert kv.put("key", b"\x00value") == 5
    assert client.calls[-1][1] == {
        "key": _b64(b"key"),
        "value": _b64(b"\x00value"),
    }


def test_a_leased_put_carries_the_lease():
    client = FakeClient({"header": {"revision": "6"}})
    Etcd3gwKV(client).put("key", b"v", lease=42)
    assert client.calls[-1][1]["lease"] == 42


def test_get_parses_the_metadata():
    client = FakeClient(
        {
            "header": {"revision": "7"},
            "kvs": [
                {
                    "key": _b64(b"key"),
                    "value": _b64(b"value"),
                    "mod_revision": "7",
                    "create_revision": "2",
                    "version": "3",
                    "lease": "9",
                }
            ],
        }
    )
    value = Etcd3gwKV(client).get("key")
    assert value is not None
    assert value.key == b"key"
    assert value.value == b"value"
    assert (value.mod_revision, value.create_revision, value.version) == (7, 2, 3)
    assert value.lease == 9


def test_get_range_returns_the_snapshot_revision():
    client = FakeClient({"header": {"revision": "11"}, "kvs": []})
    revision, values = Etcd3gwKV(client).get_range("a", "b", limit=3)
    assert revision == 11
    assert values == []
    assert client.calls[-1][1] == {
        "key": _b64(b"a"),
        "range_end": _b64(b"b"),
        "limit": 3,
    }


def test_a_transaction_builds_the_gateway_payload():
    client = FakeClient({"header": {"revision": "12"}, "succeeded": True})
    result = Etcd3gwKV(client).transaction(
        [Compare("create", "k", op="==", value=0)],
        [PutOp("k", b"v"), LeasePutOp("k", b"v", 4), DeleteOp("k")],
    )

    assert result.succeeded is True
    assert result.revision == 12
    txn = client.calls[-1][1]
    assert txn["compare"][0] == {
        "key": _b64(b"k"),
        "target": "CREATE",
        "result": "EQUAL",
        "create_revision": 0,
    }
    assert txn["success"][0]["request_put"]["value"] == _b64(b"v")
    assert txn["success"][1]["request_put"]["lease"] == 4
    assert txn["success"][2]["request_delete"]["key"] == _b64(b"k")
    assert txn["failure"] == []


def test_a_gateway_put_event_becomes_one_watch_event():
    response = _responses_from_gateway_item(
        {
            "result": {
                "header": {"revision": "8"},
                "events": [
                    {
                        "kv": {
                            "key": _b64(b"a"),
                            "value": _b64(b"b"),
                            "mod_revision": "8",
                            "version": "2",
                        }
                    }
                ],
            }
        }
    )[0]
    assert response.header_revision == 8
    assert response.events[0].key == b"a"
    assert response.events[0].value == b"b"
    assert response.events[0].type is WatchEventType.PUT


def test_a_gateway_delete_event_is_a_delete():
    response = _responses_from_gateway_item(
        {
            "result": {
                "header": {"revision": "9"},
                "events": [{"kv": {"key": _b64(b"a"), "mod_revision": "9"}}],
            }
        }
    )[0]
    assert response.events[0].type is WatchEventType.DELETE


def test_a_gateway_heartbeat_is_not_a_change():
    response = _responses_from_gateway_item(
        {"result": {"header": {"revision": "10"}, "events": []}}
    )[0]
    assert response.events == ()
    assert response.progress_notify is True


class FakeResponse:
    def __init__(self, payloads):
        self.payloads = [
            json.dumps({"result": item}).encode() + b"\n" for item in payloads
        ]
        self.closed = False

    def iter_content(self, chunk_size=None, decode_unicode=False):
        yield from self.payloads

    def close(self):
        self.closed = True


class FakeWatchClient:
    def __init__(self, response):
        self.response = response
        self.create = None

    def open_watch(self, create):
        self.create = create
        return self.response


def test_the_raw_watch_stream_delivers_created_progress_and_events():
    from security_gateway.vault.etcdstore.etcd3gw import Etcd3gwWatcherSource

    response = FakeResponse(
        [
            {"created": True, "header": {"revision": "5"}},
            {"header": {"revision": "6"}},
            {
                "header": {"revision": "7"},
                "events": [
                    {"kv": {"key": _b64(b"k"), "value": _b64(b"v"), "mod_revision": "7"}}
                ],
            },
        ]
    )
    client = FakeWatchClient(response)
    source = Etcd3gwWatcherSource(client)
    watcher = source.watch_prefix("prefix/", rev=3)

    assert client.create == {
        "key": _b64(b"prefix/"),
        "range_end": _b64(b"prefix0"),
        "progress_notify": True,
        "prev_kv": True,
        "start_revision": 3,
    }
    created = watcher.recv(timeout=1)
    assert created.created is True
    progress = watcher.recv(timeout=1)
    assert progress.progress_notify is True
    changed = watcher.recv(timeout=1)
    assert changed.events[0].key == b"k"
    assert watcher.recv(timeout=1) is None
    assert watcher.ended is True
    watcher.close()
    assert response.closed is True


class SplitResponse(FakeResponse):
    def iter_content(self, chunk_size=None, decode_unicode=False):
        for payload in self.payloads:
            middle = len(payload) // 2
            yield payload[:middle]
            yield payload[middle:]


def test_a_watch_line_split_across_chunks_is_reassembled():
    from security_gateway.vault.etcdstore.etcd3gw import Etcd3gwWatcherSource

    response = SplitResponse(
        [{"header": {"revision": "7"}, "events": [
            {"kv": {"key": _b64(b"k"), "value": _b64(b"v"), "mod_revision": "7"}}
        ]}]
    )
    watcher = Etcd3gwWatcherSource(FakeWatchClient(response)).watch_key("k")
    changed = watcher.recv(timeout=1)
    assert changed.events[0].key == b"k"
    assert changed.events[0].value == b"v"

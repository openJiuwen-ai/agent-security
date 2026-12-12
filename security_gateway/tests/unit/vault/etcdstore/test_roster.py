"""Roster entries expire, but only after a grace much longer than presence."""

from __future__ import annotations

from security_gateway.vault.etcdstore.cluster import NodeEntry

from .cluster_fakes import FakeKV, make_cluster

CERT = "Y2VydA=="


def _entry(node_id: str, last_seen: int = 100) -> NodeEntry:
    return NodeEntry(node_id=node_id, cert_der=CERT, last_seen=last_seen)


def test_touch_refreshes_the_last_seen_time():
    cluster = make_cluster(FakeKV())
    cluster.register_node(_entry("node-a"))

    assert cluster.touch_node("node-a", now=200) is True
    assert cluster.get_node("node-a").last_seen == 200


def test_touch_on_a_missing_node_is_false():
    assert make_cluster(FakeKV()).touch_node("node-a", now=200) is False


def test_an_entry_inside_the_grace_is_kept():
    cluster = make_cluster(FakeKV())
    cluster.register_node(_entry("node-a", last_seen=100))

    assert cluster.prune_roster(now=100 + 3600, grace_seconds=3600) == []
    assert cluster.get_node("node-a").node_id == "node-a"


def test_an_entry_past_the_grace_is_deleted():
    cluster = make_cluster(FakeKV())
    cluster.register_node(_entry("node-a", last_seen=100))

    assert cluster.prune_roster(now=100 + 3601, grace_seconds=3600) == ["node-a"]
    assert cluster.list_nodes() == []


def test_a_present_node_is_never_pruned():
    cluster = make_cluster(FakeKV())
    cluster.register_node(_entry("node-a", last_seen=100))
    cluster.put_presence("node-a", 1, ttl_seconds=15)

    assert cluster.prune_roster(now=100 + 10_000, grace_seconds=3600) == []


def test_an_entry_without_a_last_seen_time_is_left_alone():
    cluster = make_cluster(FakeKV())
    cluster.register_node(_entry("node-old", last_seen=0))

    assert cluster.prune_roster(now=10**9, grace_seconds=3600) == []
    assert cluster.get_node("node-old").node_id == "node-old"

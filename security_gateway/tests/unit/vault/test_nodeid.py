"""The node id the data directory owns."""

from __future__ import annotations

import stat
import threading
import time
import uuid

import pytest

from security_gateway.vault.errors import InvalidError
from security_gateway.vault.nodeid import NODE_ID_FILE, load_or_create_node_id


def test_a_fresh_directory_gets_a_uuid(tmp_path):
    value = load_or_create_node_id(str(tmp_path))

    assert str(uuid.UUID(value)) == value
    path = tmp_path / NODE_ID_FILE
    assert path.read_text(encoding="utf-8") == value
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_the_id_is_stable_across_opens(tmp_path):
    first = load_or_create_node_id(str(tmp_path))
    second = load_or_create_node_id(str(tmp_path))

    assert second == first


def test_an_existing_directory_is_seeded_from_the_old_config(tmp_path):
    """A data directory that predates the file keeps its old identity."""
    first = load_or_create_node_id(str(tmp_path), seed="node-a")
    second = load_or_create_node_id(str(tmp_path), seed="node-b")

    assert first == "node-a"
    assert second == "node-a"


def test_a_malformed_id_is_refused(tmp_path):
    (tmp_path / NODE_ID_FILE).write_text("node/a", encoding="utf-8")

    with pytest.raises(InvalidError, match="node id"):
        load_or_create_node_id(str(tmp_path))


def test_a_malformed_seed_is_refused(tmp_path):
    with pytest.raises(InvalidError, match="node id"):
        load_or_create_node_id(str(tmp_path), seed="node a")

    assert not (tmp_path / NODE_ID_FILE).exists()


def test_concurrent_first_opens_agree_on_one_id(tmp_path, monkeypatch):
    """Two processes creating the file must not overwrite each other's id."""
    import security_gateway.vault.nodeid as nodeid

    barrier = threading.Barrier(2)
    results = []
    original_replace = nodeid.os.replace

    def slow_replace(src, dst):
        time.sleep(0.15)
        original_replace(src, dst)

    monkeypatch.setattr(nodeid.os, "replace", slow_replace)

    def worker():
        barrier.wait(timeout=5)
        results.append(nodeid.load_or_create_node_id(str(tmp_path)))

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    assert len(results) == 2
    assert results[0] == results[1]
    assert (tmp_path / NODE_ID_FILE).read_text(encoding="utf-8") == results[0]
    assert nodeid.load_or_create_node_id(str(tmp_path)) == results[0]

"""The data directory's cross-process mode and configuration guard."""

from __future__ import annotations

import json
import types

import pytest

from security_gateway.vault.errors import InvalidError
from security_gateway.vault.mode import DataDirGuard, _fingerprint


def _cfg(
    tmp_path, *, multi=False, namespace="security_gateway-vault", node_id="node-a"
):
    etcd = types.SimpleNamespace(
        endpoints=("http://127.0.0.1:2379",),
        namespace=namespace,
        node_id=node_id,
        node=types.SimpleNamespace(cert_file="", key_file=""),
        trust=types.SimpleNamespace(ca_file="/id-ca.pem", fingerprints=()),
        fetch_timeout=30.0,
        tls=types.SimpleNamespace(
            server_ca_file="/ca.pem",
            client_cert_file="/c.pem",
            client_key_file="/k.pem",
        ),
    )
    return types.SimpleNamespace(
        data_dir=str(tmp_path),
        db_path="",
        crypto_mode="aes-gcm",
        multi_process=multi,
        etcd=etcd,
    )


def test_a_second_single_process_guard_is_refused(tmp_path):
    first = DataDirGuard.acquire(str(tmp_path), _cfg(tmp_path), None)
    try:
        with pytest.raises(InvalidError, match="another process already uses"):
            DataDirGuard.acquire(str(tmp_path), _cfg(tmp_path), None)
    finally:
        first.close()


def test_multi_process_guards_share_one_directory(tmp_path):
    first = DataDirGuard.acquire(str(tmp_path), _cfg(tmp_path, multi=True), None)
    second = DataDirGuard.acquire(str(tmp_path), _cfg(tmp_path, multi=True), None)
    third = DataDirGuard.acquire(str(tmp_path), _cfg(tmp_path, multi=True), None)
    try:
        with pytest.raises(InvalidError, match="different vault configuration"):
            DataDirGuard.acquire(str(tmp_path), _cfg(tmp_path), None)
    finally:
        third.close()
        second.close()
        first.close()


def test_a_different_configuration_is_refused_after_close(tmp_path):
    first = DataDirGuard.acquire(str(tmp_path), _cfg(tmp_path, multi=True), None)
    first.close()
    with pytest.raises(InvalidError, match="different vault configuration"):
        DataDirGuard.acquire(
            str(tmp_path), _cfg(tmp_path, multi=True, namespace="other"), None
        )


def test_closing_releases_the_directory(tmp_path):
    first = DataDirGuard.acquire(str(tmp_path), _cfg(tmp_path), None)
    first.close()
    second = DataDirGuard.acquire(str(tmp_path), _cfg(tmp_path), None)
    second.close()


def test_a_corrupt_mode_file_is_refused(tmp_path):
    (tmp_path / ".vault_mode").write_text("not-json", encoding="utf-8")
    with pytest.raises(InvalidError, match="mode file"):
        DataDirGuard.acquire(str(tmp_path), _cfg(tmp_path), None)


def test_a_mode_file_without_a_mode_is_refused(tmp_path):
    (tmp_path / ".vault_mode").write_text("{}", encoding="utf-8")
    with pytest.raises(InvalidError, match="malformed"):
        DataDirGuard.acquire(str(tmp_path), _cfg(tmp_path), None)


def test_the_fingerprint_keys_on_directory_identity_not_path_spelling(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    assert _fingerprint(_cfg(real, multi=True), None) == _fingerprint(
        _cfg(link, multi=True), None
    )


def test_a_legacy_path_fingerprint_is_accepted_and_upgraded(tmp_path):
    cfg = _cfg(tmp_path, multi=True)
    legacy = _fingerprint(cfg, None, legacy=True)
    (tmp_path / ".vault_mode").write_text(
        json.dumps({"mode": "multi_process", "fingerprint": legacy}),
        encoding="utf-8",
    )
    guard = DataDirGuard.acquire(str(tmp_path), cfg, None)
    guard.close()
    upgraded = json.loads((tmp_path / ".vault_mode").read_text(encoding="utf-8"))
    assert upgraded["fingerprint"] == _fingerprint(cfg, None)
    assert upgraded["fingerprint"] != legacy


def test_a_legacy_mode_file_for_another_configuration_is_still_refused(tmp_path):
    legacy = _fingerprint(_cfg(tmp_path, multi=True, namespace="other"), None, legacy=True)
    (tmp_path / ".vault_mode").write_text(
        json.dumps({"mode": "multi_process", "fingerprint": legacy}),
        encoding="utf-8",
    )
    with pytest.raises(InvalidError, match="different vault configuration"):
        DataDirGuard.acquire(str(tmp_path), _cfg(tmp_path, multi=True), None)

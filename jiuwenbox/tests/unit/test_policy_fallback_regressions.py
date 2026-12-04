# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Regressions: a missing JIUWENBOX_POLICY_PATH must not degrade silently.

``PolicyReader`` falls back to ``SecurityPolicy()`` code defaults when the
configured file does not exist. That fallback is not equivalent to the bundled
``default-policy.yaml``: no lifecycle directories, no bind mounts, no device
nodes, an empty seccomp block list and ``egress.default: deny``. Previously the
only trace was one WARNING line, so the server looked healthy while every
sandbox it created was unusable. These tests pin the resulting behaviour: which
policy gets loaded, at which log level, and when startup aborts.
"""

from __future__ import annotations

import pytest

from jiuwenbox.models.policy import SecurityPolicy
from jiuwenbox.server.policy_engine import PolicyEngine
from jiuwenbox.server.policy_reader import (
    JIUWENBOX_POLICY_PATH_ENV,
    JIUWENBOX_POLICY_STRICT_ENV,
    PolicyFileMissingError,
    PolicyReader,
)


def _reader(tmp_path, **kwargs) -> PolicyReader:
    """Build a reader whose per-sandbox policy output stays inside ``tmp_path``."""
    return PolicyReader(policy_engine=PolicyEngine(policies_dir=tmp_path), **kwargs)


def _clear(monkeypatch) -> None:
    monkeypatch.delenv(JIUWENBOX_POLICY_PATH_ENV, raising=False)
    monkeypatch.delenv(JIUWENBOX_POLICY_STRICT_ENV, raising=False)


class TestBundledDefault:
    @staticmethod
    def test_unset_env_loads_the_bundled_file(monkeypatch, tmp_path):
        _clear(monkeypatch)

        policy = _reader(tmp_path).load_policy()

        assert policy.name == "server-default"
        assert policy.syscall.x86_64.blocked


class TestMissingPolicyFile:
    @staticmethod
    def test_explicit_but_missing_falls_back_to_code_defaults(monkeypatch, tmp_path):
        _clear(monkeypatch)
        missing = tmp_path / "does-not-exist.yaml"
        monkeypatch.setenv(JIUWENBOX_POLICY_PATH_ENV, str(missing))

        reader = _reader(tmp_path)

        assert reader.policy_path == missing
        assert reader.load_policy() == SecurityPolicy()

    @staticmethod
    def test_fallback_drops_the_curated_seccomp_blocklist(monkeypatch, tmp_path):
        """The two 'defaults' are not interchangeable: pin the difference."""
        _clear(monkeypatch)
        bundled = _reader(tmp_path).load_policy()

        monkeypatch.setenv(JIUWENBOX_POLICY_PATH_ENV, str(tmp_path / "gone.yaml"))
        fallen_back = _reader(tmp_path).load_policy()

        assert len(bundled.syscall.x86_64.blocked) > 0
        assert fallen_back.syscall.x86_64.blocked == []

    @staticmethod
    def test_fallback_drops_mounts_dirs_and_devices(monkeypatch, tmp_path):
        _clear(monkeypatch)
        bundled = _reader(tmp_path).load_policy()

        monkeypatch.setenv(JIUWENBOX_POLICY_PATH_ENV, str(tmp_path / "gone.yaml"))
        fallen_back = _reader(tmp_path).load_policy()

        assert bundled.filesystem_policy.bind_mounts
        assert bundled.filesystem_policy.directories
        assert fallen_back.filesystem_policy.bind_mounts == []
        assert fallen_back.filesystem_policy.directories == []
        assert fallen_back.filesystem_policy.device == []

    @staticmethod
    def test_strict_mode_refuses_to_start(monkeypatch, tmp_path):
        _clear(monkeypatch)
        monkeypatch.setenv(JIUWENBOX_POLICY_PATH_ENV, str(tmp_path / "gone.yaml"))
        monkeypatch.setenv(JIUWENBOX_POLICY_STRICT_ENV, "1")

        with pytest.raises(PolicyFileMissingError, match=JIUWENBOX_POLICY_STRICT_ENV):
            _reader(tmp_path)

    @staticmethod
    @pytest.mark.parametrize("falsy", ["", "0", "false", "off", "no"])
    def test_strict_mode_is_opt_in(monkeypatch, tmp_path, falsy):
        _clear(monkeypatch)
        monkeypatch.setenv(JIUWENBOX_POLICY_PATH_ENV, str(tmp_path / "gone.yaml"))
        monkeypatch.setenv(JIUWENBOX_POLICY_STRICT_ENV, falsy)

        policy = _reader(tmp_path).load_policy()

        assert policy == SecurityPolicy()


class TestExistingFileUnchanged:
    @staticmethod
    def test_valid_file_is_loaded(monkeypatch, tmp_path):
        _clear(monkeypatch)
        path = tmp_path / "policy.yaml"
        path.write_text("version: 1\nname: custom\n", encoding="utf-8")
        monkeypatch.setenv(JIUWENBOX_POLICY_PATH_ENV, str(path))

        assert _reader(tmp_path).load_policy().name == "custom"

    @staticmethod
    def test_strict_mode_does_not_reject_an_existing_file(monkeypatch, tmp_path):
        _clear(monkeypatch)
        path = tmp_path / "policy.yaml"
        path.write_text("version: 1\nname: strict-ok\n", encoding="utf-8")
        monkeypatch.setenv(JIUWENBOX_POLICY_PATH_ENV, str(path))
        monkeypatch.setenv(JIUWENBOX_POLICY_STRICT_ENV, "1")

        assert _reader(tmp_path).load_policy().name == "strict-ok"

    @staticmethod
    def test_strict_mode_rejects_a_file_removed_after_construction(monkeypatch, tmp_path):
        """Strict mode must not depend on when the file disappeared."""
        _clear(monkeypatch)
        path = tmp_path / "policy.yaml"
        path.write_text("version: 1\nname: vanishes\n", encoding="utf-8")
        monkeypatch.setenv(JIUWENBOX_POLICY_PATH_ENV, str(path))
        monkeypatch.setenv(JIUWENBOX_POLICY_STRICT_ENV, "1")

        reader = _reader(tmp_path)          # file still present here
        path.unlink()                        # ... and gone before the first load

        with pytest.raises(PolicyFileMissingError):
            reader.load_policy()


class TestStrictModeCoversEverySource:
    """Strict mode must mean "missing policy aborts", not "the env var is set"."""

    @staticmethod
    def test_strict_mode_rejects_a_missing_bundled_default(monkeypatch, tmp_path):
        _clear(monkeypatch)
        monkeypatch.setattr(
            "jiuwenbox.server.policy_reader.default_policy_path",
            lambda: tmp_path / "no-packaged-default.yaml",
        )
        monkeypatch.setenv(JIUWENBOX_POLICY_STRICT_ENV, "1")

        with pytest.raises(PolicyFileMissingError, match="bundled default"):
            _reader(tmp_path)

    @staticmethod
    def test_strict_mode_rejects_an_explicit_constructor_path(monkeypatch, tmp_path):
        _clear(monkeypatch)
        monkeypatch.setenv(JIUWENBOX_POLICY_STRICT_ENV, "1")

        with pytest.raises(PolicyFileMissingError, match="constructor"):
            _reader(tmp_path, policy_path=tmp_path / "gone.yaml")


class TestDiagnosticsDoNotContradictThemselves:
    @staticmethod
    def test_fallback_is_logged_at_error_level_once_per_load(monkeypatch, tmp_path, caplog):
        _clear(monkeypatch)
        monkeypatch.setenv(JIUWENBOX_POLICY_PATH_ENV, str(tmp_path / "gone.yaml"))

        with caplog.at_level("DEBUG", logger="jiuwenbox.server.policy_reader"):
            reader = _reader(tmp_path)
            # Construction stays quiet; the load that follows owns the message,
            # so a normal startup prints it exactly once.
            assert not [r for r in caplog.records if "NOT the bundled" in r.getMessage()]
            reader.load_policy()

        fallbacks = [r for r in caplog.records if "NOT the bundled" in r.getMessage()]
        assert len(fallbacks) == 1
        assert fallbacks[0].levelname == "ERROR"

    @staticmethod
    def test_aborting_reader_does_not_announce_a_fallback(monkeypatch, tmp_path, caplog):
        """A "falling back" line followed by an exception is a contradiction."""
        _clear(monkeypatch)
        monkeypatch.setenv(JIUWENBOX_POLICY_PATH_ENV, str(tmp_path / "gone.yaml"))
        monkeypatch.setenv(JIUWENBOX_POLICY_STRICT_ENV, "1")

        with caplog.at_level("DEBUG", logger="jiuwenbox.server.policy_reader"):
            with pytest.raises(PolicyFileMissingError):
                _reader(tmp_path)

        assert not [r for r in caplog.records if "NOT the bundled" in r.getMessage()]
        assert [r for r in caplog.records if "will abort" in r.getMessage()]

    @staticmethod
    def test_load_picks_up_a_file_written_after_construction(monkeypatch, tmp_path):
        """A file mounted after the reader was built must still be honoured."""
        _clear(monkeypatch)
        path = tmp_path / "late.yaml"
        monkeypatch.setenv(JIUWENBOX_POLICY_PATH_ENV, str(path))

        reader = _reader(tmp_path)
        path.write_text("version: 1\nname: late\n", encoding="utf-8")

        assert reader.load_policy().name == "late"

    @staticmethod
    def test_mid_run_loss_is_logged_on_every_load(monkeypatch, tmp_path, caplog):
        """Without a cached "was present" flag, each failing load reports itself."""
        _clear(monkeypatch)
        path = tmp_path / "policy.yaml"
        path.write_text("version: 1\nname: disappears\n", encoding="utf-8")
        monkeypatch.setenv(JIUWENBOX_POLICY_PATH_ENV, str(path))

        reader = _reader(tmp_path)
        path.unlink()

        with caplog.at_level("DEBUG", logger="jiuwenbox.server.policy_reader"):
            assert reader.load_policy() == SecurityPolicy()
            assert reader.load_policy() == SecurityPolicy()

        fallbacks = [r for r in caplog.records if "NOT the bundled" in r.getMessage()]
        assert len(fallbacks) == 2
        assert all(r.levelname == "ERROR" for r in fallbacks)

"""Tests for ``stages/helpers/config.py`` stage config loader."""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from security_skill_scan.stages.helpers import clear_cache, load_stage_config
from security_skill_scan.stages.helpers.config import _CACHE, _expand_env_vars

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _write_yaml(path: Path, data: dict) -> Path:
    """Write a YAML dict to *path* and return *path*."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as f:
        yaml.safe_dump(data, f)
    return path


def _config_path(tmp_path: Path, stage: str) -> Path:
    """Return the ``{config_root}/{stage}/{stage}_config.yaml`` path."""
    return tmp_path / stage / f"{stage}_config.yaml"


# ---------------------------------------------------------------------------
# _expand_env_vars unit tests
# ---------------------------------------------------------------------------


class TestExpandEnvVars:
    @staticmethod
    def test_no_expansion_in_literal():
        assert _expand_env_vars("hello world") == "hello world"

    @staticmethod
    def test_expand_existing_var(monkeypatch):
        monkeypatch.setenv("MY_VAR", "expanded")
        assert _expand_env_vars("${MY_VAR:-default}") == "expanded"

    @staticmethod
    def test_use_default_when_var_missing():
        assert _expand_env_vars("${MISSING_VAR:-fallback}") == "fallback"

    @staticmethod
    def test_recursive_dict_expansion(monkeypatch):
        monkeypatch.setenv("API_KEY", "secret123")
        result = _expand_env_vars({
            "base_url": "http://localhost:8000",
            "api_key": "${API_KEY:-default}",
        })
        assert result["api_key"] == "secret123"
        assert result["base_url"] == "http://localhost:8000"

    @staticmethod
    def test_recursive_list_expansion(monkeypatch):
        monkeypatch.setenv("ITEM", "expanded-item")
        result = _expand_env_vars(["${ITEM:-fallback}", "literal"])
        assert result == ["expanded-item", "literal"]

    @staticmethod
    def test_non_string_non_container_values():
        assert _expand_env_vars(42) == 42
        assert _expand_env_vars(3.14) == 3.14
        assert _expand_env_vars(None) is None
        assert _expand_env_vars(True) is True


# ---------------------------------------------------------------------------
# load_stage_config integration tests
# ---------------------------------------------------------------------------


class TestLoadStageConfig:
    """Integration tests using ``tmp_path`` as the package root."""

    @staticmethod
    def test_default_config_loads(tmp_path):
        """Load an ``llm`` config from an explicit config root."""
        llm_dir = tmp_path / "llm"
        llm_dir.mkdir()
        (llm_dir / "llm_config.yaml").write_text(
            "base_url: http://localhost:8000/v1\n"
            "api_key: test-key\n"
            "model: test-model\n"
        )
        config = load_stage_config("llm", config_root=tmp_path)
        assert "base_url" in config
        assert "api_key" in config
        assert "model" in config

    @staticmethod
    def test_env_var_expansion(monkeypatch, tmp_path):
        """Env-var placeholders are replaced with env values."""
        monkeypatch.setenv("MY_VAR", "secret")
        data = {"key": "${MY_VAR:-fallback}"}
        _write_yaml(_config_path(tmp_path, "test_stage"), data)

        config = load_stage_config("test_stage", config_root=tmp_path)
        assert config["key"] == "secret"

    @staticmethod
    def test_env_var_expansion_fallback(monkeypatch, tmp_path):
        """Missing env-var falls back to the default value."""
        monkeypatch.delenv("MISSING_VAR", raising=False)
        data = {"key": "${MISSING_VAR:-fallback}"}
        _write_yaml(_config_path(tmp_path, "test_stage"), data)

        config = load_stage_config("test_stage", config_root=tmp_path)
        assert config["key"] == "fallback"

    @staticmethod
    def test_cache_prevents_reload(tmp_path):
        """After first load, modifying the file does not change cached result."""
        data = {"key": "original"}
        path = _write_yaml(_config_path(tmp_path, "cached_stage"), data)

        config1 = load_stage_config("cached_stage", config_root=tmp_path)
        assert config1["key"] == "original"

        # Modify file behind the scenes
        path.write_text(yaml.safe_dump({"key": "modified"}))

        config2 = load_stage_config("cached_stage", config_root=tmp_path)
        assert config2["key"] == "original"  # still cached

    @staticmethod
    def test_clear_cache_forces_reload(tmp_path):
        """After clearing the cache, the next load re-reads the file."""
        data = {"key": "original"}
        path = _write_yaml(_config_path(tmp_path, "fresh_stage"), data)

        config1 = load_stage_config("fresh_stage", config_root=tmp_path)
        assert config1["key"] == "original"

        # Modify file
        path.write_text(yaml.safe_dump({"key": "reloaded"}))

        clear_cache()
        config2 = load_stage_config("fresh_stage", config_root=tmp_path)
        assert config2["key"] == "reloaded"

    @staticmethod
    def test_missing_file_returns_empty_dict(tmp_path):
        """Requesting a nonexistent stage returns ``{}``."""
        config = load_stage_config("nonexistent_stage", config_root=tmp_path)
        assert config == {}

    @staticmethod
    def test_required_keys_validation_passes(tmp_path):
        """Config with all required keys loads successfully."""
        data = {
            "_required": ["base_url", "model"],
            "base_url": "http://test",
            "model": "test-model",
        }
        _write_yaml(_config_path(tmp_path, "req_present"), data)

        config = load_stage_config("req_present", config_root=tmp_path)
        assert config["base_url"] == "http://test"
        assert config["model"] == "test-model"
        assert "_required" not in config  # stripped from result

    @staticmethod
    def test_required_keys_validation_raises(tmp_path):
        """Config missing a required key raises ValueError."""
        data = {
            "_required": ["base_url", "model"],
            "base_url": "http://test",
            # "model" is missing
        }
        _write_yaml(_config_path(tmp_path, "req_missing"), data)

        with pytest.raises(ValueError, match="missing required keys"):
            load_stage_config("req_missing", config_root=tmp_path)

    @staticmethod
    def test_clear_cache_does_not_affect_other_stages(tmp_path):
        """Clearing cache for one test should not interfere with other stages."""
        data_a = {"key": "A"}
        data_b = {"key": "B"}
        _write_yaml(_config_path(tmp_path, "stage_a"), data_a)
        _write_yaml(_config_path(tmp_path, "stage_b"), data_b)

        load_stage_config("stage_a", config_root=tmp_path)
        load_stage_config("stage_b", config_root=tmp_path)

        clear_cache()

        # Both should re-load fresh
        assert load_stage_config("stage_a", config_root=tmp_path)["key"] == "A"
        assert load_stage_config("stage_b", config_root=tmp_path)["key"] == "B"

    # ------------------------------------------------------------------
    # Cleanup: ensure global cache doesn't leak between test classes
    # ------------------------------------------------------------------

    @staticmethod
    @pytest.fixture(autouse=True)
    def _clear_cache_before() -> None:
        """Clear the module-level cache before each test."""
        clear_cache()

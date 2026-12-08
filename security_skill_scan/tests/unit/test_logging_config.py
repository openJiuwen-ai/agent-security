"""Tests for config loader and structlog configuration."""
from __future__ import annotations

import pytest

from security_skill_scan.core.logging import configure_logging, get_logger
from security_skill_scan.stages.config_loader import _expand_env_vars, load_llm_config


class TestExpandEnvVars:
    @staticmethod
    def test_no_expansion_in_literal():
        assert _expand_env_vars("hello world") == "hello world"

    @staticmethod
    def test_expand_existing_var(monkeypatch):
        monkeypatch.setenv("MY_VAR", "expanded")
        assert _expand_env_vars("${MY_VAR:-default}") == "expanded"

    @staticmethod
    def test_use_default_when_var_missing(monkeypatch):
        monkeypatch.delenv("MISSING_VAR", raising=False)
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


class TestLoadLLMConfig:
    @staticmethod
    def test_loads_default_config(monkeypatch, tmp_path):
        cfg = tmp_path / "llm.yaml"
        cfg.write_text(
            "base_url: http://localhost:8000/v1\n"
            "api_key: test-key\n"
            "model: test-model\n"
            "max_concurrency: 1\n"
            "timeout_seconds: 180\n"
        )
        monkeypatch.setenv("SECURITY_SKILL_SCAN_LLM_CONFIG", str(cfg))
        config = load_llm_config()
        assert "base_url" in config
        assert "api_key" in config
        assert "model" in config
        assert config["max_concurrency"] == 1
        assert config["timeout_seconds"] == 180

    @staticmethod
    def test_expands_env_vars_in_config(monkeypatch, tmp_path):
        cfg = tmp_path / "llm.yaml"
        cfg.write_text(
            "base_url: http://localhost:8000/v1\n"
            "api_key: test-key\n"
            "model: ${LLM_MODEL:-fallback}\n"
            "max_concurrency: 1\n"
            "timeout_seconds: 30\n"
        )
        monkeypatch.setenv("SECURITY_SKILL_SCAN_LLM_CONFIG", str(cfg))
        monkeypatch.setenv("LLM_MODEL", "test-model-xyz")
        config = load_llm_config()
        assert config["model"] == "test-model-xyz"

    @staticmethod
    def test_missing_file_raises(tmp_path):
        with pytest.raises(FileNotFoundError):
            load_llm_config(tmp_path / "nonexistent.yaml")


class TestLogging:
    @staticmethod
    def test_get_logger_returns_structlog():
        logger = get_logger("test")
        assert logger is not None

    @staticmethod
    def test_configure_logging_does_not_raise():
        # Should not raise
        configure_logging("INFO")
        configure_logging("DEBUG")

# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Configuration loader for LLM client.

Loads ``configs/llm/llm_config.yaml`` and expands ``${VAR:-default}`` env-var
placeholders. Validated at module import time so missing required
fields fail fast.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

import yaml

from security_skill_scan.paths import llm_config_path

_REQUIRED_KEYS = {"base_url", "api_key", "model"}


def _expand_env_vars(value: Any) -> Any:
    """Recursively expand ${VAR:-default} patterns in strings."""
    if isinstance(value, str):
        def _replace(m: re.Match[str]) -> str:
            var, default = m.group(1), m.group(2)
            return os.environ.get(var, default)
        return re.sub(r"\$\{([^:-]+):-([^}]*)\}", _replace, value)
    if isinstance(value, dict):
        return {k: _expand_env_vars(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand_env_vars(v) for v in value]
    return value


def load_llm_config(config_path: Path | None = None) -> dict[str, Any]:
    """Load LLM config from YAML and expand env-var placeholders.

    Args:
        config_path: Path to YAML config. Defaults to ``configs/llm/llm_config.yaml``
                     relative to the project root.

    Returns:
        Dict with keys: base_url, api_key, model, max_concurrency (default 2),
        timeout_seconds (default 180).

    Raises:
        FileNotFoundError: If config file doesn't exist.
        ValueError: If required keys are missing.
    """
    if config_path is None:
        config_path = llm_config_path()

    if not config_path.exists():
        raise FileNotFoundError(f"LLM config not found: {config_path}")

    with open(config_path, encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}

    expanded = _expand_env_vars(raw)
    missing = _REQUIRED_KEYS - set(expanded.keys())
    if missing:
        raise ValueError(f"LLM config missing required keys: {missing}")

    expanded.setdefault("max_concurrency", 2)
    expanded.setdefault("timeout_seconds", 180)
    return expanded

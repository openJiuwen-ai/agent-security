# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Stage config loader with env-var expansion, cache, and validation.

Provides a general-purpose :func:`load_stage_config` that reads
``configs/<stage_name>/<stage_name>_config.yaml``, expands ``${VAR:-default}``
placeholders, caches the result, and optionally validates required keys.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

import yaml

from security_skill_scan.paths import CONFIG_DIR

_CACHE: dict[tuple[str, str], dict] = {}
"""Module-level cache: ``{(stage_name, config_root): config_dict}``."""


def _expand_env_vars(value: Any) -> Any:
    """Recursively expand ``${VAR:-default}`` patterns in strings."""
    if isinstance(value, str):
        _pattern = re.compile(r"\$\{([^:-]+):-([^}]*)\}")

        def _replace(m: re.Match[str]) -> str:
            var, default = m.group(1), m.group(2)
            return os.environ.get(var, default)

        return _pattern.sub(_replace, value)
    if isinstance(value, dict):
        return {k: _expand_env_vars(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand_env_vars(v) for v in value]
    return value


def load_stage_config(
    stage_name: str,
    config_root: Path | None = None,
) -> dict[str, Any]:
    """Load a stage configuration YAML, expanding env-var placeholders.

    Looks for ``configs/<stage_name>/<stage_name>_config.yaml`` relative to
    the project root.  *config_root* can be passed explicitly for tests.

    Results are cached in the module-level ``_CACHE`` dict.  Call
    :func:`clear_cache` to force a re-read, e.g. in tests.

    Args:
        stage_name: Short stage name, e.g. ``"llm"``.
        config_root: Config root directory.  If ``None``, resolved
            automatically to the project's ``configs/`` directory.

    Returns:
        Config dictionary with env-var placeholders expanded.

    Raises:
        ValueError: If the config contains a ``_required`` list and any of
            those keys are missing after expansion.
    """
    if config_root is None:
        config_root = CONFIG_DIR

    cache_key = (stage_name, str(Path(config_root).resolve()))
    if cache_key in _CACHE:
        return _CACHE[cache_key]

    config_path = config_root / stage_name / f"{stage_name}_config.yaml"

    if not config_path.exists():
        _CACHE[cache_key] = {}
        return _CACHE[cache_key]

    with open(config_path, encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}

    expanded = _expand_env_vars(raw)

    # Validate required keys if present
    required_keys = expanded.pop("_required", None)
    if isinstance(required_keys, list):
        missing = [k for k in required_keys if k not in expanded]
        if missing:
            raise ValueError(
                f"Stage config {stage_name!r} missing required keys: {missing}"
            )

    _CACHE[cache_key] = expanded
    return expanded


def clear_cache() -> None:
    """Clear the module-level config cache (useful in tests)."""
    _CACHE.clear()

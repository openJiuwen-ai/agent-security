"""Package-relative paths for bundled config files.

``configs/`` and ``stages/prompts/`` are package data, so they resolve
relative to this module both in a source checkout and in an installed wheel.
"""

from __future__ import annotations

import os
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
CONFIG_DIR = PACKAGE_DIR / "configs"

LLM_CONFIG_ENV = "SECURITY_SKILL_SCAN_LLM_CONFIG"
"""Environment variable that overrides the bundled LLM config path."""


def llm_config_path() -> Path:
    """Return the LLM config path, honoring ``SECURITY_SKILL_SCAN_LLM_CONFIG``."""
    override = os.environ.get(LLM_CONFIG_ENV)
    if override:
        return Path(override).expanduser()
    return CONFIG_DIR / "llm" / "llm_config.yaml"

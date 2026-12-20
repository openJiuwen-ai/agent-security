# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Environment boundary for Linux sandbox process runtimes."""

import os

from jiuwenbox.server.environment import inherited_environment, strip_service_credentials

# Non-secret daemon tuning knobs that must match the host server side.
_SANDBOX_DAEMON_ENV_KEYS = (
    "JIUWENBOX_PYTHON_FASTPATH",
    "JIUWENBOX_PYTHON_FASTPATH_WORKERS",
    "JIUWENBOX_PYTHON_FASTPATH_IDLE_TIMEOUT",
    "JIUWENBOX_PYTHON_FASTPATH_SCRIPT",
)


def build_process_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Build the sandbox process environment from the host allowlist.

    Host variables are inherited only from the curated allowlist, request
    overrides are applied after it, and service credentials are always
    stripped before the environment is handed to bwrap or a sandbox child.
    """
    environment = inherited_environment()
    if "HOME" in os.environ:
        environment.setdefault("HOME", os.environ["HOME"])
    for key in _SANDBOX_DAEMON_ENV_KEYS:
        value = os.environ.get(key)
        if value is not None:
            environment.setdefault(key, value)
    if extra:
        environment.update(extra)
    strip_service_credentials(environment)
    return environment

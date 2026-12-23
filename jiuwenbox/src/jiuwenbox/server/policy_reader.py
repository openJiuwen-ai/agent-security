# Copyright (c) Huawei Technologies Co., Ltd. 2025. All rights reserved.
"""Policy file reader for loading security policies from YAML files.

Shared by SandboxManager and ProxyManager to avoid duplicate policy loading logic.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

import yaml

from jiuwenbox.bundled_configs import default_policy_path
from jiuwenbox.logging_config import configure_logging
from jiuwenbox.models.policy import SecurityPolicy
from jiuwenbox.server.policy_engine import PolicyEngine

configure_logging()
logger = logging.getLogger(__name__)

JIUWENBOX_POLICY_PATH_ENV = "JIUWENBOX_POLICY_PATH"

#: Opt-in fail-fast switch. When truthy and the resolved policy file does not
#: exist -- whether it came from :data:`JIUWENBOX_POLICY_PATH_ENV`, from the
#: bundled package data or from an explicit ``policy_path`` -- the reader
#: refuses to construct so the server aborts startup instead of degrading to
#: ``SecurityPolicy()`` code defaults. Off by default to keep existing
#: deployments working.
JIUWENBOX_POLICY_STRICT_ENV = "JIUWENBOX_POLICY_STRICT"

_TRUE_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on"})

# Top-level YAML keys that don't represent sandbox-related configuration.
# A policy file whose effective sandbox-config keys are empty (i.e. its
# top-level key set is a subset of ``_META_KEYS | {"inference_privacy_proxies"}``)
# is treated as proxy-only and the server skips sandbox initialisation.
_META_KEYS: frozenset[str] = frozenset({"version", "name"})
_PROXY_ONLY_ALLOWED_KEYS: frozenset[str] = _META_KEYS | {"inference_privacy_proxies"}

#: Shown once at startup when the resolved policy file is absent. The two
#: "defaults" are not interchangeable: the bundled ``default-policy.yaml`` is a
#: curated baseline (28-entry seccomp block list, /home + /tmp lifecycle dirs,
#: 12 bind mounts, /dev/null and /dev/urandom), while ``SecurityPolicy()`` code
#: defaults leave every one of those empty and deny egress by default.
_FALLBACK_WARNING = (
    "Security policy file not found at %s (%s); falling back to SecurityPolicy "
    "code defaults. Those defaults are NOT the bundled default-policy.yaml: no "
    "host paths are bind-mounted, /home and /tmp are not created, "
    "syscall.blocked is empty (so no syscall filtering is applied) and "
    "network.egress.default is 'deny'. Sandboxes created under this policy are "
    "usually unusable. Set %s=1 to abort startup instead."
)


def _env_flag(name: str) -> bool:
    """Return True when ``name`` holds a conventional truthy value."""
    return os.environ.get(name, "").strip().lower() in _TRUE_VALUES


class PolicyFileMissingError(RuntimeError):
    """The policy file is absent and strict mode is on."""


class PolicyReader:
    """Reads security policy from YAML files."""

    def __init__(
        self,
        policy_engine: PolicyEngine | None = None,
        policy_path: Path | None = None,
    ) -> None:
        self.policy_engine = policy_engine or PolicyEngine()
        if policy_path is not None:
            self.policy_path = Path(policy_path)
            self._policy_source = "constructor"
        else:
            self.policy_path = self._resolve_policy_path()
            if os.environ.get(JIUWENBOX_POLICY_PATH_ENV):
                self._policy_source = JIUWENBOX_POLICY_PATH_ENV
            else:
                self._policy_source = "bundled default"
        self._strict = _env_flag(JIUWENBOX_POLICY_STRICT_ENV)
        present = self.policy_path.exists()
        self._log_resolved_policy_path(present)
        # Strict mode covers *every* missing-file path, not just the env-var
        # one: a bundled baseline that a wheel or a container image lost
        # degrades exactly like a mistyped JIUWENBOX_POLICY_PATH, so it has to
        # fail the same way.
        if not present and self._strict:
            raise PolicyFileMissingError(
                f"security policy file {self.policy_path} ({self._policy_source}) "
                f"does not exist and {JIUWENBOX_POLICY_STRICT_ENV} is set; "
                "refusing to start with SecurityPolicy code defaults"
            )

    def _log_resolved_policy_path(self, present: bool) -> None:
        try:
            resolved = self.policy_path.resolve()
        except OSError:
            resolved = self.policy_path
        if present:
            logger.info(
                "Loading security policy from %s (%s)",
                resolved,
                self._policy_source,
            )
        elif self._strict:
            # Startup is about to abort with ``PolicyFileMissingError``; a
            # "falling back to code defaults" line here would contradict the
            # exception that follows it.
            logger.info(
                "Security policy file not found at %s (%s); %s is set, so "
                "startup will abort",
                resolved,
                self._policy_source,
                JIUWENBOX_POLICY_STRICT_ENV,
            )
        # Non-strict, file missing: stay quiet here. ``load_policy()`` runs
        # right after construction on every startup path and owns the single
        # ERROR line for the degradation, so the same message is not printed
        # twice.

    @staticmethod
    def _resolve_policy_path() -> Path:
        env_path = os.environ.get(JIUWENBOX_POLICY_PATH_ENV)
        if env_path:
            return Path(env_path).expanduser()
        return default_policy_path()

    def load_policy(self) -> SecurityPolicy:
        if self.policy_path.exists():
            return self.policy_engine.load_policy_from_file(self.policy_path)

        try:
            resolved = self.policy_path.resolve()
        except OSError:
            resolved = self.policy_path
        if self._strict:
            # Normally raised in ``__init__``; this covers a file removed
            # between construction and the first load, so strict mode does not
            # depend on when the file disappeared.
            raise PolicyFileMissingError(
                f"security policy file {resolved} ({self._policy_source}) "
                f"does not exist and {JIUWENBOX_POLICY_STRICT_ENV} is set; "
                "refusing to start with SecurityPolicy code defaults"
            )
        # Error, not warning: this is a degraded state whose only visible
        # symptom is sandbox commands failing for reasons unrelated to the
        # command itself.
        logger.error(
            _FALLBACK_WARNING,
            resolved,
            self._policy_source,
            JIUWENBOX_POLICY_STRICT_ENV,
        )
        return SecurityPolicy()

    def load_policy_from_file(self, path: Path) -> SecurityPolicy:
        return self.policy_engine.load_policy_from_file(path)

    def is_proxy_only(self) -> bool:
        """Return True iff the YAML file only configures the inference proxy.

        "Proxy-only" means the operator wants jiuwenbox to act purely as an
        inference privacy router: the YAML's top-level keys are limited to
        :data:`_PROXY_ONLY_ALLOWED_KEYS` and the proxy listener is actually
        enabled (``listen_port > 0``). When this is the case the server skips
        the sandbox subsystem entirely (no ``ProcessRuntime``, no idle
        reaper, no zombie reaper) and only runs the proxy lifecycle.
        """
        if not self.policy_path.exists():
            return False
        try:
            with open(self.policy_path, encoding="utf-8") as f:
                data = yaml.safe_load(f)
        except (OSError, UnicodeError, yaml.YAMLError):
            return False
        if not isinstance(data, dict):
            return False
        top_keys = set(data.keys())
        if not top_keys.issubset(_PROXY_ONLY_ALLOWED_KEYS):
            return False
        proxy_section = data.get("inference_privacy_proxies")
        if not isinstance(proxy_section, dict):
            return False
        try:
            port = int(proxy_section.get("listen_port", 0) or 0)
        except (TypeError, ValueError):
            return False
        return port > 0

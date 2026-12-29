# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""W2 path guard components wired into :class:`PermissionEngine`."""

from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy
from pathlib import Path
from typing import Any

from ..config_access import (
    builtin_section,
    runtime_immutable_roots,
    runtime_path,
    runtime_skill_read_roots,
    runtime_trusted_dirs,
    runtime_workspace_root,
)
from ..models import PermissionResult
from ..routing import CandidateKind, RouteContext
from .file_guard import FileGuardChecker, build_file_guard_checker
from .immutable_control_plane import ImmutableControlPlaneGuard
from .native_context import native_accesses
from .package_switch import package_rules_enabled, package_rules_explicitly_enabled
from .sensitive_paths import (
    merge_builtin_sensitive_paths,
    normalize_builtin_sensitive_paths,
    package_sensitive_paths,
)


def _permissions_for_file_guard(
    config: Mapping[str, Any],
    *,
    builtin_replaces_package: bool = True,
) -> dict[str, Any]:
    """Merge top-level ``file_guard.paths`` with the effective builtin floors.

    The effective builtin set is the upstream ``builtin.sensitive_paths``
    channel when it carries usable entries — the embedded package floors (d2)
    stay inert so a host that owns the data cannot be silently widened or
    pinned by this package's copy. An empty or unusable upstream list falls
    back to the package floors when the host explicitly turns
    ``package_builtin_rules`` on. Merged paths can never widen a builtin path
    to allow.

    ``package_builtin_rules`` switches the package floors only: with the
    switch off, upstream data the host explicitly supplied still applies
    (replacement mode), while the legacy union mode keeps its old "no floors
    at all" behaviour.

    ``builtin_replaces_package=False`` keeps the legacy union (package floors
    prepended) for consumers whose ``builtin`` section is this package's own
    injected runtime profile (:mod:`...runtime.config`, marked by
    ``_runtime_profile_builtin``), not upstream data. ``None`` on
    :class:`FileGuardComponent` selects between the two from that marker.
    """

    perms = dict(config)
    raw_paths = builtin_section(config).get("sensitive_paths")
    host_paths = raw_paths if isinstance(raw_paths, list) else []
    switch = config.get("package_builtin_rules")
    if not package_rules_enabled(switch):
        # The switch disables the package floors only. Upstream data the host
        # explicitly supplied still applies in replacement mode; the legacy
        # union mode keeps its old "no floors at all" behaviour.
        raw_paths = host_paths if builtin_replaces_package else []
    elif builtin_replaces_package and normalize_builtin_sensitive_paths(host_paths):
        raw_paths = host_paths
    elif package_rules_explicitly_enabled(switch):
        raw_paths = [*package_sensitive_paths(), *host_paths]
    else:
        raw_paths = host_paths
    return merge_builtin_sensitive_paths(perms, raw_paths)


class FileGuardComponent:
    """Native / legacy file_guard path policy (Pipeline B)."""

    def __init__(self, *, builtin_replaces_package: bool | None = True) -> None:
        """``True`` replaces the package floors with upstream data, ``False``
        keeps the legacy union, ``None`` decides in :meth:`configure` from the
        ``_runtime_profile_builtin`` marker that
        :func:`...runtime.config.effective_runtime_config` sets when it injects
        its own defaults.yaml catalog."""

        self._builtin_replaces_package = builtin_replaces_package
        self._checker: FileGuardChecker | None = None
        self._read_deny_only = False

    def configure(self, config: Mapping[str, object]) -> None:
        if not isinstance(config, Mapping):
            raise TypeError("Engine configuration must be a mapping")
        workspace = runtime_path(config, "workspace_root") or runtime_workspace_root(config)
        agent_cwd = runtime_path(config, "cwd")
        trusted = [Path(item) for item in runtime_trusted_dirs(config)]
        replaces = self._builtin_replaces_package
        if replaces is None:
            # Runtime auto mode: injected defaults keep the legacy union; a
            # host-composed builtin section takes the SDK replacement
            # semantics so both engines agree on the same effective floors.
            replaces = config.get("_runtime_profile_builtin") is not True
        perms = _permissions_for_file_guard(
            config,
            builtin_replaces_package=replaces,
        )
        section = perms.get("file_guard")
        self._read_deny_only = isinstance(section, Mapping) and section.get("read_deny_only") is True
        enabled = True
        if isinstance(section, Mapping) and section.get("enabled") is False:
            enabled = False
        if not enabled:
            self._checker = None
            return
        self._checker = build_file_guard_checker(
            perms,
            workspace_root=workspace,
            trusted_dirs=trusted,
            agent_cwd=agent_cwd,
            skill_read_roots=runtime_skill_read_roots(config),
        )

    def active(self) -> bool:
        """True after configure built a checker. A disabled file_guard stays inactive."""

        return self._checker is not None

    def collect_ask_accesses(
        self,
        tool_name: str,
        tool_args: Mapping[str, object],
    ) -> list[tuple[str, str]]:
        """ASK paths from the configured checker. Inactive file_guard returns none."""

        if self._checker is None:
            return []
        return [
            (path, action)
            for path, action in self._checker.collect_ask_accesses(tool_name, tool_args)
        ]

    async def evaluate(
        self,
        tool_name: str,
        tool_args: Mapping[str, object],
        *,
        route: RouteContext | None = None,
        _audit: dict | None = None,
    ) -> PermissionResult | None:
        accesses = native_accesses()
        if accesses is not None:
            if route is not None and route.kind is not CandidateKind.ORIGINAL:
                return None
            if self._checker is None:
                return None
            if _audit is not None and accesses:
                _audit["accesses"] = accesses
            return self._checker.evaluate_accesses(accesses)
        # Standard extraction follows nested shell scopes itself. An unwrapped
        # permission view flattens those scopes and can invent resource paths.
        # Keep the legacy read_deny_only dispatch contract unchanged.
        if route is not None and route.kind is CandidateKind.SUBCOMMAND:
            return None
        if route is not None and route.kind is CandidateKind.UNWRAPPED and not self._read_deny_only:
            return None
        if self._checker is None:
            return None
        return self._checker.evaluate(tool_name, tool_args, _audit=_audit)


class ImmutableControlPlaneComponent:
    """Host control-plane write protection.

    Independent of ``file_guard.enabled``. Unloaded when the top-level
    ``enabled`` switch is false, including raw policy queries.
    """

    def __init__(self) -> None:
        self._guard: ImmutableControlPlaneGuard | None = None

    def configure(self, config: Mapping[str, object]) -> None:
        if not isinstance(config, Mapping):
            raise TypeError("Engine configuration must be a mapping")
        # Same master switch as PermissionEngine.check_permission. A false
        # value unloads the guard before root validation, so a disabled
        # engine can still be built when roots are present.
        if config.get("enabled", True) is False:
            self._guard = None
            return
        roots = runtime_immutable_roots(config)
        workspace = runtime_path(config, "workspace_root") or runtime_workspace_root(config)
        agent_cwd = runtime_path(config, "cwd")
        perms = config
        if not roots:
            self._guard = None
            return
        # The original guard resolved relative paths against the workspace, or
        # the process cwd when the workspace was missing. The cwd now has to
        # be passed in. Without either base, a relative write would skip the
        # control plane.
        if workspace is None and agent_cwd is None:
            raise ValueError(
                "runtime.immutable_control_roots requires runtime.workspace_root "
                "or runtime.cwd"
            )
        self._guard = ImmutableControlPlaneGuard(
            list(roots),
            workspace_root=workspace,
            permission_config=deepcopy(dict(perms)) if isinstance(perms, Mapping) else None,
            agent_cwd=agent_cwd,
        )

    async def evaluate(
        self,
        tool_name: str,
        tool_args: Mapping[str, object],
        *,
        route: RouteContext | None = None,
    ) -> PermissionResult | None:
        if route is not None and route.kind is not CandidateKind.ORIGINAL:
            return None
        if self._guard is None or not self._guard.enabled:
            return None
        accesses = native_accesses()
        if accesses is not None:
            return self._guard.evaluate_accesses(accesses)
        return self._guard.evaluate(tool_name, tool_args)


__all__ = ["FileGuardComponent", "ImmutableControlPlaneComponent"]

# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Write protection for host control-plane paths.

The host supplies the roots. ``ImmutableControlPlaneComponent`` leaves this
guard unloaded when the top-level ``enabled`` switch is false, so the
protection follows the permission master switch. It is a tool-layer boundary;
operating-system isolation is still required against arbitrary native code
that path extraction cannot observe.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from ..models import (
    PermissionLevel,
    PermissionResult,
)
from .git_control_plane import is_git_control_path
from .outbound_paths import InvalidFileArgument, resolve_policy_path
from .path_extract import (
    NativeAccessAnalysis,
    ShellPathAnalysisLimitError,
    ShellPathUnresolvedCwdError,
    ShellPathUnresolvedShellError,
    extract_accesses_native_analysis,
    shell_type_for_file_access,
)
from .shell_readonly import is_read_only_shell

_PROJECT_EXECUTABLE_FILES = frozenset({
    "package.json",
    "pyproject.toml",
    "setup.py",
    "makefile",
    "cmakelists.txt",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    "pom.xml",
    "build.rs",
    ".gitlab-ci.yml",
    ".gitlab-ci.yaml",
})


def _canonical(path: Path) -> str:
    try:
        value = resolve_policy_path(path.expanduser())
    except (OSError, RuntimeError):
        value = path.expanduser().absolute()
    return os.path.normcase(os.path.normpath(str(value)))


def _is_under(path: str, root: str) -> bool:
    try:
        return os.path.commonpath((path, root)) == root
    except ValueError:
        return False


def _is_project_execution_config(path: str, workspace: str | None, action: str) -> bool:
    if workspace is None or not _is_under(path, workspace):
        return False
    relative = os.path.relpath(path, workspace).replace("\\", "/").lower()
    name = relative.rsplit("/", 1)[-1]
    return (
        name in _PROJECT_EXECUTABLE_FILES
        or relative.startswith(".github/workflows/")
        or is_git_control_path(Path(path), action, Path(workspace))
        or relative == ".vscode/tasks.json"
    )


class ImmutableControlPlaneGuard:
    """Deny writes/executes below host-provided immutable roots."""

    def __init__(
        self,
        roots: Sequence[Path],
        *,
        workspace_root: Path | None,
        permission_config: Mapping[str, Any] | None = None,
        agent_cwd: Path | None = None,
    ) -> None:
        self._roots = tuple(dict.fromkeys(_canonical(Path(root)) for root in roots))
        self._workspace_root = workspace_root
        self._workspace = _canonical(workspace_root) if workspace_root is not None else None
        self._permission_config = permission_config
        self._agent_cwd = agent_cwd

    @property
    def enabled(self) -> bool:
        return bool(self._roots or self._workspace)

    def evaluate(
        self,
        tool_name: str,
        tool_args: Mapping[str, Any],
    ) -> PermissionResult | None:
        if not self.enabled:
            return None
        # Relative paths use the workspace. ``runtime.cwd`` is the explicit
        # stand-in for the old process-cwd fallback, and only when no
        # workspace was given. Glob and outbound tools still prefer cwd.
        resolution_root = self._workspace_root or self._agent_cwd
        try:
            analysis = extract_accesses_native_analysis(
                tool_name,
                dict(tool_args),
                resolution_root,
                self._permission_config,
                agent_cwd=self._agent_cwd,
            )
            result = self.evaluate_accesses([(p, a) for p, a, _ in analysis.accesses])
            if result is not None and result.permission == PermissionLevel.DENY:
                return result
            if self._roots and self._unresolved_control_access(analysis):
                return PermissionResult(
                    PermissionLevel.DENY, "file_guard:unresolved_shell",
                    "Incomplete control-plane path analysis",
                )
            return result
        except InvalidFileArgument as exc:
            return PermissionResult(PermissionLevel.DENY, "file_guard:invalid_argument", str(exc))
        except ShellPathAnalysisLimitError as exc:
            return PermissionResult(
                permission=PermissionLevel.DENY,
                matched_rule="file_guard:analysis_limit",
                reason=str(exc),
            )
        except ShellPathUnresolvedCwdError as exc:
            command = str(tool_args.get("command", "") or tool_args.get("cmd", ""))
            if is_read_only_shell(command, shell_type_for_file_access(tool_name, tool_args)):
                return None
            return PermissionResult(
                permission=PermissionLevel.DENY,
                matched_rule="file_guard:unresolved_cwd",
                reason=str(exc),
            )
        except ShellPathUnresolvedShellError as exc:
            # An opaque child/group has no complete read-only proof. Never
            # treat failed shell analysis as absence of write/exec effects.
            return PermissionResult(
                permission=PermissionLevel.DENY,
                matched_rule="file_guard:unresolved_shell",
                reason=str(exc),
            )

    def _unresolved_control_access(self, analysis: NativeAccessAnalysis) -> bool:
        if analysis.dynamic_path_access or analysis.opaque_execution:
            return True
        # Keep literal references embedded in otherwise opaque argument strings.
        if any(
            re.search(re.escape(root) + r"(?![\w.-])", os.path.normcase(segment))
            for segment in analysis.uncertain_segments for root in self._roots
        ):
            return True
        for path in analysis.uncertain_paths():
            canonical = _canonical(path)
            if any(_is_under(canonical, root) for root in self._roots):
                return True
        return False

    def evaluate_accesses(self, accesses) -> PermissionResult | None:
        """Apply the same control-plane checks to authenticated native paths."""
        if not self.enabled:
            return None
        pending = None
        for path, action in accesses:
            if action not in {"write", "exec", "delete"}:
                continue
            canonical = _canonical(path)
            for root in self._roots:
                if _is_under(canonical, root):
                    return PermissionResult(
                        permission=PermissionLevel.DENY,
                        reason=f"Protected control-plane path cannot be modified: {path}",
                        matched_rule="immutable_control_plane",
                        external_paths=[canonical],
                    )
            if pending is None and _is_project_execution_config(canonical, self._workspace, action):
                pending = PermissionResult(
                    permission=PermissionLevel.ASK,
                    reason=f"Project execution configuration requires one-time approval: {path}",
                    matched_rule="immutable_project_execution_config",
                    external_paths=[canonical],
                )
        return pending


__all__ = ["ImmutableControlPlaneGuard"]

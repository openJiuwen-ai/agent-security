# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Git mutations require exact confirmation, independently of the general policy."""

import configparser
import os
import stat
from pathlib import Path

from ..config_access import runtime_path, runtime_workspace_root
from ..models import PermissionLevel, PermissionResult
from .native_context import native_accesses
from .outbound_paths import InvalidFileArgument, is_unc_path, resolve_policy_path
from .path_extract import (
    NativeAccessAnalysis,
    ShellPathAnalysisLimitError,
    ShellPathUnresolvedCwdError,
    ShellPathUnresolvedShellError,
    extract_accesses_native,
)

# Reuse the DLL's exact-only, non-persistent project confirmation contract.
GIT_CONTROL_PLANE_RULE = "immutable_project_execution_config"
# Git hook entry points grouped by operation (git-scm.com/docs/githooks).
GIT_HOOK_BASENAMES = frozenset({
    # Commit, merge and history changes
    "pre-commit", "prepare-commit-msg", "commit-msg", "post-commit",
    "pre-merge-commit", "post-merge", "pre-rebase", "post-rewrite",
    # Push, receive and reference updates
    "pre-push", "pre-receive", "update", "proc-receive", "post-receive",
    "post-update", "push-to-checkout", "reference-transaction",
    # Worktree, index and maintenance
    "post-checkout", "post-index-change", "fsmonitor-watchman", "pre-auto-gc",
    # Mail patches and Perforce integration
    "sendemail-validate", "applypatch-msg", "pre-applypatch", "post-applypatch",
    "p4-pre-submit", "p4-prepare-changelist", "p4-changelist", "p4-post-changelist",
})


def _configured_hook(source: Path, parent: Path, root: Path | None = None) -> bool:
    """Read a bounded local config. Retain protection on includes or ambiguity."""
    if is_unc_path(source):
        return True
    try:
        info = source.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        return True
    with source.open(encoding="utf-8-sig") as stream:
        data = stream.read(65537)
    if len(data) > 65536:
        return True
    config = configparser.RawConfigParser(allow_no_value=True, inline_comment_prefixes=("#", ";"))
    config.read_string(data)
    for section in config.sections():
        if section.lower().startswith("include"):
            return True
        if section.lower() != "core" or not config.has_option(section, "hookspath"):
            continue
        value = config.get(section, "hookspath")
        if not value or any(c in value for c in "%\\\n"):
            return True
        directory = Path(value.strip('"')).expanduser()
        if not directory.is_absolute():
            if root is None:
                return True
            directory = root / directory
        if is_unc_path(directory) or resolve_policy_path(directory) == parent:
            return True
    return False


def _custom_hook(path: Path, workspace: Path | None) -> bool:
    """Only exempt ordinary names within a known local workspace."""
    if workspace is None or is_unc_path(path) or is_unc_path(workspace):
        return True
    if ".." in path.parts or os.environ.get("GIT_CONFIG_COUNT") or os.environ.get("GIT_DIR"):
        return True
    try:
        workspace = resolve_policy_path(workspace)
        path = resolve_policy_path(path.parent) / path.name
        if is_unc_path(path) or not path.is_relative_to(workspace):
            return True
        home = Path.home()
        global_config = os.environ.get("GIT_CONFIG_GLOBAL")
        xdg = Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config")
        sources = [Path(global_config)] if global_config else [home / ".gitconfig", xdg / "git/config"]
        if any(_configured_hook(source, path.parent) for source in sources):
            return True
        for depth, root in enumerate(path.parents):
            if depth >= 32:
                return True
            git = root / ".git"
            try:
                info = git.lstat()
            except FileNotFoundError:
                if root == workspace:
                    break
                continue
            if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                return True
            sources = (git / "config", git / "config.worktree")
            if any(_configured_hook(source, path.parent, root) for source in sources):
                return True
            if root == workspace:
                break
    except (OSError, RuntimeError, ValueError, configparser.Error):
        return True
    return False


def is_git_control_path(
    path: Path, action: str, workspace: Path | None = None, *, resolved: bool = True,
) -> bool:
    parts = [part.lower() for part in path.parts]
    name = path.name.lower()
    if name.endswith(".sample") and action != "exec":
        return False
    # Custom core.hooksPath need not contain a "hooks" segment. Keep exact
    # entry names and script wrappers without treating update.* as a hook.
    stem, suffix = os.path.splitext(name)
    if stem in GIT_HOOK_BASENAMES:
        if "hooks" in parts[:-1]:
            return True
        if not resolved:
            return any(part.endswith(".git") for part in parts[:-1])
        if not suffix:
            return _custom_hook(path, workspace)
        if suffix in {".sh", ".exe"}:
            return True
    if name in {".git", "gitdir", "commondir", "config.worktree"}:
        return True
    if name == "config" and (".git" in parts[:-1] or path.parent.name.lower().endswith(".git")):
        return True
    for i, part in enumerate(parts[:-1]):
        if part.endswith(".git") and parts[i + 1] == "hooks":
            return True
        if part == ".git" and parts[i + 1] in {"worktrees", "modules"} and "hooks" in parts[i + 2:]:
            return True
    return False


def check_git_accesses(accesses, workspace: Path | None = None) -> PermissionResult | None:
    if not any(action != "read" for _, action in accesses):
        return None
    paths, targets = [], []
    for path, action in accesses:
        if action not in {"read", "write", "delete", "exec"}:
            raise ValueError(f"Invalid file action: {action}")
        try:
            if not path.is_absolute():
                raise ValueError("Absolute path required")
            if path.drive:
                path = Path(path.drive + str(path)[len(path.drive):].split(":", 1)[0])
            canonical = resolve_policy_path(path)
        except (OSError, RuntimeError, ValueError):
            if action == "read":
                continue
            return PermissionResult(PermissionLevel.DENY, GIT_CONTROL_PLANE_RULE, "无法核实文件路径")
        paths.append(os.path.normcase(str(canonical)))
        if action == "read":
            continue
        if is_git_control_path(path, action, workspace) or (
            path != canonical and is_git_control_path(canonical, action, workspace)
        ):
            targets.append(paths[-1])
    if not targets:
        return None
    return PermissionResult(
        PermissionLevel.ASK, GIT_CONTROL_PLANE_RULE,
        "Git 控制面变更需要当次精确授权：" + "、".join(dict.fromkeys(targets)),
        external_paths=list(dict.fromkeys(paths)), manual_approval_required=True,
    )


def _incomplete_git_access(analysis: NativeAccessAnalysis, workspace: Path | None) -> bool:
    # A lexical hint can require denial, never an approval for a guessed path.
    if analysis.dynamic_path_access or analysis.opaque_execution:
        for raw, action in analysis.unresolved_targets:
            path = Path(raw.strip("\"'").replace("\\", "/"))
            if path.name and is_git_control_path(path, action, workspace, resolved=False):
                return True
    if analysis.uncertain_segments:
        return any(
            is_git_control_path(path, "exec", workspace, resolved=resolved)
            for path, resolved in analysis.uncertain_operands()
        )
    return False


def check_git_tool(tool, args, config):
    workspace = runtime_path(config, "workspace_root") or runtime_workspace_root(config)
    observed = native_accesses()
    if observed is not None:
        return check_git_accesses(observed, workspace)
    cwd = runtime_path(config, "cwd")
    analysis = NativeAccessAnalysis()
    incomplete = PermissionResult(
        PermissionLevel.DENY, GIT_CONTROL_PLANE_RULE, "Git 文件操作解析不完整",
    )
    try:
        accesses = extract_accesses_native(
            tool, args, workspace or cwd or Path.cwd(), config, agent_cwd=cwd, analysis=analysis,
        )
        failed = False
    except InvalidFileArgument as exc:
        return PermissionResult(PermissionLevel.DENY, "file_guard:invalid_argument", str(exc))
    except (ShellPathAnalysisLimitError, ShellPathUnresolvedCwdError, ShellPathUnresolvedShellError):
        accesses = analysis.accesses
        failed = True
    try:
        if _incomplete_git_access(analysis, workspace):
            return incomplete
    except (InvalidFileArgument, ShellPathAnalysisLimitError) as exc:
        return PermissionResult(PermissionLevel.DENY, "file_guard:unresolved_shell", str(exc))
    result = check_git_accesses([(path, action) for path, action, _ in accesses], workspace)
    return incomplete if failed and result else result

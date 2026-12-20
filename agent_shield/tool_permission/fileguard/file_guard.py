# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""文件路径防护（Pipeline B）：``file_guard`` + ExternalDirectory Legacy 投影.

独立于工具级 tool_policy（Pipeline A）。关闭 ``file_guard.enabled`` 时整层路径
防护不参与判定（含旧 ``external_directory`` 等价检查）。

配置编译见 :func:`normalize_path_guard_config`（§5.5）；判定入口为
:class:`FileGuardChecker`。
"""

from __future__ import annotations

import logging
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Literal

from ..models import PermissionLevel, PermissionResult, PathHit
from .glob_patterns import validated_glob_patterns
from .outbound_paths import InvalidFileArgument, is_unc_path, resolve_policy_path
from .path_extract import (
    ShellPathAnalysisLimitError,
    ShellPathUnresolvedCwdError,
    ShellPathUnresolvedShellError,
)
from .path_policy import (
    strictest as tiered_strictest,
)
from .policy_sources import POLICY_SOURCE_IDS, SOURCE_BUILTIN, SOURCE_USER
from .tool_categories import (
    is_shell_tool,
    shell_tools_from_config,
)

logger = logging.getLogger(__name__)

FileGuardMode = Literal["legacy", "native"]
FileGuardMatch = Literal["prefix", "glob"]
FileGuardAction = Literal["read", "write", "exec"]

_WRITE_PATH_TOOLS = frozenset({
    "write_file", "edit_file", "write_text_file", "write", "search_replace",
})

_LEVEL_ORDER = {
    PermissionLevel.DENY: 0,
    PermissionLevel.ASK: 1,
    PermissionLevel.ALLOW: 2,
}


@dataclass(frozen=True)
class FileGuardAxisDefaults:
    read: PermissionLevel
    write: PermissionLevel
    exec: PermissionLevel


@dataclass(frozen=True)
class FileGuardPathRule:
    path: str
    read: PermissionLevel
    write: PermissionLevel
    exec: PermissionLevel
    match: FileGuardMatch = "prefix"
    source: str = ""
    explicit_axes: frozenset[str] = frozenset()
    ignore_case: bool = False

    def matches(self, path: str) -> bool:
        pattern = self.path.replace("\\", "/")
        if self.ignore_case:
            pattern, path = pattern.lower(), path.lower()
        if self.match == "glob":
            # Glob rules also match parent directories level by level, so a
            # ``dir/*`` style rule reaches files at any depth below ``dir``
            # (develop PathMatcher.match_path parity). Prefix behaviour is
            # unchanged: a prefix rule already hits every child path.
            return _match_glob_with_parents(pattern, path)
        prefix = pattern.rstrip("/")
        return path == prefix or path.startswith(prefix + "/")


@dataclass(frozen=True)
class EffectiveFileGuardConfig:
    """加载期编译后的路径防护生效视图（不写回调用方 dict）。"""

    enabled: bool
    mode: FileGuardMode
    defaults: FileGuardAxisDefaults
    paths: tuple[FileGuardPathRule, ...]
    workspace_root: Path | None
    source_order: tuple[str, ...] = ()
    composed: bool = False
    read_deny_only: bool = False


def _parse_level(raw: Any, default: PermissionLevel = PermissionLevel.ASK) -> PermissionLevel:
    if isinstance(raw, PermissionLevel):
        return raw
    if isinstance(raw, str):
        v = raw.strip().lower()
        if v in ("allow", "ask", "deny"):
            return PermissionLevel(v)
    return default


def _axis_from_star(action: Any) -> FileGuardAxisDefaults:
    level = _parse_level(action, PermissionLevel.ASK)
    return FileGuardAxisDefaults(read=level, write=level, exec=level)


def _posix_norm(p: str | Path) -> str:
    try:
        return resolve_policy_path(Path(p).expanduser()).as_posix()
    except (OSError, RuntimeError):
        return str(p).replace("\\", "/").rstrip("/") or str(p).replace("\\", "/")


def _expand_raw(raw: str) -> str:
    return os.path.expandvars(os.path.expanduser(raw.strip()))


def _apply_implications(
    read: PermissionLevel,
    write: PermissionLevel,
    exec_: PermissionLevel,
    *,
    path_label: str,
    read_deny_only: bool = False,
) -> tuple[PermissionLevel, PermissionLevel, PermissionLevel]:
    """A read deny also denies write and exec, unless read_deny_only keeps it on read."""
    if read_deny_only:
        if write == PermissionLevel.ALLOW or exec_ == PermissionLevel.ALLOW:
            if read == PermissionLevel.DENY:
                logger.warning(
                    "[file_guard] implication.conflict path=%s write=%s exec=%s read=deny "
                    "(explicit deny wins over Write/Exec⇒Read)",
                    path_label,
                    write.value,
                    exec_.value,
                )
                return read, write, exec_
            return PermissionLevel.ALLOW, write, exec_
        return read, write, exec_
    if read == PermissionLevel.DENY:
        return read, PermissionLevel.DENY, PermissionLevel.DENY
    if write == PermissionLevel.ALLOW or exec_ == PermissionLevel.ALLOW:
        return PermissionLevel.ALLOW, write, exec_
    return read, write, exec_


def _compile_path_entry(
    path_raw: str,
    *,
    read: Any = None,
    write: Any = None,
    exec_: Any = None,
    match: FileGuardMatch = "prefix",
    default_level: PermissionLevel = PermissionLevel.ASK,
    source: str = "",
    explicit_axes: frozenset[str] = frozenset(),
    ignore_case: bool = False,
    read_deny_only: bool = False,
) -> FileGuardPathRule | None:
    path_s = str(path_raw).strip()
    if not path_s or path_s == "*":
        return None
    r = _parse_level(read, default_level) if read is not None else default_level
    w = _parse_level(write, default_level) if write is not None else default_level
    e = _parse_level(exec_, default_level) if exec_ is not None else default_level
    r, w, e = _apply_implications(r, w, e, path_label=path_s, read_deny_only=read_deny_only)
    if match == "prefix":
        # 过短前缀（无 /）跳过，避免 "C:" 误匹配整盘（对齐 ExternalDirectory）
        norm = path_s.replace("\\", "/").rstrip("/")
        if "/" not in norm:
            return None
        try:
            path_s = _posix_norm(_expand_raw(path_s))
        except (OSError, RuntimeError, ValueError):
            path_s = norm
        if "/" not in path_s.rstrip("/"):
            return None
    return FileGuardPathRule(
        path=path_s, read=r, write=w, exec=e, match=match,
        source=source, explicit_axes=explicit_axes,
        ignore_case=ignore_case,
    )


def _has_axis_dict(raw: Any) -> bool:
    return isinstance(raw, dict) and any(k in raw for k in ("read", "write", "exec"))


def _has_native_file_guard(fg: Mapping[str, Any], permissions: Mapping[str, Any]) -> bool:
    """判定是否进入 Native 语义。

    - 显式 ``defaults.read/write/exec`` → Native
    - 显式 ``workspace.read/write/exec`` → Native（路径由运行时 workspace_root 绑定）
    - ``paths`` 含 ``match: glob`` → Native
    - 仅有 ``paths`` 且**没有**旧 ``external_directory`` → Native
    - 仅有 ``paths``（如 /add-dir 写入）且仍有 ``external_directory`` → 保持 Legacy，
      把 paths 编译进 Legacy 规则，避免误取消 workspace 隐式放行
    """
    if _has_axis_dict(fg.get("defaults")) or _has_axis_dict(fg.get("workspace")):
        return True
    paths = fg.get("paths")
    if not isinstance(paths, list) or not paths:
        return False
    if any(isinstance(p, dict) and p.get("match") == "glob" for p in paths):
        return True
    ext = permissions.get("external_directory")
    if isinstance(ext, (dict, str)) and bool(ext):
        return False
    return True


def _compile_workspace_axis_rule(
    workspace_cfg: Any,
    *,
    workspace_root: Path | None,
    read_deny_only: bool = False,
) -> FileGuardPathRule | None:
    """把 ``file_guard.workspace`` 编译为绑定 ``workspace_root`` 的前缀规则。

    路径不写在 YAML 里，由 ``resolve_workspace_dir()`` / 引擎构造时的
    ``workspace_root`` 提供。拿不到 root 时 WARN 并跳过（不应用该规则）。
    """
    if not _has_axis_dict(workspace_cfg):
        return None
    if workspace_root is None:
        logger.warning(
            "[file_guard] workspace.rule_skipped reason=no_workspace_root "
            "(file_guard.workspace is set but workspace_root was not resolved)",
        )
        return None
    if not isinstance(workspace_cfg, dict):
        return None
    return _compile_path_entry(
        str(workspace_root),
        read=workspace_cfg.get("read"),
        write=workspace_cfg.get("write"),
        exec_=workspace_cfg.get("exec"),
        match="prefix",
        default_level=PermissionLevel.ASK,
        read_deny_only=read_deny_only,
    )


def _explicit_enabled(fg: Mapping[str, Any] | None) -> bool | None:
    if not isinstance(fg, dict) or "enabled" not in fg:
        return None
    return bool(fg.get("enabled"))


def normalize_path_guard_config(
    permissions: Mapping[str, Any] | None,
    *,
    workspace_root: Path | None = None,
    trusted_dirs: Sequence[Path] | None = None,
) -> EffectiveFileGuardConfig:
    """把 ``permissions`` + 运行时 ``trusted_dirs`` 编译为生效配置（只读副本语义）。"""
    perms = permissions if isinstance(permissions, Mapping) else {}
    fg_raw = perms.get("file_guard")
    fg: dict[str, Any] = dict(fg_raw) if isinstance(fg_raw, dict) else {}
    read_deny_only = fg.get("read_deny_only") is True
    trusted = list(trusted_dirs or [])
    ext = perms.get("external_directory")
    composition = perms.get("composition")
    composed = isinstance(composition, dict)
    source_order = tuple(composition.get("source_order", ())) if composed else ()
    if composed and SOURCE_USER not in source_order:
        trusted = []
        ext = None
    has_ext = isinstance(ext, (dict, str)) and bool(ext)
    has_trusted = bool(trusted)

    explicit = _explicit_enabled(fg)
    if explicit is not None:
        enabled = explicit
    elif has_ext or has_trusted:
        enabled = True
    else:
        enabled = False

    ws = resolve_policy_path(Path(workspace_root)) if workspace_root is not None else None
    native = composed or _has_native_file_guard(fg, perms)

    if not enabled:
        return EffectiveFileGuardConfig(
            enabled=False,
            mode="native" if native else "legacy",
            defaults=FileGuardAxisDefaults(
                read=PermissionLevel.ASK,
                write=PermissionLevel.ASK,
                exec=PermissionLevel.ASK,
            ),
            paths=(),
            workspace_root=ws,
            source_order=source_order,
            composed=composed,
            read_deny_only=read_deny_only,
        )

    if native:
        return _normalize_native(
            fg, ext=ext, workspace_root=ws, trusted_dirs=trusted,
            source_order=source_order, composed=composed, read_deny_only=read_deny_only,
        )

    return _normalize_legacy(
        ext=ext,
        workspace_root=ws,
        trusted_dirs=trusted,
        file_guard_paths=fg.get("paths") if isinstance(fg.get("paths"), list) else None,
        read_deny_only=read_deny_only,
    )


def _normalize_legacy(
    *,
    ext: Any,
    workspace_root: Path | None,
    trusted_dirs: Sequence[Path],
    file_guard_paths: list[Any] | None = None,
    read_deny_only: bool = False,
) -> EffectiveFileGuardConfig:
    star_action: Any = "ask"
    allow_prefixes: list[tuple[str, str]] = []  # (path, action)
    if isinstance(ext, str):
        star_action = ext
    elif isinstance(ext, dict):
        star_action = ext.get("*", "ask")
        for key, action in ext.items():
            if key == "*" or not isinstance(key, str):
                continue
            if action not in ("allow", "ask", "deny"):
                continue
            allow_prefixes.append((key, str(action)))

    defaults = _axis_from_star(star_action)
    rules: list[FileGuardPathRule] = []

    # 隐式 workspace 全放行（仅 Legacy）
    if workspace_root is not None:
        ws_rule = _compile_path_entry(
            str(workspace_root),
            read="allow",
            write="allow",
            exec_="allow",
            match="prefix",
            read_deny_only=read_deny_only,
        )
        if ws_rule is not None:
            rules.append(ws_rule)

    for td in trusted_dirs:
        rule = _compile_path_entry(
            str(td),
            read="allow",
            write="allow",
            exec_="ask",
            match="prefix",
            read_deny_only=read_deny_only,
        )
        if rule is not None:
            rules.append(rule)

    for key, action in allow_prefixes:
        if action == "allow":
            rule = _compile_path_entry(
                key, read="allow", write="allow", exec_="ask", match="prefix",
                read_deny_only=read_deny_only,
            )
        else:
            rule = _compile_path_entry(
                key, read=action, write=action, exec_=action, match="prefix",
                read_deny_only=read_deny_only,
            )
        if rule is not None:
            rules.append(rule)

    # /add-dir 等写入的 file_guard.paths（无 glob）并入 Legacy
    if file_guard_paths:
        for item in file_guard_paths:
            if not isinstance(item, dict):
                continue
            if item.get("match") == "glob":
                continue
            path_v = item.get("path")
            if not isinstance(path_v, str) or not path_v.strip():
                continue
            rule = _compile_path_entry(
                path_v,
                read=item.get("read", "allow"),
                write=item.get("write", "allow"),
                exec_=item.get("exec", "ask"),
                match="prefix",
                read_deny_only=read_deny_only,
            )
            if rule is not None:
                rules.append(rule)

    return EffectiveFileGuardConfig(
        enabled=True,
        mode="legacy",
        defaults=defaults,
        paths=tuple(rules),
        workspace_root=workspace_root,
        read_deny_only=read_deny_only,
    )


def _normalize_native(
    fg: Mapping[str, Any],
    *,
    ext: Any,
    workspace_root: Path | None,
    trusted_dirs: Sequence[Path],
    source_order: tuple[str, ...] = (),
    composed: bool = False,
    read_deny_only: bool = False,
) -> EffectiveFileGuardConfig:
    raw_defaults = fg.get("defaults") if isinstance(fg.get("defaults"), dict) else {}
    # 若未写 defaults，可从 external_directory["*"] 迁移
    if not any(k in raw_defaults for k in ("read", "write", "exec")) and isinstance(ext, dict):
        defaults = _axis_from_star(ext.get("*", "ask"))
    elif not any(k in raw_defaults for k in ("read", "write", "exec")) and isinstance(ext, str):
        defaults = _axis_from_star(ext)
    else:
        defaults = FileGuardAxisDefaults(
            read=_parse_level(raw_defaults.get("read"), PermissionLevel.ASK),
            write=_parse_level(raw_defaults.get("write"), PermissionLevel.ASK),
            exec=_parse_level(raw_defaults.get("exec"), PermissionLevel.ASK),
        )

    rules: list[FileGuardPathRule] = []
    raw_paths = fg.get("paths")
    if isinstance(raw_paths, list):
        for item in raw_paths:
            if not isinstance(item, dict):
                continue
            path_v = item.get("path")
            if not isinstance(path_v, str) or not path_v.strip():
                continue
            match_v = item.get("match", "prefix")
            match: FileGuardMatch = "glob" if match_v == "glob" else "prefix"
            use_read_deny_only = read_deny_only and not composed
            explicit_axes = frozenset(axis for axis in ("read", "write", "exec") if axis in item)
            if item.get("read") == "deny" and not use_read_deny_only:
                explicit_axes |= {"write", "exec"}
            if composed or use_read_deny_only:
                read_level = item.get("read")
                write_level = item.get("write")
                exec_level = item.get("exec")
            else:
                read_level = item.get("read", defaults.read.value)
                write_level = item.get("write", defaults.write.value)
                exec_level = item.get("exec", defaults.exec.value)
            source = ""
            if composed:
                layer = item.get("layer")
                if layer is None or layer == "":
                    logger.warning("file_guard.paths rule missing layer; using unscoped precedence")
                elif not isinstance(layer, str) or layer not in POLICY_SOURCE_IDS:
                    raise ValueError("invalid file_guard.paths layer")
                else:
                    source = layer
                    if source not in source_order:
                        logger.warning("file_guard.paths layer %s is not enabled; skipping rule", source)
            rule = _compile_path_entry(
                path_v,
                read=read_level,
                write=write_level,
                exec_=exec_level,
                match=match,
                default_level=PermissionLevel.ASK,
                source=source,
                explicit_axes=explicit_axes,
                ignore_case=item.get("ignore_case") is True,
                read_deny_only=use_read_deny_only,
            )
            if rule is not None:
                rules.append(rule)

    # file_guard.workspace → 绑定运行时 workspace_root 的前缀规则
    ws_rule = _compile_workspace_axis_rule(
        fg.get("workspace"),
        workspace_root=workspace_root,
        read_deny_only=read_deny_only and not composed,
    )
    if ws_rule is not None:
        if composed:
            ws_rule = replace(ws_rule, source=SOURCE_USER, explicit_axes=frozenset({"read", "write", "exec"}))
        rules.append(ws_rule)

    # 运行时 trusted_dirs → allow 前缀（与 workspace 独立；项目 cwd / /add-dir 热更新）
    for td in trusted_dirs:
        rule = _compile_path_entry(
            str(td), read="allow", write="allow", exec_="ask", match="prefix",
            read_deny_only=read_deny_only and not composed,
        )
        if rule is not None:
            if composed:
                rule = replace(rule, source=SOURCE_USER, explicit_axes=frozenset({"read", "write", "exec"}))
            rules.append(rule)

    # 旧 external_directory 具名键作迁移源（不覆盖已有 paths）
    if isinstance(ext, dict):
        existing = {r.path for r in rules if r.match == "prefix"}
        for key, action in ext.items():
            if key == "*" or not isinstance(key, str) or action not in ("allow", "ask", "deny"):
                continue
            try:
                key_norm = _posix_norm(_expand_raw(key))
            except (OSError, RuntimeError, ValueError):
                key_norm = key.replace("\\", "/")
            if key_norm in existing:
                continue
            if action == "allow":
                rule = _compile_path_entry(
                    key, read="allow", write="allow", exec_="ask", match="prefix",
                    read_deny_only=read_deny_only and not composed,
                )
            else:
                rule = _compile_path_entry(
                    key, read=action, write=action, exec_=action, match="prefix",
                    read_deny_only=read_deny_only and not composed,
                )
            if rule is not None:
                if composed:
                    rule = replace(rule, source=SOURCE_USER, explicit_axes=frozenset({"read", "write", "exec"}))
                rules.append(rule)
                logger.warning(
                    "[file_guard] migrate.external_directory key=%s action=%s → file_guard.paths",
                    key,
                    action,
                )

    return EffectiveFileGuardConfig(
        enabled=True,
        mode="native",
        defaults=defaults,
        paths=tuple(rules),
        workspace_root=workspace_root,
        source_order=source_order,
        composed=composed,
        read_deny_only=read_deny_only,
    )


# ---------- Legacy 路径抽取（共用 path_extract；调用处只取路径、丢掉轴） ----------


def extract_paths_legacy(
    tool_name: str,
    tool_args: Mapping[str, Any],
    workspace: Path,
    permission_config: Mapping[str, Any] | None = None,
) -> list[Path]:
    """Legacy path list: shared ``path_extract`` core, paths only (no R/W/X)."""
    from .path_extract import extract_accesses_native

    paths: list[Path] = []
    for path, _action, _source in extract_accesses_native(
        tool_name, tool_args, workspace, permission_config,
    ):
        paths.append(path)
    return paths


def _tool_default_action(
    tool_name: str,
    permission_config: Mapping[str, Any] | None = None,
) -> FileGuardAction:
    if tool_name in _WRITE_PATH_TOOLS:
        return "write"
    if is_shell_tool(tool_name, shell_tools_from_config(permission_config)):
        # Legacy 不区分 exec；路径访问按 read 轴（与 ExternalDirectory 无轴一致，用同 defaults）
        return "read"
    return "read"


def _match_glob(pattern: str, path_posix: str) -> bool:
    """简单 glob：支持 ``**`` / ``*`` / ``?``（路径用 posix）。"""
    # 转成正则
    i = 0
    out: list[str] = []
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    try:
        return bool(re.fullmatch("".join(out), path_posix))
    except re.error:
        return False


def _match_glob_with_parents(pattern: str, path_posix: str) -> bool:
    """Glob match on the path itself, then on each parent directory level."""
    if not pattern or not path_posix:
        return False
    if _match_glob(pattern, path_posix):
        return True
    try:
        parents = Path(path_posix).parents
    except (ValueError, OSError):
        return False
    for parent in parents:
        parent_str = str(parent).replace("\\", "/")
        if (
            _match_glob(pattern, parent_str)
            or _match_glob(pattern, parent_str + "/")
            or _match_glob(pattern, parent_str + "/*")
        ):
            return True
    return False


def _level_for_action(rule: FileGuardPathRule, action: FileGuardAction) -> PermissionLevel:
    if action == "write":
        return rule.write
    if action == "exec":
        return rule.exec
    return rule.read


class FileGuardChecker:
    """路径防护判定器（Legacy / Native 共用入口）。"""

    def __init__(
        self,
        effective: EffectiveFileGuardConfig,
        permission_config: Mapping[str, Any] | None = None,
        agent_cwd: Path | None = None,
        skill_read_roots: Sequence[str] = (),
    ):
        self._effective = effective
        self._permission_config = permission_config
        self._agent_cwd = agent_cwd
        self._skill_roots = tuple(
            root.rstrip("/\\") for root in skill_read_roots if root and root.strip()
        )

    def _under_skill_root(self, path: Path) -> bool:
        """Reads under a listed root resolve first, so ``..``/symlink escapes stay judged.

        Roots resolve per check (develop parity): a listed folder that is a
        link is compared with its current target.
        """
        if is_unc_path(path):
            return False
        try:
            resolved = path.resolve(strict=False).as_posix()
        except (OSError, RuntimeError, ValueError):
            return False
        for raw in self._skill_roots:
            try:
                root = resolve_policy_path(Path(raw).expanduser()).as_posix().rstrip("/")
            except (OSError, RuntimeError, ValueError):
                continue
            # Develop sanity floor: skip junk roots like "/" or "C:".
            if root.count("/") < 2:
                continue
            if resolved == root or resolved.startswith(root + "/"):
                return True
        return False

    @property
    def enabled(self) -> bool:
        return self._effective.enabled

    @property
    def all_reads_allowed(self) -> bool:
        """True only when no change of resolved target could change a read decision."""
        return self._effective.defaults.read == PermissionLevel.ALLOW and all(
            rule.read == PermissionLevel.ALLOW for rule in self._effective.paths
        )

    @property
    def mode(self) -> FileGuardMode:
        return self._effective.mode

    def _listed_accesses(
        self,
        tool_name: str,
        tool_args: Mapping[str, Any],
        workspace: Path,
    ) -> list[tuple[Path, FileGuardAction]]:
        """Pick one extractor entry; never merge parallel shell implementations."""
        args = dict(tool_args)
        if self._effective.read_deny_only:
            from . import listed_commands as extract

            if self._effective.mode == "native":
                raw = extract.extract_accesses_native(tool_name, args, workspace)
                return [(path, action) for path, action, _source in raw]
            paths = extract.extract_paths_legacy(tool_name, args, workspace)
        elif self._effective.mode == "native":
            from .path_extract import extract_accesses_native

            raw = extract_accesses_native(
                tool_name, args, workspace, self._permission_config,
                agent_cwd=self._agent_cwd,
            )
            return [(path, action) for path, action, _source in raw]
        else:
            paths = extract_paths_legacy(
                tool_name, args, workspace, self._permission_config,
            )
        action = _tool_default_action(tool_name, self._permission_config)
        return [(path, action) for path in paths]

    def evaluate(
        self,
        tool_name: str,
        tool_args: Mapping[str, Any],
    ) -> PermissionResult | None:
        """评估路径层；无意见或全部 ALLOW 时返回 ``None``（不抬升 Pipeline A）。"""
        if not self._effective.enabled:
            return None
        pattern = tool_args.get("pattern")
        # G.CTL.03: if 内布尔条件不超过 3 个，复合判断先收成变量
        has_glob_pattern = (
            tool_name == "glob"
            and isinstance(pattern, str)
            and bool(pattern)
        )
        if not self._effective.read_deny_only and has_glob_pattern:
            try:
                validated_glob_patterns(pattern)
            except ValueError as exc:
                return PermissionResult(
                    permission=PermissionLevel.DENY,
                    reason=str(exc),
                    matched_rule="file_guard:glob_pattern",
                )
        workspace = self._effective.workspace_root
        if workspace is None:
            logger.debug("[file_guard] skip reason=no_workspace")
            return None

        try:
            accesses = self._listed_accesses(tool_name, tool_args, workspace)
        except InvalidFileArgument as exc:
            return PermissionResult(PermissionLevel.DENY, "file_guard:invalid_argument", str(exc))
        except ShellPathAnalysisLimitError as exc:
            return PermissionResult(
                permission=PermissionLevel.DENY,
                matched_rule="file_guard:analysis_limit",
                reason=str(exc),
            )
        except ShellPathUnresolvedCwdError as exc:
            return PermissionResult(
                permission=PermissionLevel.DENY,
                matched_rule="file_guard:unresolved_cwd",
                reason=str(exc),
            )
        except ShellPathUnresolvedShellError as exc:
            return PermissionResult(
                permission=PermissionLevel.DENY,
                matched_rule="file_guard:unresolved_shell",
                reason=str(exc),
            )

        return self.evaluate_accesses(accesses)

    def evaluate_accesses(self, accesses: Sequence[tuple[Path, FileGuardAction]]) -> PermissionResult | None:
        """Evaluate already-resolved native accesses through the same path rules."""
        if not self._effective.enabled or not accesses:
            return None

        overall = PermissionLevel.ALLOW
        hit_external: list[str] = []
        ask_accesses: list[tuple[str, str]] = []
        matched_bits: list[str] = []
        # b1: per-access detail. Recorded for every level so consumers can
        # group by source + action; the all-ALLOW case still abstains (None).
        source = "external" if self._effective.mode == "legacy" else "file_guard"
        path_hits: list[PathHit] = []
        for p, action in accesses:
            level, rule_id = self._resolve_one(p, action)
            overall = tiered_strictest(overall, level)
            path_hits.append(
                PathHit(path=p.as_posix(), action=action, level=level, rule=rule_id, source=source)
            )
            if level == PermissionLevel.ASK:
                ask_accesses.append((p.as_posix(), action))
            if level != PermissionLevel.ALLOW:
                hit_external.append(p.as_posix())
                if rule_id:
                    matched_bits.append(rule_id)

        if overall == PermissionLevel.ALLOW:
            return None

        if self._effective.mode == "legacy":
            sample = accesses[0][0]
            if overall == PermissionLevel.DENY:
                reason = f"Access to paths outside workspace is denied: {sample}"
            else:
                reason = f"Access to paths outside workspace requires approval: {sample}"
            matched = "external_directory.*"
        else:
            hint = hit_external[0] if hit_external else accesses[0][0].as_posix()
            reason = (
                f"file_guard denied: {hint}"
                if overall == PermissionLevel.DENY
                else f"file_guard requires approval: {hint}"
            )
            matched = "|".join(matched_bits) if matched_bits else "file_guard"

        return PermissionResult(
            permission=overall,
            reason=reason,
            matched_rule=matched,
            external_paths=hit_external or None,
            ask_accesses=ask_accesses,
            path_hits=path_hits,
        )

    def collect_ask_accesses(
        self,
        tool_name: str,
        tool_args: Mapping[str, Any],
    ) -> list[tuple[str, FileGuardAction]]:
        """返回本次判定为 ASK 的 ``(path_posix, action)``，供 HITL「总是允许」按轴落盘。

        路径为实际触达路径（不再上卷父目录）；仅包含 ASK，不含 DENY/ALLOW。
        """
        if not self._effective.enabled:
            return []
        workspace = self._effective.workspace_root
        if workspace is None:
            return []

        try:
            accesses = self._listed_accesses(tool_name, tool_args, workspace)
        except (InvalidFileArgument, ShellPathAnalysisLimitError,
                ShellPathUnresolvedCwdError, ShellPathUnresolvedShellError):
            # An incomplete analysis cannot supply paths for a reusable grant.
            return []

        out: list[tuple[str, FileGuardAction]] = []
        seen: set[tuple[str, FileGuardAction]] = set()
        for p, action in accesses:
            level, _rule_id = self._resolve_one(p, action)
            if level != PermissionLevel.ASK:
                continue
            key = (p.as_posix(), action)
            if key in seen:
                continue
            seen.add(key)
            out.append(key)
        return out

    def _skill_read_exemption_applies(
        self,
        path: Path,
        action: FileGuardAction,
        default_read_level: PermissionLevel,
    ) -> bool:
        """skill 读豁免：仅当动作为读、defaults.read 为 ASK 且路径落在 skill 根下时生效。"""
        return bool(
            action == "read"
            and default_read_level is PermissionLevel.ASK
            and self._skill_roots
            and self._under_skill_root(path)
        )

    def _resolve_one(
        self,
        path: Path,
        action: FileGuardAction,
    ) -> tuple[PermissionLevel, str | None]:
        if self._effective.composed:
            return self._resolve_composed(path, action)
        path_posix = path.as_posix()
        best_prefix: tuple[int, FileGuardPathRule] | None = None
        glob_hits: list[PermissionLevel] = []

        for rule in self._effective.paths:
            if not rule.matches(path_posix):
                continue
            if rule.match == "glob":
                glob_hits.append(_level_for_action(rule, action))
                continue
            length = len(rule.path.rstrip("/"))
            if best_prefix is None or length > best_prefix[0]:
                best_prefix = (length, rule)

        candidates: list[PermissionLevel] = []
        rule_id: str | None = None
        if best_prefix is not None:
            candidates.append(_level_for_action(best_prefix[1], action))
            rule_id = f"file_guard:prefix:{best_prefix[1].path}"
        candidates.extend(glob_hits)
        if glob_hits and rule_id is None:
            rule_id = "file_guard:glob"

        if candidates:
            # deny > ask > allow
            level = min(candidates, key=lambda lv: _LEVEL_ORDER[lv])
            return level, rule_id

        # 未命中 paths → defaults；skill 读豁免只在这里生效——显式 prefix/glob
        # 规则的答案保持原样，defaults 的 deny 也保留，仅免除 defaults 的提问
        # （develop PathGuardExemptions 语义）。
        defaults = self._effective.defaults
        if self._skill_read_exemption_applies(path, action, defaults.read):
            return PermissionLevel.ALLOW, "file_guard:skill_read"
        if action == "write":
            return defaults.write, "file_guard:defaults"
        if action == "exec":
            return defaults.exec, "file_guard:defaults"
        return defaults.read, "file_guard:defaults"

    def _resolve_composed(
        self, path: Path, action: FileGuardAction,
    ) -> tuple[PermissionLevel, str | None]:
        path_posix = path.as_posix()
        hits: dict[str, list[tuple[int, PermissionLevel, FileGuardPathRule]]] = {
            source: [] for source in self._effective.source_order
        }
        # Rules synthesised outside the layer model (e.g. the discard-sink
        # allow rules for /dev/null) and hand-written ``paths`` entries that
        # carry no ``layer`` both end up with ``source == ""`` in composed
        # mode.  They are evaluated as a lowest-priority pseudo-layer: a DENY
        # joins the same "deny wins" pass as a real layer, ASK / ALLOW only
        # apply when no layer matched.
        #
        # ``action in rule.explicit_axes`` is mandatory here, not an
        # optimisation.  ``_compile_path_entry`` fills every axis the config
        # did not mention with ``ASK``, so a ``paths`` entry carrying only
        # ``read: allow`` has ``write=ASK`` / ``exec=ASK`` in the very same
        # rule.  Those unmentioned axes are placeholders: feeding them in would
        # turn a ``write`` DENY from ``defaults`` into an ASK, i.e. composed
        # mode would end up more permissive than non-composed mode.  Verified
        # against the production ``FileGuardChecker``: single-commit revision
        # returned ASK where ``develop`` returns DENY.
        unscoped: list[tuple[int, PermissionLevel, FileGuardPathRule]] = []
        for rule in self._effective.paths:
            if not rule.source and action in rule.explicit_axes and rule.matches(path_posix):
                length = len(rule.path.rstrip("/")) if rule.match == "prefix" else 0
                unscoped.append((length, _level_for_action(rule, action), rule))
                continue
            if rule.source not in hits or action not in rule.explicit_axes:
                continue
            if rule.matches(path_posix):
                length = len(rule.path.rstrip("/")) if rule.match == "prefix" else 0
                hits[rule.source].append((length, _level_for_action(rule, action), rule))

        for source in self._effective.source_order:
            for _length, level, rule in hits[source]:
                if level == PermissionLevel.DENY:
                    return level, f"file_guard:source:{source}:{rule.match}:{rule.path}"
        for _length, level, rule in unscoped:
            if level == PermissionLevel.DENY:
                return level, f"file_guard:unscoped:{rule.match}:{rule.path}"
        for source in self._effective.source_order:
            if not hits[source]:
                continue
            prefixes = [hit for hit in hits[source] if hit[2].match == "prefix"]
            globs = [hit for hit in hits[source] if hit[2].match == "glob"]
            candidates = ([max(prefixes, key=lambda hit: hit[0])] if prefixes else []) + globs
            chosen = min(candidates, key=lambda hit: _LEVEL_ORDER[hit[1]])
            return chosen[1], f"file_guard:source:{source}:{chosen[2].match}:{chosen[2].path}"
        if unscoped:
            # Same shape as a layer: the longest prefix wins, then the strictest
            # level among the remaining glob hits.  Every candidate sharing the
            # longest prefix is kept so an ask cannot be outvoted by a sibling
            # allow that merely happens to be appended later.
            prefixes = [hit for hit in unscoped if hit[2].match == "prefix"]
            globs = [hit for hit in unscoped if hit[2].match == "glob"]
            if prefixes:
                longest = max(hit[0] for hit in prefixes)
                candidates = [hit for hit in prefixes if hit[0] == longest] + globs
            else:
                candidates = globs
            chosen = min(candidates, key=lambda hit: _LEVEL_ORDER[hit[1]])
            return chosen[1], f"file_guard:unscoped:{chosen[2].match}:{chosen[2].path}"
        # Only a defaults QUESTION (ASK) lifts; a defaults deny is kept.
        defaults = self._effective.defaults
        default_read_level = getattr(defaults, "read", PermissionLevel.ASK)
        if self._skill_read_exemption_applies(path, action, default_read_level):
            return PermissionLevel.ALLOW, "file_guard:skill_read"
        return getattr(defaults, action), "file_guard:defaults"


# Ordinary allow rules for discard sinks. Appended after mode selection so a
# glob here cannot flip legacy configs into native.
#
# They are framework rules, so they carry an explicit layer id and all three
# axes: composed evaluation only looks at rules whose ``source`` is listed in
# ``composition.source_order`` and whose ``explicit_axes`` cover the action.
# Without both, a composed config skipped them and every write to /dev/null
# fell through to the path defaults (ASK).
_DEV_NULL_AXES = frozenset({"read", "write", "exec"})
_DEV_NULL_ALLOW_RULES = (
    FileGuardPathRule(
        path="/dev/null",
        read=PermissionLevel.ALLOW,
        write=PermissionLevel.ALLOW,
        exec=PermissionLevel.ALLOW,
        match="prefix",
        source=SOURCE_BUILTIN,
        explicit_axes=_DEV_NULL_AXES,
    ),
    FileGuardPathRule(
        path="*/dev/null",
        read=PermissionLevel.ALLOW,
        write=PermissionLevel.ALLOW,
        exec=PermissionLevel.ALLOW,
        match="glob",
        source=SOURCE_BUILTIN,
        explicit_axes=_DEV_NULL_AXES,
        ignore_case=True,
    ),
)


def build_file_guard_checker(
    permissions: Mapping[str, Any] | None,
    *,
    workspace_root: Path | None = None,
    trusted_dirs: Sequence[Path] | None = None,
    agent_cwd: Path | None = None,
    skill_read_roots: Sequence[str] | None = None,
) -> FileGuardChecker | None:
    """编译配置；若路径层关闭则返回 ``None``。"""
    perms = permissions if isinstance(permissions, Mapping) else {}
    report_legacy_path_rules_at_load(perms)
    effective = normalize_path_guard_config(
        perms,
        workspace_root=workspace_root,
        trusted_dirs=trusted_dirs,
    )
    if not effective.enabled:
        return None
    effective = replace(effective, paths=(*effective.paths, *_DEV_NULL_ALLOW_RULES))
    return FileGuardChecker(
        effective,
        permission_config=perms,
        agent_cwd=agent_cwd,
        skill_read_roots=skill_read_roots or (),
    )


_PATH_CLASS_TOOLS = frozenset({
    "read_file", "write_file", "edit_file",
    "read_text_file", "write_text_file",
    "write", "read",
    "glob_file_search", "glob", "list_dir", "list_files",
    "grep", "search_replace",
})

_LOAD_WARNED_RULE_IDS: set[str] = set()


def _looks_like_path_pattern(pattern: str) -> bool:
    if not pattern or not pattern.strip():
        return False
    s = pattern.strip()
    if "/" in s or "\\" in s or "**" in s:
        return True
    if s.startswith(("~", "$", "%")):
        return True
    if len(s) > 1 and s[1] == ":":
        return True
    return False


def report_legacy_path_rules_at_load(permissions: Mapping[str, Any]) -> list[str]:
    """加载期 WARN：tools 全为 path 类且 pattern 像路径的 ``rules`` 宜迁到 ``file_guard.paths``。"""
    rules = permissions.get("rules")
    if not isinstance(rules, list):
        return []
    flagged: list[str] = []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        rid = str(rule.get("id") or "").strip()
        tools = rule.get("tools")
        pattern = rule.get("pattern")
        if not isinstance(tools, list) or not isinstance(pattern, str):
            continue
        if not tools or not all(isinstance(t, str) and t in _PATH_CLASS_TOOLS for t in tools):
            continue
        if not _looks_like_path_pattern(pattern):
            continue
        flagged.append(rid)
        cache_key = rid or f"__anon__:{pattern}"
        if cache_key in _LOAD_WARNED_RULE_IDS:
            continue
        _LOAD_WARNED_RULE_IDS.add(cache_key)
        logger.warning(
            "[file_guard] permissions.rules.path_class_deprecated id=%s tools=%s pattern=%r "
            "hint=migrate to permissions.file_guard.paths (match=glob|prefix)",
            rid or "<no-id>",
            tools,
            pattern,
        )
    return flagged


class ExternalDirectoryChecker:
    """Deprecated：检查 workspace 外路径；内部转调 :class:`FileGuardChecker`。

    新代码请直接使用 :func:`build_file_guard_checker` 或 :class:`FileGuardChecker`。
    """

    def __init__(
        self,
        config: Mapping[str, Any],
        workspace_root: Path | None = None,
        trusted_dirs: list[Path] | None = None,
    ):
        self.config = config
        self._workspace_root = workspace_root
        self._trusted_dirs = trusted_dirs or []
        self._checker = build_file_guard_checker(
            config,
            workspace_root=workspace_root,
            trusted_dirs=self._trusted_dirs,
        )

    def check_external_paths(
        self,
        tool_name: str,
        tool_args: dict[str, Any],
    ) -> PermissionResult | None:
        """若路径层命中 ASK/DENY 则返回结果；否则返回 None。"""
        if self._checker is None:
            return None
        return self._checker.evaluate(tool_name, tool_args)


__all__ = [
    "EffectiveFileGuardConfig",
    "ExternalDirectoryChecker",
    "FileGuardAxisDefaults",
    "FileGuardChecker",
    "FileGuardPathRule",
    "build_file_guard_checker",
    "extract_paths_legacy",
    "normalize_path_guard_config",
    "report_legacy_path_rules_at_load",
]

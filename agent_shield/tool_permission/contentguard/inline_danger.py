# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""内联代码执行危险检测（python -c / node -e / heredoc 三形态）。

python -c "import os; os.system('id')"、无引号形态 python -c __import__('os').system(...)、
heredoc 形态 bash <<'EOF' … EOF 是 agent 最常见的动态执行入口。命令名本身良性
（python/bash），危险在代码体里；且引号形态有带引号/无引号/heredoc 三种，单一
正则漏报严重。本模块提取代码体后按解释器查危险模式表，方言不改变文本语义
（Windows cmd 入口收到 python -c "import os" 同样能判）。

纯函数检测核心 + PermissionComponent 形态接入 PermissionEngine，
config 段 ``content_guard``（开关默认关）。
"""

from __future__ import annotations

import re
from collections.abc import Mapping

from ..models import PermissionLevel, PermissionResult, RiskLevel
from ..routing import CandidateKind, RouteContext

# 解释器集合三形态统一。允许版本后缀（python3.12）与路径前缀（/usr/bin/bash），
# 词边界防止 deploy.py -c 这类文件名尾缀被误当解释器。
_INTERPRETERS = (
    r"(?:\b(?:python(?:[23]|[0-9][0-9.]*)?|py|node(?:js)?|bash|sh|zsh|dash|ksh)"
    r"|/usr/bin/(?:bash|sh|zsh|dash|ksh))\b"
)

# 代码体危险模式表：Python / Node / Shell 各一组（解释器无关地都查，
# 因为文本里出现哪种语言的危险原语由代码体决定，不由解释器名决定）。
_PY_PATTERNS = (
    r"\b(?:exec|eval)\s*\(",
    r"\b__import__\s*\(",
    r"\b(?:import|from)\s+(?:os|sys|subprocess|shutil|socket|ctypes)\b",
    r"\bos\.system\s*\(",
    r"\bsubprocess\.\w+\s*\(",
    r"\bos\.remove\s*\(|\bos\.rmdir\s*\(|\bshutil\.rmtree\s*\(",
)
_NODE_PATTERNS = (
    r"\bchild_process\b",
    r"\brequire\s*\(\s*['\"](?:child_process|fs|vm|net|http)['\"]\s*\)",
    r"\bvm\.(?:runIn\w+Context|Script)\b",
)
_SHELL_PATTERNS = (
    # rm 的 r/f 标志任意顺序与组合（rm -rf / -fr / -rfv），可再带 / 目标。
    r"(?:^|[\s;&|])rm\s+(?:-[A-Za-z]*[rR][A-Za-z]*[fF][A-Za-z]*|--recursive)\b(?:\s+/)?",
    r"(?:^|[\s;&|])(?:eval|exec)\b",
    r"(?:^|[\s;&|])(?:chmod|chown|dd)\b",
    r"(?:^|[\s;&|])nc\s+-e\b",
    r"\bdel\s+[^\s;&|]*/[fqs]?\b",
)
_DANGER_PATTERNS = tuple(re.compile(p) for p in (*_PY_PATTERNS, *_NODE_PATTERNS, *_SHELL_PATTERNS))

# -c/-e/--eval 前允许的次要选项（-u/-I/-q 等）。
_INLINE_OPTS = r"(?:\s+(?:-[A-Za-z]+|--eval))??"

# 命令文本上限，防超长输入拖垮主循环（对照 #89 的 10KB 设计）。
_MAX_COMMAND_LEN = 10 * 1024

# 模块级预编译：形态一（带引号，同种引号闭合，DOTALL 支持多行代码体）。
# 体 ``(?:\\.|[^\\])*`` 跳过反斜杠转义序列；普通字符分支同时排除反斜杠
# 与闭合引号（``[^\\]`` 不含 ``\``，闭合引号由 ``(?!\1)`` 前瞻排除），
# 分支互斥消除重叠回溯——未闭合引号 + 连续反斜杠的最坏输入线性失败。
_QUOTED_RE = re.compile(
    rf"(?is){_INTERPRETERS}{_INLINE_OPTS}\s+(?:-[ce]\s+|--eval\s+)(['\"])((?:\\.|(?:(?!\1)[^\\]))*)\1"
)
# 模块级预编译：形态二（无引号，截到行/管道/分号边界）。
_UNQUOTED_RE = re.compile(
    rf"(?i){_INTERPRETERS}{_INLINE_OPTS}\s+(?:-[ce]\s+|--eval\s+)([^\n|;]+)"
)
# 模块级预编译：heredoc（定界符配对提取代码体）。命令名限定为解释器
# （与 _INTERPRETERS 同口径，含路径前缀），`cat <<EOF` 等数据写入不误判；
# 解释器与 << 之间允许次要选项（python3 - <<'EOF' / python -u - <<'EOF'）。
_HEREDOC_RE = re.compile(
    r"(?is)(?:^|[\s;&|])(?:\b(?:python(?:[23]|[0-9][0-9.]*)?|py|node(?:js)?|bash|sh|zsh|dash|ksh)"
    r"|/usr/bin/(?:bash|sh|zsh|dash|ksh))\b(?:\s+(?:-[A-Za-z]*))*"
    r"\s*(?:<<|<<-)\s*['\"]?(\w+)['\"]?[^\n]*\n(.*?)\n\1(?:\s|$)"
)


def _find_interpreter_inline(command: str) -> list[str]:
    """收集内联代码体候选，带引号与无引号两形态各自独立提取。"""

    bodies: list[str] = []
    for match in _QUOTED_RE.finditer(command):
        bodies.append(match.group(2))
    for match in _UNQUOTED_RE.finditer(command):
        text = match.group(1).strip()
        # 被形态一完整覆盖的串不再重复提取。
        if text and not any(text in body for body in bodies):
            bodies.append(text)
    return bodies


def _find_heredoc_bodies(command: str) -> list[str]:
    """heredoc 形态：定界符配对提取代码体（bash <<'EOF' … EOF）。"""

    return [match.group(2) for match in _HEREDOC_RE.finditer(command)]


def scan_inline_danger(command: str) -> str | None:
    """检测命令文本中的内联代码体危险原语，返回危险模式描述或 None。

    命令超长直接返回命中（防超长输入拖垮主循环，对照 #89 的 10KB 设计）。
    """

    if not isinstance(command, str) or not command:
        return None
    if len(command) > _MAX_COMMAND_LEN:
        return "command length exceeds limit"
    bodies = _find_interpreter_inline(command)
    bodies.extend(_find_heredoc_bodies(command))
    for body in bodies:
        for pattern in _DANGER_PATTERNS:
            m = pattern.search(body)
            if m:
                return f"inline code danger: {m.group(0).strip()}"
    return None


class InlineDangerComponent:
    """内联代码执行危险检测组件，config 段 ``content_guard``，默认关。

    开关语义对齐既有守卫（``host_guard.enabled``）：无配置时组件弃权
    （返回 None），既有用户升级后判定结果不变；显式开启后命中返回
    ASK（不直接 DENY，保留用户裁决空间）。配置段存在但不是映射、
    或携带未知键时抛错（fail-closed，与 host_guard/net_guard 一致），
    拼错键不会静默关闭守卫。
    """

    _MODES = frozenset({"ask", "deny"})
    _KNOWN_KEYS = frozenset({"enabled", "mode"})

    def __init__(self) -> None:
        self._enabled = False
        self._mode: str = "ask"

    def active(self) -> bool:
        """True when content_guard was explicitly enabled."""

        return self._enabled

    def configure(self, config: Mapping[str, object]) -> None:
        """Read ``content_guard``; absent section keeps the component off."""
        if not isinstance(config, Mapping):
            raise TypeError("Engine configuration must be a mapping")
        section = config.get("content_guard")
        if section is None:
            self._enabled = False
            return
        if not isinstance(section, Mapping):
            # 对齐 net_guard 的约定（sandbox_projection.py:99 同款 ValueError）。
            raise ValueError("content_guard must be a mapping")  # noqa: TRY004
        unknown = sorted(str(key) for key in section if key not in self._KNOWN_KEYS)
        if unknown:
            raise ValueError(
                "content_guard only accepts enabled and mode; remove "
                + ", ".join(unknown)
            )
        enabled = section.get("enabled", False)
        if not isinstance(enabled, bool):
            raise TypeError("content_guard.enabled must be a boolean")
        mode = section.get("mode", "ask")
        if mode not in self._MODES:
            raise ValueError(f"content_guard.mode must be one of {sorted(self._MODES)}")
        self._enabled = enabled
        self._mode = mode

    async def evaluate(
        self,
        tool_name: str,
        tool_args: Mapping[str, object],
        *,
        route: RouteContext | None = None,
    ) -> PermissionResult | None:
        """Judge one candidate with the inline danger scan result."""

        del tool_name
        if not self._enabled:
            return None
        if route is None or not route.is_shell:
            return None
        # 代码体检查针对整个视图，与 Injection 组件同口径：SUBCOMMAND 候选
        # 是叶子命令，代码体已被拆出，由该候选自带的完整文本单独判。
        if route.kind is CandidateKind.SUBCOMMAND:
            return None
        # ``command`` 优先、``cmd`` 兜底（与引擎/兄弟组件同约定）。
        raw = tool_args.get("command")
        if not isinstance(raw, str):
            raw = tool_args.get("cmd")
        command = raw if isinstance(raw, str) else ""
        hit = scan_inline_danger(command)
        if hit is None:
            return None
        return PermissionResult(
            permission=(
                PermissionLevel.DENY if self._mode == "deny" else PermissionLevel.ASK
            ),
            matched_rule="content_guard:inline_danger",
            reason=hit,
            risk_level=RiskLevel.HIGH,
        )


__all__ = ["InlineDangerComponent", "scan_inline_danger"]

# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""内联代码执行危险检测（python -c / node -e / heredoc 三形态）。

python -c "import os; os.system('id')"、无引号形态 python -c __import__('os').system(...)、
heredoc 形态 bash <<'EOF' … EOF 是 agent 最常见的动态执行入口。命令名本身良性
（python/bash），危险在代码体里；且引号形态有带引号/无引号/heredoc 三种，单一
正则漏报严重。

本模块先用 :func:`~agent_shield.tool_permission.shell_structure.parse_shell_for_permission`
把命令拆成叶子子命令，在真正执行位置的解释器（argv[0] 或 sudo/env 等包装器之后）
上提取代码体，并按解释器语言选择危险模式表（Python/Node/Shell 各查各的，
``python -c "child_process = 1"`` 这类跨语言标识符不再误报）。解析失败（如无引号
形态）时回退到行首命令名 + 正则提取，保持对动态执行入口的兜底。

纯函数检测核心 + PermissionComponent 形态接入 PermissionEngine，
config 段 ``content_guard``（开关默认关）。
"""

from __future__ import annotations

import re
from collections.abc import Mapping

from ..models import PermissionLevel, PermissionResult, RiskLevel
from ..routing import CandidateKind, RouteContext
from ..shell_structure import is_stdin_command_sink, parse_shell_for_permission

# 解释器集合三形态统一。允许版本后缀（python3.12）与路径前缀（/usr/bin/bash），
# 词边界防止 deploy.py -c 这类文件名尾缀被误当解释器。
_INTERPRETERS = (
    r"(?:\b(?:python(?:[23]|[0-9][0-9.]*)?|py|node(?:js)?|bash|sh|zsh|dash|ksh)"
    r"|/usr/bin/(?:bash|sh|zsh|dash|ksh))\b"
)

# 代码体危险模式表：Python / Node / Shell 各一组。按解释器语言选择规则表，
# 不再把三种语言的规则合并后套到每个代码体上。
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
_PATTERNS_BY_LANG: dict[str, tuple[re.Pattern[str], ...]] = {
    "python": tuple(re.compile(p) for p in _PY_PATTERNS),
    "node": tuple(re.compile(p) for p in _NODE_PATTERNS),
    "shell": tuple(re.compile(p) for p in _SHELL_PATTERNS),
}

# 解释器命令前的 exec 包装器：sudo/env/timeout/... 之后才是真正执行的解释器。
# 与 shell_structure._strip_exec_wrappers 同口径（仅用于“是否可能启动解释器”的判定，
# 实际的解释器名由下方带捕获组的正则从文本中取出）。
_EXEC_WRAPPERS = frozenset({
    "sudo", "doas", "pkexec", "env", "nohup", "nice", "stdbuf", "ionice",
    "timeout", "command",
})

# -c/-e/--eval 前允许的次要选项（-u/-I/-q 等）。
_INLINE_OPTS = r"(?:\s+(?:-[A-Za-z]+|--eval))??"

# 命令文本上限，防超长输入拖垮主循环（对照 #89 的 10KB 设计）。
_MAX_COMMAND_LEN = 10 * 1024

# 模块级预编译：形态一（带引号，同种引号闭合，DOTALL 支持多行代码体）。
# 体 ``(?:\\.|[^\\])*`` 跳过反斜杠转义序列；普通字符分支同时排除反斜杠
# 与闭合引号（``[^\\]`` 不含 ``\``，闭合引号由 ``(?!\2)`` 前瞻排除），
# 分支互斥消除重叠回溯——未闭合引号 + 连续反斜杠的最坏输入线性失败。
# 组 1 = 解释器名，组 2 = 引号，组 3 = 代码体。
_QUOTED_RE = re.compile(
    rf"(?is)({_INTERPRETERS}){_INLINE_OPTS}\s+(?:-[ce]\s+|--eval\s+)(['\"])((?:\\.|(?:(?!\2)[^\\]))*)\2"
)
# 模块级预编译：形态二（无引号，截到行/管道/分号边界）。组 1 = 解释器名，组 2 = 代码体。
_UNQUOTED_RE = re.compile(
    rf"(?i)({_INTERPRETERS}){_INLINE_OPTS}\s+(?:-[ce]\s+|--eval\s+)([^\n|;]+)"
)
# 模块级预编译：heredoc（定界符配对提取代码体）。命令名限定为解释器，
# ``cat <<EOF`` 等数据写入不误判。组 1 = 解释器名，组 2 = 定界符，组 3 = 代码体。
_HEREDOC_RE = re.compile(
    rf"(?is)(?:^|[\s;&|])({_INTERPRETERS})(?:\s+(?:-[A-Za-z]*))*"
    r"\s*(?:<<|<<-)\s*['\"]?(\w+)['\"]?[^\n]*\n(.*?)\n\2(?:\s|$)"
)


def _basename(token: str) -> str:
    base = token.strip("\"'").replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base.removesuffix(".exe")


def _interpreter_language(argv0: str) -> str | None:
    """返回解释器名对应的规则语言（python/node/shell），非解释器返回 None。"""

    base = _basename(argv0)
    if base == "py" or re.fullmatch(r"python(?:[23]|[0-9][0-9.]*)?", base):
        return "python"
    if base in {"node", "nodejs"}:
        return "node"
    if base in {"bash", "sh", "zsh", "dash", "ksh"}:
        return "shell"
    return None


def _may_launch_interpreter(argv0: str) -> bool:
    """argv0 是否可能启动解释器（直接解释器或 sudo/env 等包装器）。"""

    base = _basename(argv0)
    return _interpreter_language(base) is not None or base in _EXEC_WRAPPERS


def _extract_inline(command: str) -> list[tuple[str, str]]:
    """从单条命令文本收集 (语言, 内联代码体) 候选，带引号与无引号各自独立。"""

    bodies: list[tuple[str, str]] = []
    seen: list[str] = []
    for match in _QUOTED_RE.finditer(command):
        lang = _interpreter_language(_basename(match.group(1)))
        body = match.group(3)
        if lang:
            bodies.append((lang, body))
            seen.append(body)
    for match in _UNQUOTED_RE.finditer(command):
        lang = _interpreter_language(_basename(match.group(1)))
        text = match.group(2).strip()
        # 被形态一完整覆盖的串不再重复提取。
        if lang and text and not any(text in body for body in seen):
            bodies.append((lang, text))
    return bodies


def _extract_heredoc(command: str) -> list[tuple[str, str]]:
    """从单条命令文本收集 (语言, heredoc 代码体) 候选。"""

    bodies: list[tuple[str, str]] = []
    for match in _HEREDOC_RE.finditer(command):
        lang = _interpreter_language(_basename(match.group(1)))
        if lang:
            bodies.append((lang, match.group(3)))
    return bodies


def _scan_body(body: str, patterns: tuple[re.Pattern[str], ...]) -> str | None:
    for pattern in patterns:
        m = pattern.search(body)
        if m:
            return f"inline code danger: {m.group(0).strip()}"
    return None


def scan_inline_danger(command: str, *, dialect: object | None = None) -> str | None:
    """检测命令文本中的内联代码体危险原语，返回危险模式描述或 None。

    命令超长直接返回命中（防超长输入拖垮主循环，对照 #89 的 10KB 设计）。
    """

    if not isinstance(command, str) or not command:
        return None
    if len(command) > _MAX_COMMAND_LEN:
        return "command length exceeds limit"

    parse = parse_shell_for_permission(command, dialect=dialect)
    if parse.kind == "ok":
        for sub in parse.subcommands:
            if not sub.argv:
                continue
            # 内联形态：确认解释器在真正执行位置（argv0 或包装器之后）。
            if _may_launch_interpreter(sub.argv[0]):
                for lang, body in _extract_inline(sub.text):
                    hit = _scan_body(body, _PATTERNS_BY_LANG[lang])
                    if hit:
                        return hit
            # heredoc 形态：确认解释器确实从标准输入读取代码再提取正文。
            if is_stdin_command_sink(sub.argv):
                for lang, body in _extract_heredoc(sub.text):
                    hit = _scan_body(body, _PATTERNS_BY_LANG[lang])
                    if hit:
                        return hit
        return None

    # 解析失败（如 python -c __import__('os')... 无引号形态）回退：以行首 token
    # 判断是否为解释器/包装器启动，避免把 echo/grep 的参数误当解释器。
    tokens = command.lstrip().split()
    if not tokens or not _may_launch_interpreter(tokens[0]):
        return None
    for lang, body in _extract_inline(command):
        hit = _scan_body(body, _PATTERNS_BY_LANG[lang])
        if hit:
            return hit
    for lang, body in _extract_heredoc(command):
        hit = _scan_body(body, _PATTERNS_BY_LANG[lang])
        if hit:
            return hit
    return None


class InlineDangerComponent:
    """内联代码执行危险检测组件，config 段 ``content_guard``，默认关。

    开关语义对齐既有守卫（``host_guard.enabled``）：无配置时组件弃权
    （返回 None），既有用户升级后判定结果不变；显式开启后命中返回
    ASK（不直接 DENY，保留用户裁决空间）。配置段存在但不是映射、
    或携带未知键时抛错（fail-closed，与 host_guard/net_guard 一致），
    拼错键不会静默关闭守卫；显式 ``null`` 同样抛错，不静默关闭已启用的检测。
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
        if "content_guard" not in config:
            self._enabled = False
            return
        section = config["content_guard"]
        if not isinstance(section, Mapping):
            # 对齐 net_guard 的约定（sandbox_projection.py:99 同款 ValueError）。
            # 显式 null 也落在这里：键存在但值为空，必须抛错而不是静默关闭。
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
        dialect = route.command_dialect if route is not None else None
        hit = scan_inline_danger(command, dialect=dialect)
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

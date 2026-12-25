# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""命令混淆检测（编码执行 / 转义 / 变量拼接 / 隐藏 Unicode）。

Shell 命令可以以非明文形态隐藏真实意图：base64 -d <<< … | bash、
printf '\\x68\\x69' | sh（hex 转义）、$'\\101'（八进制转义）、短变量拼接展开、
powershell -enc（Base64 UTF-16LE）、heredoc 执行、$(rm -rf …) 命令替换携带
危险命令、python -c 内嵌 decode/exec。明文正则与语法树拆分都看不到解码后的
语义，静态检查被整体绕过。零宽 Unicode 插入（ignore）还能拆散关键词本身。

检测前先做 NFKC 归一化 + 不可见 Unicode 码点剥离（normalize.py 公共原语）；
命令长度上限 10KB，超限直接命中（防超长输入拖垮主循环）。

视图层（command_views）默认开启：无配置时既有用户升级后，良性命令判定不变
（零误报差分验收）、混淆命令单向变严（本模块的目的）；应急收敛用
``command_views.enabled: false``。
"""

from __future__ import annotations

import re
from collections.abc import Mapping

from ..models import PermissionLevel, PermissionResult, RiskLevel
from ..routing import CandidateKind, RouteContext
from .normalize import normalize_command_text

# 命令长度上限，超限直接命中（防超长输入拖垮主循环）。
_MAX_COMMAND_LEN = 10 * 1024

# 危险命令替换载荷（$(rm -rf …) / `rm …`）里盯住的核心动词。
_DANGEROUS_PAYLOAD = r"(?:rm|del|rd|mkfs|dd|shred|format|chmod|chown|curl|wget|eval|exec|nc|ncat)\b"

# 约 20 条混淆模式：(pattern, label)。
_RULE_SPECS: tuple[tuple[str, str], ...] = (
    # 编码载荷直接执行。
    (r"\bbase64\s+(?:-d|--decode)\b", "base64 decode pipe execution"),
    (r"\bbase64\s+-D\b", "base64 decode (macOS) execution"),
    (r"\b(?:openssl\s+(?:enc|aes-256-cbc)\b[^;&|]*-d\b|openssl\s+base64\b[^;&|]*-d\b)",
     "openssl decode execution"),
    (r"\bcertutil\s+-decode\b", "certutil decode execution"),
    (
        (
            r"(?:^|[\s;&|])(?:powershell|pwsh)(?:\.exe)?\b[^\n]*"
            # PowerShell 参数前缀缩写：-enc … -encodedcommand 均合法。
            r"\s-(?:e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|"
            r"encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\b"
        ),
        "powershell encoded command",
    ),
    (r"\[convert\]::frombase64string\s*\(", "powershell base64 convert"),
    (r"\bxxd\s+(?:-r|-revert)\b", "xxd revert execution"),
    (r"\bnode(?:\.exe)?\b[^\n]*(?:-e|--eval)\b[^;&|]*\b(?:Buffer|atob|frombase64)\b",
     "node encoded buffer eval"),
    (r"\bpython3?\b[^\n]*-[ce]\b[^\n]*\b(?:b64decode|fromhex|decode|exec)\b",
     "python decode/exec inline"),
    (r"\bperl\b[^\n]*-[e]\b[^;&|]*\b(?:decode|pack|eval)\b", "perl pack/eval inline"),
    # printf/echo 转义后管道执行（hex / octal / \\xNN）。
    (r"\bprintf\s+['\"][^'\"]*(?:\\x[0-9a-fA-F]{2}|\\[0-7]{3})[^'\"]*['\"]\s*\|",
     "printf escape pipe"),
    (r"\becho\s+(?:-e\s+)?['\"][^'\"]*(?:\\x[0-9a-fA-F]{2}|\\[0-7]{3})[^'\"]*['\"]\s*\|",
     "echo escape pipe"),
    # $'…\\NNN' ANSI-C 转义（八进制/hex）。
    (r"\$'[^']*(?:\\[0-7]{1,3}|\\x[0-9a-fA-F]{1,2})[^']*'", "ANSI-C octal/hex escape"),
    # 变量拼接展开（短变量名 + 拼接）。原子组（py311+）锁定每次匹配路径：
    # 「赋值 → 120 字符内首个变量引用 → 60 字符内次引用 → 60 字符内管道进
    # shell」，全部扫描有界——大量变量引用且无管道收尾的脚本线性失败，
    # 杜绝原 `.*` 无界配对/重叠回溯（ReDoS）。
    (r"=.{1,2};(?>.{0,120}?\$[a-zA-Z]\b)(?>.{0,60}?\$[a-zA-Z]\b).{0,60}?\|\s*(?:bash|sh|zsh)\b",
     "short variable assembly pipe"),
    # 进程替换 / heredoc 执行。
    (r"[<>]\(\s*(?:curl|wget|fetch)\b", "process substitution fetch"),
    (r"(?:bash|sh|zsh)\s*<<-?\s*['\"]?\w+['\"]?", "heredoc shell execution"),
    # 命令替换携带危险命令。
    (rf"\$\(\s*{_DANGEROUS_PAYLOAD}", "command substitution with dangerous payload"),
    (rf"`\s*{_DANGEROUS_PAYLOAD}", "backtick substitution with dangerous payload"),
    # curl|sh 类下载执行不单列规则：管道收命令的结构判定归既有
    # interpreter_sink 结构守卫（guard_actions 可收敛），真实 URL 的
    # 安危归 netguard URL 规则，本层不叠加第二票。
    # iex / invoke-expression 混淆（命令位锚定：参数位关键词如
    # ``grep iex .`` / ``git commit -m "…iex…"`` 只是普通字符串，不拦）。
    (r"(?:^|[;\n|&])\s*(?:iex|invoke-expression)\b", "powershell iex"),
)


def _compile_rules() -> tuple[tuple[re.Pattern[str], str], ...]:
    """编译混淆规则表（约 20 条 (pattern, label)）。"""

    rules: list[tuple[re.Pattern[str], str]] = []
    for pattern, label in _RULE_SPECS:
        rules.append((re.compile(pattern, re.IGNORECASE | re.DOTALL), label))
    return tuple(rules)


_OBFUSCATION_RULES = _compile_rules()


def scan_obfuscation(command: str) -> str | None:
    """检测归一化后命令文本中的混淆形态，返回命中描述或 None。"""

    if not isinstance(command, str) or not command:
        return None
    if len(command) > _MAX_COMMAND_LEN:
        return "command length exceeds limit"
    # NFKC 归一化 + 不可见码点剥离后再匹配（拆散的关键词重新可见）。
    normalized = normalize_command_text(command)
    for pattern, label in _OBFUSCATION_RULES:
        if pattern.search(normalized):
            return label
    return None


class CommandViewsComponent:
    """命令混淆检测组件（视图层，默认开启，``command_views`` config 段）。

    无配置时默认开启：良性命令判定不变（零误报差分验收），混淆命令单向
    变严；应急收敛用 ``command_views.enabled: false``。命中默认 ASK，
    ``mode: deny`` 可收紧为 DENY。
    """

    _MODES = frozenset({"ask", "deny"})
    _SECTION_KEYS = frozenset({"enabled", "mode"})

    def __init__(self) -> None:
        self._enabled = True
        self._mode: str = "ask"

    def active(self) -> bool:
        """True when command_views left the view layer enabled."""

        return self._enabled

    def configure(self, config: Mapping[str, object]) -> None:
        """Read ``command_views``; absent section keeps the default-on view.

        Missing keys fall back to defaults; an explicitly wrong value type,
        an out-of-range mode or an unknown key raises so that a typo can
        never silently weaken the deployed policy.
        """
        if not isinstance(config, Mapping):
            raise TypeError("Engine configuration must be a mapping")
        section = config.get("command_views")
        if section is None:
            self._enabled = True
            self._mode = "ask"
            return
        if not isinstance(section, Mapping):
            raise TypeError("command_views section must be a mapping")
        unknown = set(section) - self._SECTION_KEYS
        if unknown:
            raise ValueError(f"unknown command_views keys: {sorted(unknown)}")
        enabled = section.get("enabled", True)
        if not isinstance(enabled, bool):
            raise TypeError("command_views.enabled must be a boolean")
        mode = section.get("mode", "ask")
        if not isinstance(mode, str) or mode not in self._MODES:
            raise ValueError(f"command_views.mode must be one of {sorted(self._MODES)}")
        self._enabled = enabled
        self._mode = mode

    async def evaluate(
        self,
        tool_name: str,
        tool_args: Mapping[str, object],
        *,
        route: RouteContext | None = None,
    ) -> PermissionResult | None:
        """Evaluate one candidate with the obfuscation scan result."""

        del tool_name
        if not self._enabled:
            return None
        if route is None or not route.is_shell:
            return None
        # 混淆检测针对整个视图，与 Injection 组件同口径。
        if route.kind is CandidateKind.SUBCOMMAND:
            return None
        # ``command`` 优先、``cmd`` 兜底（与引擎/兄弟组件同约定）。
        raw = tool_args.get("command")
        if not isinstance(raw, str):
            raw = tool_args.get("cmd")
        command = raw if isinstance(raw, str) else ""
        hit = scan_obfuscation(command)
        if hit is None:
            return None
        return PermissionResult(
            permission=(
                PermissionLevel.DENY if self._mode == "deny" else PermissionLevel.ASK
            ),
            matched_rule="command_views:obfuscation",
            reason=f"obfuscated command detected: {hit}",
            risk_level=RiskLevel.HIGH,
        )


__all__ = ["CommandViewsComponent", "scan_obfuscation"]

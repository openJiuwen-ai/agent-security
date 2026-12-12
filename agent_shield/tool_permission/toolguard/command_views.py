# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# ruff: noqa: TRY004 - config type errors raise ValueError by house convention
# (see netguard/component.py; security config errors must be visible).

"""Permission-view command transforms: invisible-character strip and bounded
iterative unwrap chain, plus positional literal-assignment dereference.

These are pure text transforms for the permission views (ORIGINAL →
UNWRAPPED → NORMALIZED → RESOLVED). They never change execution, only give
the existing components additional, cleaner views of the same command.

设计要点（v3）：
- 视图链为**有界迭代**（≤3 轮到不动点）：零宽插在 launcher 里会使剥壳正则
  失配（``ba<ZWSP>sh -c …``），单程「先剥壳再剥零宽」解不出复合向量。
- 反解是**位置判据**的保守替换：每个 ``$name``/``%VAR%`` 使用点取**它之前
  最近一次**的同名赋值，且只在**命令位**（输入起始 / ``;`` ``|`` ``||``
  ``&&`` ``&`` 换行 ``(`` 后的首词、前一非空白 token 非赋值右侧非重定向符）
  替换；实参位一律不动——``echo`` 打印字符串不是执行。
- 反解不得造出原文没有的注入形态（``$(`` / 反引号 / ``<(``）：宁可整体
  作废候选（返回 None），也不能把隐藏的命令替换变成「凭空发明的」载荷。
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from .command_canonicalize import canonicalize_shell_command_for_permission

# ---- 零宽/控制字符剥除表（str.translate 一次查表）----
# U+200B–U+200F（零宽类 + LRM/RLM）、U+FEFF（BOM/零宽不换行空格）、
# U+202A–U+202E（双向/强制方向格式化，含 U+202E RLO 视觉反转欺骗）、
# U+2060（词连接符）、U+2066–U+2069（LRI/RLI/FSI/PDI 方向隔离）。
# LRM/RLM 与方向隔离符在源码编辑器与终端里通常不可见，同样能拆散关键字
# （``ba<LRM>sh``），只剥 U+200B–U+200D 会漏掉这一族（检视 Important）。
_INVISIBLE_CHARS = (
    *range(0x200B, 0x2010),
    0xFEFF,
    *range(0x202A, 0x202F),
    0x2060,
    *range(0x2066, 0x206A),
)
_INVISIBLE_TABLE = {codepoint: None for codepoint in _INVISIBLE_CHARS}

# ---- 配置默认值 ----
_DEFAULT_MAX_COMMAND_CHARS = 10240
_VIEWS_CONFIG_SECTION = "command_views"

# ---- 词法 ----
# 变量使用点：$name / ${name}；name 允许 POSIX 局部变量字符集。
_VAR_USE_RE = re.compile(r"\$(?P<name>[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})")
# 赋值前缀：name=value。值优先整体取带引号段（引号内可含空白与分隔符，
# ``v='rm -rf /'`` 是**一个**字面值，按非空白截断会只取到 ``'rm``——既
# 截断值又留下半截引号，反解结果不可执行（检视 Important）；裸值仍到空白
# 或命令分隔符为止。
_ASSIGN_RE = re.compile(
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)="
    r"(?P<value>\"[^\"]*\"|'[^']*'|[^\s;&|()]*)"
)
# CMD 方言的 %VAR% 使用点与 set 赋值。``set "V=..."`` 是 cmd 的规范写法
# （引号是语法，值本身不含引号），与裸 ``set V=...`` 等价（检视 Important）。
_CMD_VAR_USE_RE = re.compile(r"%(?P<name>[A-Za-z_][A-Za-z0-9_]*)%")
_CMD_ASSIGN_RE = re.compile(
    r"(?i)\bset\s+(?:\"(?P<qname>[A-Za-z_][A-Za-z0-9_]*)=(?P<qvalue>[^\"]*)\"|"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)=(?P<value>.*?))"
    r"\s*(?=[;&|\n]|$)"
)
# 命令位触发字符：输入起始、; | || && & 换行 ( 之后。
_COMMAND_POSITION_CHARS = frozenset(";&|\n(")
# 透明赋值前缀（检视 1）：这些 shell 内建的实参位 name=value 即赋值且
# 对后续命令生效（export/declare/readonly/local/typeset）；其旗标（如
# export -n、declare -x）同样透明。词层判定带引号即不算（"export" 是
# 字面字符串），fooexport 这类词中伪装由词边界自然排除。
_PREFIX_SCAN_MAX = 16

_ASSIGNMENT_PREFIX_WORDS = frozenset(
    {"export", "declare", "readonly", "local", "typeset"}
)
# 重定向操作符（前一 token 是重定向符 ⇒ 其后的词是文件名，不是命令）。
_REDIRECT_TOKEN_RE = re.compile(r"^(?:\d*)?(?:>>|>|<)$")
# 赋值词形态（name=值整体）。
_ASSIGN_TOKEN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
# 注入语法自查：反解结果新引入这些形态则整体作废。
_INJECTION_INTRO_RE = re.compile(r"\$\(|`|<\(")
# ANSI-C 引号：$'…'，内部转义 \uXXXX / \xHH / \NNN（8/16/32 位）。
_ANSI_C_RE = re.compile(r"\$'(?P<body>(?:\\.|[^'\\])*)'")
_ANSI_C_WORD_RE = re.compile(r"[A-Za-z0-9_./:+-]+")
_ANSI_C_ESCAPE_RE = re.compile(
    r"\\(?P<esc>u(?P<uni>[0-9a-fA-F]{4,8})|x(?P<hex>[0-9a-fA-F]{2})|(?P<oct>[0-7]{1,3}))"
)


def strip_invisible(text: str) -> str:
    """Remove zero-width / format-control characters from ``text``.

    U+200B–U+200D, U+FEFF, U+202A–U+202E and U+2060 are used to hide payload
    keywords from both humans and anchored regex rules (``ba<ZWSP>sh`` is not
    ``bash``). One ``str.translate`` table pass, O(n).
    """

    return text.translate(_INVISIBLE_TABLE)


def _iter_var_uses(text: str) -> list[tuple[int, int, str]]:
    """All standalone variable use-sites (start, end, name) in ``text``."""

    uses: list[tuple[int, int, str]] = []
    for match in _VAR_USE_RE.finditer(text):
        raw_name = match.group("name")
        name = raw_name[1:-1] if raw_name.startswith("{") else raw_name
        uses.append((match.start(), match.end(), name))
    return uses


def _strip_wrapping_quotes(value: str) -> str:
    """剥掉一层同种包裹引号（``'rm -rf /'`` → ``rm -rf /``）。"""
    if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
        return value[1:-1]
    return value


def _is_command_position(
    text: str,
    start: int,
    end: int,
    quote_contexts: list[str | None] | None = None,
) -> bool:
    r"""Whether the token at [start:end) sits in command position.

    命令位 = 该 token 前面（跳过空白）是输入起始、命令分隔符（``;`` ``|``
    ``||`` ``&&`` ``&`` 换行 ``(``），且更前面的那个非空白 token 不是赋值
    右侧、不是重定向符；且分隔符与该 token 本身都不在任何引号内（引号里的
    ``;`` 是字面字符，不是段边界——``echo "x; $v -rf /"`` 的 ``$v`` 只是
    打印参数，按段边界反解会凭空造出执行载荷，检视 Important）。

    到达本函数 use-site 的前提是前一非空白字符**是**命令分隔符：同段内未
    收尾的赋值（``x=rm $x``）在前一字符检查处即被挡下（``m`` 非分隔符），
    因此分隔符前的赋值 token（``x=rm;`` 的 ``x=rm``）在这里已被 ``;`` 收
    尾——其后是新命令（主修复向量 ``x=rm; $x -rf /`` 正走此路径）。剩下
    要排除的是重定向符（``echo x > $v`` 的 ``$v`` 是文件名，不是命令）。

    索引式回扫而非 ``text[:start]`` 切片（I2）：切片是 O(start)/次、
    全部 use-site 合计 O(n·m)；从 start-1 原位回扫同一段字符语义不变，
    跳过空白与分隔符的距离在真实命令里是常数级。
    """
    i = start - 1
    while i >= 0 and text[i] in " \t":
        i -= 1
    if i < 0:
        # quoted-word 调用（start 即开引号位）也属输入起始（检视 2）。
        return quote_contexts is None or quote_contexts[start] is None or text[start] == '"'
    # Previous non-whitespace character must be a command separator.
    if text[i] not in _COMMAND_POSITION_CHARS:
        return False
    if quote_contexts is not None:
        # The token and the separator both must be outside quotes: a ``;``
        # inside "…" is literal text, not a statement boundary. 词层包裹的
        # 开引号位（text[start] == '"'）不算「token 在引号内」——引号
        # 外的分隔符字面性由下方 quote_contexts[i] 单独把关（检视 2）。
        if (
            start < len(quote_contexts)
            and quote_contexts[start] is not None
            and text[start] != '"'
        ):
            return False
        if quote_contexts[i] is not None:
            return False
    # Skip separators themselves (e.g. "&&" "||" are two chars).
    while i >= 0 and text[i] in _COMMAND_POSITION_CHARS:
        i -= 1
    while i >= 0 and text[i] in " \t\r\n":
        i -= 1
    if i < 0:
        return True
    # The previous non-whitespace token must not be a redirect operator: the
    # word after ``>`` / ``<`` / ``>>`` is a filename, not a command.
    j = i
    while j >= 0 and text[j] not in " \t\r\n":
        j -= 1
    prev_token = text[j + 1:i + 1]
    return not _REDIRECT_TOKEN_RE.match(prev_token)


def _word_tail_clean(working: str, end: int) -> bool:
    """变量 use-site 之后紧跟的字符不构成更长 token（`$namefoo` / `$X$Y`）。"""
    return not (working[end].isalnum() or working[end] in "_$")


_NEXT_SIGIL_RE = re.compile(r"[\"'\\\\]")


def _quote_context_array(text: str) -> list[str | None]:
    """Quote character enclosing each position (None = bare), one linear scan.

    双引号与 bare 同等处理（$var 在双引号内也会展开，且命令位判据不受影响）；
    单引号内不替换。反斜杠转义的引号不计。``$'``（ANSI-C）按单引号处理。

    O(n) 一次预扫描替代每个 use-site 从 0 重扫（O(n²) → O(n)）。
    sigil 跳扫（I2 常数项）：正则只在引号/反斜杠处停留，引号内的整段
    用切片赋值填充——无引号的大输入不再逐字符走 Python 循环。
    """

    contexts: list[str | None] = [None] * len(text)
    i = 0
    n = len(text)
    quote: str | None = None
    while i < n:
        m = _NEXT_SIGIL_RE.search(text, i)
        j = m.start() if m is not None else n
        if j > i:
            if quote is not None:
                contexts[i:j] = [quote] * (j - i)
            i = j
            continue
        ch = text[i]
        if ch == "\\" and quote in (None, '"'):
            # Backslash escape outside single quotes: the next char (if any)
            # shares the current context, then both are consumed.
            contexts[i] = quote
            if i + 1 < n:
                contexts[i + 1] = quote
            i += 2
            continue
        if quote is None:
            quote = ch  # regex guarantees ch is ' or "
            contexts[i] = quote
            i += 1
        elif ch == quote:
            # 关闭引号：该位置本身回到 bare（与原逐字符实现一致）。
            contexts[i] = None
            quote = None
            i += 1
        else:
            # 引号内的普通 sigil（单引号里的反斜杠、异种引号字符）。
            contexts[i] = quote
            i += 1
    return contexts


def _resolve_ansi_c(text: str) -> str:
    r"""Decode ANSI-C ``$'…'`` escapes (\uXXXX / \xHH / \NNN) to characters."""

    def repl(match: re.Match[str]) -> str:
        body = match.group("body")
        decoded = _ANSI_C_ESCAPE_RE.sub(_escape_repl, body)
        # 单词形态的解码产物直接裸输出（检视 3：$'\x72\x6d' -rf / 的
        # 视图必须是 rm -rf /——$'rm' 的引号是 ANSI-C 语法不是词层引号，
        # bash 展开后就是裸词；保留引号会让 rm -rf 类规则匹配不上）。
        # 含空白/分隔符/引号的多词产物保留包裹引号（保护赋值值的词边界）。
        if _ANSI_C_WORD_RE.fullmatch(decoded):
            return decoded
        return "'" + decoded + "'"

    return _ANSI_C_RE.sub(repl, text)


def _escape_repl(match: re.Match[str]) -> str:
    uni, hexa, octa = match.group("uni"), match.group("hex"), match.group("oct")
    if uni is not None:
        try:
            return chr(int(uni, 16))
        except (ValueError, OverflowError):
            return match.group(0)
    if hexa is not None:
        try:
            return chr(int(hexa, 16))
        except (ValueError, OverflowError):
            return match.group(0)
    if octa is not None:
        try:
            return chr(int(octa, 8))
        except (ValueError, OverflowError):
            return match.group(0)
    return match.group(0)


def _word_starts_at_command_position(
    text: str,
    start: int,
    quote_contexts: list[str | None] | None = None,
    _memo: dict[int, bool] | None = None,
) -> bool:
    """Whether the word at ``start`` begins a command (not an argument).

    赋值词的收集判据：``name=值`` 只有出现在命令首（输入起始或命令分隔符
    ``;`` ``|`` ``||`` ``&`` 换行 ``(`` 之后的首词）才是真赋值；``echo x=rm``
    的 ``x=rm`` 是 echo 的实参（bash 里它不构成赋值语句），收进赋值表会让
    后文的 ``$x`` 凭空反解出实参文本——伪造的 RESOLVED 候选。引号里的
    ``;`` 同样是字面字符，引号内的 ``x=rm`` 不收。
    """

    if (
        quote_contexts is not None
        and start < len(quote_contexts)
        and quote_contexts[start] is not None
    ):
        return False
    # 索引式回扫（I2）：text[:start] 切片 O(start)/次 × 赋值数 = O(n·m)。
    # 逐词回扫（检视 6 的环境前置链）+ 词级 memo（_collect 同文本复用，
    # 位置有序 → 每个新赋值只走一步即命中前词缓存，整体 O(n)；首次
    # 链爬也只走链长一次）。
    i = start - 1
    prefix_words = 0
    chain: list[int] = []
    while True:
        i = _skip_back_whitespace(text, i)
        if i < 0 or text[i] in _COMMAND_POSITION_CHARS:
            # input start 或分隔符（引号内为字面量）：整条透明链共享结论。
            result = i < 0 or not _in_quotes(quote_contexts, i)
            return _settle_chain(chain, _memo, start, result)
        # 非分隔符：取以 i 结尾的词。若它是透明前缀（export/declare/
        # readonly/local/typeset 或其后旗标——检视 1；或 name=value 环境
        # 前置赋值词——检视 6：X=1 v=rm 里 v=rm 是对后续命令生效的真
        # 赋值，X=1 只活到本条命令），越过它继续回扫；否则赋值词不在
        # 命令首。回扫词数以 _PREFIX_SCAN_MAX 封顶（检视 6 引入的逐词
        # 回扫若无界，N 个连续赋值使第 K 个回扫 K 词 → O(n·m) 回归，
        # 实测 20k 赋值挂死测试 7 分钟；真实前缀链 ≤5，16 是宽松上限，
        # 超界按非命令首处理——fail-safe 方向）。
        word_start, word = _word_ending_at(text, i)
        if _memo is not None and word_start in _memo:
            # 前词已有结论：整条链共享同一结果。
            return _settle_chain(chain, _memo, start, _memo[word_start])
        chain.append(word_start)
        i = word_start - 1
        prefix_words += 1
        if prefix_words > _PREFIX_SCAN_MAX or not _word_is_transparent_prefix(word):
            return _settle_chain(chain, _memo, start, False)
        # 透明前缀（export/declare/… 旗标 / name=value 环境前置赋值）：
        # 越过它继续回扫。


def _skip_back_whitespace(text: str, i: int) -> int:
    """i 回退到首个非空白字符位置。"""
    while i >= 0 and text[i] in " \t":
        i -= 1
    return i


def _word_ending_at(text: str, i: int) -> tuple[int, str]:
    """取以 i 结尾的完整词，返回 (词起点, 词)。"""
    word_end = i
    while i >= 0 and text[i] not in " \t":
        i -= 1
    return i + 1, text[i + 1:word_end + 1]


def _in_quotes(quote_contexts: list[str | None] | None, i: int) -> bool:
    """i 位置的字符是否在引号内（引号内分隔符是字面量）。"""
    return quote_contexts is not None and quote_contexts[i] is not None


def _settle_chain(
    chain: list[int], memo: dict[int, bool] | None, start: int, result: bool
) -> bool:
    """整条透明链共享结论并写入 memo，返回该结论。"""
    if memo is not None:
        for cs in chain:
            memo[cs] = result
        memo.setdefault(start, result)
    return result


def _word_is_transparent_prefix(word: str) -> bool:
    """透明前缀词：export/declare/readonly/local/typeset 内建及其旗标
    （检视 1），或 ``name=value`` 环境前置赋值（检视 6：X=1 v=rm 里
    X=1 仅本命令生效，其后的 v=rm 才是对后续命令的真赋值）。"""
    if word.lower() in _ASSIGNMENT_PREFIX_WORDS:
        return True
    if word.startswith("-") and word != "--":
        return True
    return _word_is_env_prefix(word)


def _word_is_env_prefix(word: str) -> bool:
    """``name=value`` 形态的环境前置赋值词（bash: 仅本命令生效）。"""
    return _ASSIGN_TOKEN_RE.match(word) is not None


def _collect_ordered_assignments(text: str) -> list[tuple[int, str, str]]:
    """Ordered (pos, name, value) literal assignments in ``text``.

    只收**命令首**且**无替换语法**的字面赋值：值内含 ``$``、反引号或 ``%``
    的赋值不可靠（运行时值未知，反解会凭空发明内容）；``echo x=rm`` 这类
    实参位的伪赋值一律不收。
    """

    ordered: list[tuple[int, str, str]] = []
    quote_contexts = _quote_context_array(text)
    memo: dict[int, bool] = {}
    for match in _ASSIGN_RE.finditer(text):
        name = match.group("name")
        # 引号是 shell 语法、不属于值本身（``v='rm -rf /'`` → ``rm -rf /``）。
        value = _strip_wrapping_quotes(match.group("value"))
        if not value:
            continue
        if any(marker in value for marker in ("$", "`", "%", ";", "|", "&", "\n")):
            # 值内含替换语法不可靠；含语句分隔符（检视 4）在 bash 展开是
            # 词拆分不是重新解析——反解会凭空造语句边界（良性误报方向）。
            continue
        # 只认命令首的赋值词（echo x=rm 的 x=rm 是实参，不是赋值）。
        if not _word_starts_at_command_position(
            text, match.start(), quote_contexts, memo
        ):
            continue
        ordered.append((match.start(), name, value))
    return ordered


def resolve_literal_assignments(text: str) -> str | None:
    """Positional, command-position-only dereference of literal assignments.

    规则（设计 §2.1 规则集，v3 位置判据）：
    1. 每个 ``$name``/``${name}`` 使用点取**它之前最近一次**的同名字面赋值
       （bash 语义，不是「最后一次」——避免倒灌）；
    2. 只在**命令位**替换：token 独立成词且位于输入起始 / ``;`` ``|`` ``||``
       ``&&`` ``&`` 换行 ``(`` 之后，且前一非空白 token 不是赋值右侧、不是
       重定向符。实参位（``echo $v``）不替换；
    3. 引号感知：单引号内不替换，双引号内可替换，``$(...)`` 随外层上下文；
    4. 注入作废：替换结果引入原文没有的 ``$(``/反引号/``<(`` → 整体返回
       None（候选作废）；
    5. ANSI-C 转义（8/16/32 位十六进制与八进制）先解码；
    6. CMD 方言 ``%VAR%`` 同规则（仅当同文本内 ``set VAR=`` 字面量存在）。

    Returns the resolved text, or ``None`` when nothing was replaced (caller
    then skips the candidate) or the result would fabricate injection syntax.
    """

    if not text:
        return None

    working = _resolve_ansi_c(text)

    # POSIX variable dereference.
    assignments = _collect_ordered_assignments(working)
    var_uses = _iter_var_uses(working)
    quote_contexts = _quote_context_array(working)
    pieces: list[str] = []
    cursor = 0
    replaced = False
    # Moving pointer + nearest-value map: use-sites and assignments are both
    # position-ordered, so the window only grows forward. 推进窗口时同步维护
    # ``name → 最近字面值`` 映射（I2：替代逐用重扫的 O(n·m)，整体 O(n)；
    # 映射在越过使用点前已含 [0, start) 全部赋值，同名后写覆盖前写 ==
    # 「最近一次同前赋值」语义，oracle 测试钉死）。
    assign_idx = 0
    nearest: dict[str, str] = {}
    for start, end, name in var_uses:
        if quote_contexts[start] == "'":
            continue  # single-quoted: never substitute
        # Standalone token check: char before start must not be a word char
        # (else it's part of a longer token like $$x or a$x — not a use-site).
        if start > 0 and (working[start - 1].isalnum() or working[start - 1] in "_$"):
            continue
        if end < len(working) and not _word_tail_clean(working, end):
            # $namefoo — not this variable; $X$Y — a concatenation build,
            # replacing one half would invent a token that never runs as-is.
            continue
        # Advance the window: every assignment before this use-site is now
        # visible; the map holds the nearest same-name one seen so far.
        while assign_idx < len(assignments) and assignments[assign_idx][0] < start:
            _, aname, avalue = assignments[assign_idx]
            nearest[aname] = avalue
            assign_idx += 1
        # Positional: nearest PREVIOUS same-name literal assignment (within the
        # already-advanced window [0, start)).
        value = nearest.get(name)
        if value is None:
            continue
        # 双引号整词包裹的 use-site（"$v"，检视 2）：bash 语义 = 词层引号
        # 展开 + 该词就是命令位（v=rm; "$v" -rf / 等价 rm -rf /，且这是
        # 变量引用最惯用的写法）。判定与替换都以剥掉这对引号后的边界
        # 进行——产出 v=rm; rm -rf /（"rm" 与 rm 同判，引号留着会挡住
        # 下游 rm -rf 规则的连续匹配）。仅整词（引号恰好包裹 $v）成立；
        # 嵌入拼接（"x$v"）仍按规则 2 的独立成词判据拒绝。
        quoted_word = (
            quote_contexts[start] == '"'
            and start > 0
            and working[start - 1] == '"'
            and end < len(working)
            and working[end] == '"'
        )
        check_start = start - 1 if quoted_word else start
        check_end = end + 1 if quoted_word else end
        if not _is_command_position(working, check_start, check_end, quote_contexts):
            continue  # argument position (or inside quotes): leave as-is
        pieces.append(working[cursor:check_start])
        pieces.append(value)
        cursor = check_end
        replaced = True
    if not replaced:
        # 纯 ANSI-C 解码视图（检视 3）：无变量替换但解码产生了新文本时，
        # 解码文本本身就是唯一能看见真实命令的形态（$'\x72\x6d' -rf /
        # 执行的就是 rm -rf /）——注入作废自查同样适用（转义可以编码出
        # $(/反引号）；否则回落 CMD %VAR% 反解。
        if working != text:
            if _INJECTION_INTRO_RE.search(working) and not _INJECTION_INTRO_RE.search(text):
                return None
            return working
        # CMD dialect fallback: %VAR% with in-text `set VAR=` literal.
        return _resolve_cmd_percent(working)
    pieces.append(working[cursor:])
    resolved = "".join(pieces)
    # Injection fabrication check: introduced $(`, backtick or <( voids it.
    if _INJECTION_INTRO_RE.search(resolved) and not _INJECTION_INTRO_RE.search(working):
        return None
    if resolved == text:
        return None
    return resolved


def _resolve_cmd_percent(text: str) -> str | None:
    """CMD ``%VAR%`` dereference against in-text ``set VAR=`` literals.

    位置语义与 POSIX 路径一致：每个 ``%VAR%`` 使用点取**它之前最近一次**的
    同名 ``set`` 赋值（倒灌防护——后文赋值不得影响前文使用点）。
    """

    ordered: list[tuple[int, str, str]] = []
    for match in _CMD_ASSIGN_RE.finditer(text):
        # ``set "V=..."`` 走 qname/qvalue 组（引号是语法，值本身已裸）；
        # 裸 ``set V=...`` 的值可能自带引号，按 shell 惯例剥一层。
        qname = match.group("qname")
        if qname is not None:
            name, value = qname.lower(), match.group("qvalue")
        else:
            name = match.group("name").lower()
            value = _strip_wrapping_quotes(match.group("value"))
        if "%" in value:
            continue  # 运行时展开的值未知，反解会凭空发明内容
        ordered.append((match.start(), name, value))
    if not ordered:
        return None
    quote_contexts = _quote_context_array(text)
    pieces: list[str] = []
    cursor = 0
    replaced = False
    for match in _CMD_VAR_USE_RE.finditer(text):
        name = match.group("name").lower()
        start, end = match.start(), match.end()
        # Positional: nearest PREVIOUS same-name set assignment. 逐用线性
        # 扫描 ordered 全表 = O(assignments)/次 × use-site 数（O(n·m)；cmd
        # %VAR% 场景的赋值/使用点密度低，10240 封顶内实测可忽略——
        # 与 POSIX 路径的增量 map 不一致属已知债，issue 跟进统一）。
        value = None
        for pos, aname, avalue in ordered:
            if aname == name and pos < start:
                value = avalue  # keep scanning: later (still < start) wins
            elif aname == name and pos >= start:
                break
        if value is None:
            continue
        if quote_contexts[start] == "'":
            continue
        if not _is_command_position(text, start, end, quote_contexts):
            continue
        pieces.append(text[cursor:start])
        pieces.append(value)
        cursor = end
        replaced = True
    if not replaced:
        return None
    pieces.append(text[cursor:])
    resolved = "".join(pieces)
    if _INJECTION_INTRO_RE.search(resolved) and not _INJECTION_INTRO_RE.search(text):
        return None
    if resolved == text:
        return None
    return resolved


def view_chain(command: str) -> tuple[tuple[str, ...], str | None]:
    """有界迭代收敛链（剥壳 ↔ 剥零宽，≤3 轮）的**单一实现**（I1 去重）。

    返回 ``(chain_texts, resolved)``：``chain_texts`` 是链上全部**新**中间
    形态（保序去重、含首层剥壳产物——调用方 engine 把首层剥壳标为
    UNWRAPPED 后按 seen 集过滤）；``resolved`` 是对收敛终态做命令位反解
    的结果（不可反解/作废时 None）。收敛终态 = ``chain_texts[-1]``（无
    新形态时等于原文）。

    尺寸上限由调用方把关（engine 在调用前按 ``max_command_chars`` 跳过）。
    """

    texts: list[str] = []
    cur = command
    seen = {command}
    for _ in range(3):
        peeled = canonicalize_shell_command_for_permission(cur)
        stripped = strip_invisible(peeled)
        if peeled == cur and stripped == cur:
            break  # converged
        for candidate in (peeled, stripped):
            if candidate not in seen:
                seen.add(candidate)
                texts.append(candidate)
        cur = stripped
    resolved = resolve_literal_assignments(cur)
    return tuple(texts), resolved


def build_view_texts(command: str, *, max_command_chars: int = 10240) -> tuple[str, str] | None:
    """Bounded iterative view chain: peel ↔ strip to fixed point (≤3 rounds).

    返回 ``(normalized_text, resolved_text | None)``：``normalized_text`` 是迭代
    链收敛后的最终文本（无新形态时等于原文）；``resolved_text`` 是对收敛文本
    做命令位反解的结果，不可反解/作废时为 None。链本体与反解由
    :func:`view_chain` 单一实现，本函数是带尺寸上限的兼容入口。

    超过 ``max_command_chars`` 的输入返回 None（调用方跳过视图变换）。
    """

    if not command or len(command) > max_command_chars:
        return None

    chain, resolved = view_chain(command)
    cur = chain[-1] if chain else command
    return cur, resolved


def views_enabled_from_config(config: Mapping[str, Any] | None) -> bool:
    """``command_views.enabled``（默认 true；非 bool → ValueError）。"""

    section = _views_section(config)
    enabled = section.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ValueError("command_views.enabled must be a boolean")
    return enabled


def view_max_chars_from_config(config: Mapping[str, Any] | None) -> int:
    """``command_views.max_command_chars``（默认 10240；非正 int → ValueError）。"""

    section = _views_section(config)
    raw = section.get("max_command_chars", _DEFAULT_MAX_COMMAND_CHARS)
    if isinstance(raw, bool) or not isinstance(raw, int) or raw <= 0:
        raise ValueError("command_views.max_command_chars must be a positive integer")
    return raw


def _views_section(config: Mapping[str, Any] | None) -> Mapping[str, Any]:
    if config is None:
        return {}
    section = config.get(_VIEWS_CONFIG_SECTION)
    if section is None:
        return {}
    if not isinstance(section, Mapping):
        raise ValueError("command_views must be a mapping")
    return section


__all__ = [
    "build_view_texts",
    "resolve_literal_assignments",
    "strip_invisible",
    "view_chain",
    "view_max_chars_from_config",
    "views_enabled_from_config",
]

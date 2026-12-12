# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Command-injection detection for POSIX shell and PowerShell tools.

The patterns, labels and first-hit semantics are carried over unchanged from the
original ``check_injection`` of the bash and PowerShell tools (identical on every
branch); only the call shape is adapted to the permission component protocol.

POSIX/UNKNOWN/CMD 方言的路由同时套命令位锚定的 PowerShell 规则（jiuwenswarm#6957）：
bash 入口收到 PowerShell 载荷时执行侧并不按 bash 语义执行，方言声明可谎报，
静态审查不能因方言声明放行。
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
import re

from ..models import PermissionLevel, PermissionResult
from .command_views import _strip_wrapping_quotes
from ..routing import CandidateKind, CommandDialect, RouteContext

Rule = tuple[re.Pattern[str], str]

_BACKTICK_RE = re.compile(r"(?<!')`[^`]+`")
_DOLLAR_PAREN_RE = re.compile(r"\$\(")
_PROC_SUBST_RE = re.compile(r"[<>]\(")

_POSIX_RULES: tuple[Rule, ...] = (
    (_BACKTICK_RE, "backtick command substitution"),
    (_DOLLAR_PAREN_RE, "$() command substitution"),
    (_PROC_SUBST_RE, "process substitution <() or >()"),
)
_POWERSHELL_RULES: tuple[Rule, ...] = (
    (re.compile(r"(?i)\b(?:invoke-expression|iex)\b"), "Invoke-Expression"),
    (
        re.compile(r"(?i)\b(?:powershell|powershell\.exe|pwsh|pwsh\.exe)\b[^\n]*-encodedcommand\b"),
        "nested encoded command",
    ),
    (re.compile(r"(^|[\s;(])&\s*(?:\(|\$)"), "dynamic call operator"),
    (re.compile(r"(?i)\[scriptblock\]::create\s*\("), "dynamic ScriptBlock creation"),
)
# 跨方言规则 = PS 表的命令位锚定变体（背景与 issue 引用见模块 docstring）：
# 非 PowerShell 方言的命令里，PS 构造出现在命令位（行首 / ``;`` / ``|`` / ``&``
# 之后）才是「将要执行的东西」，参数位只是普通字符串（``grep iex .``），整词
# 松匹配会把这类良性命令硬 DENY。PowerShell 方言自身保持松匹配：PS 代码的
# 命令出现在管道、脚本块等多种位置，锚定过严。引号内嵌套载荷（powershell
# -Command "iex …"）不经本组件，由结构组件 sink 与内置规则兜底。
_CROSS_DIALECT_PS_RULES: tuple[Rule, ...] = (
    (
        re.compile(r"(?i)(^|[;\n|&])\s*(?:invoke-expression|iex)\b"),
        "Invoke-Expression",
    ),
    (
        re.compile(r"(?i)(^|[;\n|&])\s*(?:powershell|pwsh)(?:\.exe)?\b[^\n]*-encodedcommand\b"),
        "nested encoded command",
    ),
    (re.compile(r"(^|[;\n])\s*&\s*(?:\(|\$)"), "dynamic call operator"),
    (
        re.compile(r"(?i)(^|[;\n|&])\s*\[scriptblock\]::create\s*\("),
        "dynamic ScriptBlock creation",
    ),
)
_POSIX_SHELL_RULES: tuple[Rule, ...] = _POSIX_RULES + _CROSS_DIALECT_PS_RULES

# ---- -EncodedCommand 短拼与 flag 段词法（设计 §2.3）----
# powershell 5.1 与 pwsh 7.6 均按最长匹配接受任意前缀缩写（``-enc`` 等），
# 原表只认全拼 ``-encodedcommand`` 是 fail-open。flag 段词法四件套：
# 段边界（; | || && & 换行）→ launcher 最长匹配（含 .exe）→ 带值 flag
# 成对消费其取值（取值不参与匹配）→ 遇非 flag token 即停。
# 锚定 = 命令首，或 launcher 前单个空白 / ``;`` / ``|`` / ``&`` / ``(`` /
# 引号 / 反引号 / 路径分隔符（``/`` ``\`` ``:``）字符：前导空白（LLM 产出
# 的命令常带缩进，只锚 ``^`` 会让短拼完整逃逸——检视 Important）、
# ``sudo pwsh`` 包装调用位、``"pwsh" -enc``（bash 剥引号后照常执行）、
# ``(pwsh -enc …)`` 子 shell、反引号命令替换、以及 ``./pwsh`` /
# ``/usr/bin/pwsh`` / ``C:\...\powershell.exe`` 带路径前缀的真实调用位
# （检视 I3：锚字符集缺路径分隔符时路径 launcher 完整逃逸）都按命令位
# 处理；参数位无引号复写（``echo pwsh …``）属安全方向误报，检视已确认
# 接受。launcher 两侧的可选包裹引号一并消费，避免闭合引号成为段内首个
# token 而截断 flag 段。
_PS_LAUNCHER_TOKEN_RE = re.compile(
    r"(?i)(?:^|[\s;|&(]|[\"'`]|[/\\:])[\"'`]?(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[\"'`]?"
)
_PS_LAUNCHER_WORD_RE = re.compile(r"(?i)pwsh|powershell")
# launcher 前允许出现的**包装命令链**（sudo/env/cmd /c/bash -c/wsl/xargs…）：
# 文本提及（``git commit -m "support pwsh -enc"``、``echo "pwsh -enc"``）的
# 段前缀含 commit/echo 等非包装词，据此放行；真执行链（``bash -c "pwsh …"``、
# ``sudo pwsh …``、``cmd /c pwsh …``）的段前缀全由包装词/旗标/赋值/数字组成，
# 据此拦截（检视 Medium：引号内文本提及被硬 DENY 属新增误报）。
# exec/eval 与 bash -c 同类：以命令名/命令字符串为下一实参的执行器
# （exec 换进程映像、eval 执行字符串实参），缺词时 ``exec pwsh -enc`` 完整
# 逃逸（检视 round 5 残留缺口）。
_PS_WRAPPER_HEAD_RE = re.compile(
    r"""(?ix)^(?:sudo|doas|env|command|exec|eval|nohup|nice|time|timeout|stdbuf|
        setsid|cmd(?:\.exe)?|bash|zsh|dash|ash|ksh|sh|wsl(?:\.exe)?|
        start(?:\.exe)?|xargs(?:\.exe)?)(?![a-z])"""
)
_PS_SEGMENT_BOUNDARY = ";|&()\n"
# 环境变量赋值前缀（``env FOO=1 pwsh …``）：词法上与包装命令同位。
_PS_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
# 带引号 token 整体一个（引号内实参可能是 ``-e`` 这类普通 grep flag），
# 其余为非空白段。bash 类入口会剥掉包裹引号再传给 pwsh——``pwsh "-enc" X``
# 实际收到裸 ``-enc``，flag 判定前先剥一层同种闭合引号（检视 Important：
# 引号旗标 fail-open）；cmd.exe 原样传引号（pwsh 不认 ``"-enc"``），该
# 方言本就非向量，剥引号只多拦不漏拦。
_PS_TOKEN_RE = re.compile(r'"[^"]*"|\'[^\']*\'|\S+')
# 带值 flag 的**规范名**（小写、无前导 ``-``）。PowerShell 接受无歧义前缀
# 缩写（真机实测 ``-WindowS Hidden`` 与 ``-WindowStyle Hidden`` 等价执行），
# 判定按「token 名是某个规范名的前缀」匹配而不是精确相等（检视 Important：
# 值旗标集合缺 -WindowStyle/-Version/-WorkingDirectory/-SettingsFile 等时，
# ``powershell -WindowStyle Hidden -enc`` 的 ``Hidden`` 被当成实参停扫、
# ``-enc`` 漏判）。布尔旗标（-NoProfile/-NoLogo/-STA…）不是任何规范名的
# 前缀，不受影响。
_PS_VALUE_FLAG_NAMES = (
    "executionpolicy",
    "encodedcommand",
    "encodedarguments",
    "file",
    "command",
    "outputformat",
    "inputformat",
    "psconsolefile",
    "windowstyle",
    "version",
    "configurationname",
    "workingdirectory",
    "custompipename",
    "settingsfile",
)
# ``-Command`` / ``-File`` 必须位于行尾：其后所有 token 是脚本文本 / 脚本实参，
# 不再是 powershell 旗标（``pwsh -Command grep -e pattern f`` 的 ``-e`` 是
# 脚本文本，不是 -EncodedCommand；按值旗标只消费一个 token 会把良性命令
# 误判 DENY——检视 Important）。
_PS_STOP_FLAG_NAMES = ("command", "file")
# ``-ec`` 不是 ``encodedcommand`` 的名字前缀，但 host 命令行解析器
# （CommandLineParameterParser，非 cmdlet 绑定器）实际放行它：真机实测
# powershell.exe 5.1 与 pwsh 7 上 ``-ec <b64>`` 均真实执行（对照 ``-nc``/
# ``-zzz`` 均被拒）。显式集合因此是**活向量的必需覆盖**，不是可选的
# fail-safe——前缀匹配覆盖不到它，删除该集合即重新 fail-open。
_PS_SHORT_ENCODED_EXTRA = frozenset({"ec"})
_PS_ENCODED_COMMAND_CANONICAL = "encodedcommand"
# flag 段词法的有界上限：连续旗标数超过它即判对抗构造、取严 DENY
# （真实 pwsh 调用旗标数 < 10；上限仅用于把外部可控长命令的扫描封顶，
# 性能缺口 4 的 O(k·n) 有界化，见 ps_encoded_command_hit docstring）。
_PS_FLAG_SEGMENT_MAX = 256
# wrapper 链前缀的词数上限：真实链 ≤ 5（sudo env timeout …）；超界属
# 对抗构造，仍按命令位处理（行为等价无限链，扫描有界）。
_PS_WRAPPER_CHAIN_MAX = 64
# 路径前缀残片：launcher 带目录前缀时（``./pwsh``、``C:\...\pwsh``），
# launcher 正则只消费紧邻词，目录部分残留在段前缀里。该残片以路径分隔
# 符结尾（``C:\Windows\``、``./``、``/usr/bin/``），按中性词放行——
# 它是命令词的一截，不是文本提及的证据（检视 I3）。
# 判定用纯字符集 + 后缀检查，不用嵌套量词正则： ``(X+Y?)*`` 形态对含
# ``:`` 等字符的长 token 会指数回溯（检视 ReDoS 阻断项：40 字符即挂死
# 权限引擎同步路径）。字符集取 Windows 路径成分的保守补集：分隔符、
# 盘符冒号与常见路径字符之外的字出现即非路径残片。
# 包装命令的带值旗标（检视 3）：取值形态为独立 token（``sudo -u root``）。
# ``--flag=value`` 自带取值无需跳词；布尔旗标不列（其后的命令词是命令本身）。
_PS_WRAPPER_VALUE_FLAGS = {
    "sudo": frozenset({"u", "g", "p", "c", "r", "t", "d"}),
    "env": frozenset({"u", "s", "i", "c", "v"}),
    "xargs": frozenset({"i", "d", "s", "o", "j", "l", "n"}),
    "timeout": frozenset({"s", "k"}),
    "nice": frozenset({"n", "a"}),
}
_PS_WRAPPER_VALUE_FLAGS_LONG = {
    "sudo": frozenset({"user", "group", "prompt", "close-from", "role", "type", "chdir"}),
    "env": frozenset({"unset", "split-string", "ignore-environment"}),
    "xargs": frozenset({"replace", "delimiter", "max-args", "max-chars", "max-procs", "max-load"}),
    "timeout": frozenset({"signal", "kill-after"}),
    "nice": frozenset({"adjustment"}),
}
_PS_PATH_CHARS = frozenset(
    "\\/:*?\"<>|._-"
    "abcdefghijklmnopqrstuvwxyz"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789"
)
# 盘符前缀（``C:``）：ASCII 字母 + 冒号，行首锚定。抽成具名正则，
# 避免多条件布尔表达式堆在单个 if 里（G.CTL.03）。
_PS_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


def _ps_is_path_tail(token: str) -> bool:
    r"""token 是否路径前缀残片（可选盘符 + 路径成分，以分隔符结尾）。

    O(n) 单遍扫描：首部允许一个 ``盘符:``（``C:``），其余字符必须都是
    路径成分字符（字母/数字/点/连字符/路径符号）且最后一个字符是分隔
    符。``./``、``/usr/bin/``、``C:\Windows\``、``C:\W\v1.0\`` →
    True；``aaa:``（不以分隔符结尾）、``'quote'``、含空格/引号包裹的
    token → False。路径成分允许字母数字：``aaa:`` 类对抗构造以「必须
    以分隔符结尾」这一硬条件排除，嵌套量词正则的指数回溯（检视 ReDoS
    阻断项：40 字符即挂死权限引擎）随之消除。
    """
    if not token.endswith(("/", "\\")):
        return False
    if _PS_DRIVE_PREFIX_RE.match(token):
        token = token[2:]
    return bool(token) and all(ch in _PS_PATH_CHARS for ch in token)


def _ps_flag_name(token: str) -> str:
    """小写化去前导 ``-`` 的 flag 名（供值旗标前缀匹配）。"""
    return token[1:].lower()


def _ps_flag_matches_prefix(name: str, canonical: tuple[str, ...]) -> bool:
    """``name`` 是否某个规范 flag 名的无歧义前缀（空名不匹配）。"""
    return bool(name) and any(candidate.startswith(name) for candidate in canonical)


def _ps_unquote_token(token: str) -> str:
    """剥掉一层同种闭合包裹引号（``"-enc"`` → ``-enc``）。

    bash 类入口剥引号后才传给 pwsh：带引号旗标在执行侧等同裸旗标，
    静态判定必须同样剥（检视 Important：引号旗标 fail-open）。只剥
    一层、只认同种引号闭合（``'a"b'`` 的混合引号不动）。实现复用
    command_views._strip_wrapping_quotes 单一份（检视第三轮：剥引号
    逻辑两文件各一份）。
    """
    return _strip_wrapping_quotes(token)


def _ps_is_wrapper_chain(command: str, start: int, end: int) -> bool:
    """段内 ``[start, end)`` 的前缀是否全由包装命令/旗标/赋值/数字组成。

    ``bash -c "`` → True（真执行链）；``git commit -m "support `` → False
    （commit 不是包装命令 → 文本提及）。引号包裹整体剥一层再判。

    惰性消费 + 首个非包装词即返回 False：文本提及（git/echo/grep…）在
    第一个词就断裂，不必物化整段前缀（性能缺口 4：逐 launcher findall
    前缀，多次提及时为 O(n²)）。包装词数量以 ``_PS_WRAPPER_CHAIN_MAX``
    封顶，超界仍返回 True——等价于无限链的判定（继续扫 flag 段），
    行为不变，仅扫描有界。路径片段（launcher 带目录前缀时残留在前缀里
    的 ``C:`` 盘符目录尾部、``./``、``/usr/bin/``）按中性词放行——
    ``./pwsh`` 的路径部分本身就是命令词的一截（检视 I3）。

    包装命令自身的**带值旗标**（检视 3）：``sudo -u root pwsh`` 的
    ``root`` 是 ``-u`` 的取值而非普通词——不认识它会把真执行链误判
    为文本提及（fail-open）。命中取值旗标时连取值一并跳过；旗标本就
    透明，跳取值不扩大误报面（取值不是命令词）。
    """
    words = 0
    current_wrapper = ""
    tokens = _PS_TOKEN_RE.finditer(command, start, end)
    for match in tokens:
        stripped = _ps_unquote_token(match.group())
        if not stripped or set(stripped) <= {"\"", "'"}:
            continue  # launcher 自身的包裹引号残片（段首的孤立 ``"``）
        if _ps_is_path_tail(stripped):
            continue  # 路径前缀残片（C: 盘符目录、./、/usr/bin/ 尾段，以分隔符结尾）
        if _PS_ASSIGN_RE.match(stripped):
            continue  # 环境变量赋值（env FOO=1 …）
        if stripped.startswith(("-", "/")) or stripped.isdigit():
            if current_wrapper and _ps_consumes_value(stripped, current_wrapper):
                next(tokens, None)  # 带值旗标：连同其取值一并跳过（检视 3）
            continue  # 旗标（-c、/c）与数字实参（timeout 5）
        words += 1
        if words > _PS_WRAPPER_CHAIN_MAX:
            return True  # 对抗构造：超界按命令位处理（等价无限链，行为不变）
        if not _PS_WRAPPER_HEAD_RE.match(stripped):
            return False
        current_wrapper = stripped.lower().removesuffix(".exe")
    return True


def _ps_consumes_value(flag: str, wrapper: str) -> bool:
    """``flag`` 是否 ``wrapper`` 的带值旗标（取值是下一个 token）。

    只收实锤取值旗标（sudo -u/-g/--user、env -u/--unset、xargs -I/-d
    等）；布尔旗标（sudo -E/-i）不在表内，其后的命令词不被误跳。
    ``--flag=value`` 形态自带取值，无需消费下一 token。
    """
    if flag.startswith("--"):
        return "=" in flag or flag[2:].lower() in _PS_WRAPPER_VALUE_FLAGS_LONG.get(
            wrapper, ()
        )
    return flag[1:].lower() in _PS_WRAPPER_VALUE_FLAGS.get(wrapper, ())


def _ps_flag_tokens(command: str, start: int) -> Iterator[str]:
    """从 ``start`` 起惰性产出剥引号后的 token（供 flag 段词法）。

    惰性而非 findall 物化整表：flag 段在首个非旗标 token 处即停，
    物化 launcher 之后的全部 token 是纯浪费（性能缺口 4：外部可控长
    命令 + 多次 launcher 提及时为 O(k·n) 放大面）。
    """
    for match in _PS_TOKEN_RE.finditer(command, start):
        yield _ps_unquote_token(match.group())


# 脚本参数引号（检视 5）：bash -c "…" / cmd /c "…" 的引号是**脚本定界
# 而非字面字符串**——脚本内部的 ; & 是真实语句分隔。这些引号在段边界
# 判定里按透明处理（区域内边界照常生效），其余引号仍为字面区。
_PS_SCRIPT_ARG_QUOTE_RE = re.compile(
    r"(?ix)(?:\b(?:bash|zsh|dash|ash|ksh|sh|wsl)(?:\.exe)?\s+(?:-c|--)\s+|"
    r"\bcmd(?:\.exe)?\s+/c\s+)(?=[\"'])"
)


def _ps_quote_zones(command: str) -> list[bool]:
    """逐字符标记是否处于引号区内（True = 引号内，边界字符不算段边界）。

    单引号内一切为字面量；双引号内 ``;`` ``|`` ``&`` 同样是字面量
    （bash 双引号内不发生命令分隔；反引号/``$()`` 替换另由 POSIX 规则
    表拦截，本函数只服务段边界判定）。反斜杠转义的引号不计。O(n) 单遍。
    """
    script_quote_open = {
        match.end(): command[match.end()] if match.end() < len(command) else None
        for match in _PS_SCRIPT_ARG_QUOTE_RE.finditer(command)
    }
    script_mode = False  # 当前引号态是否脚本定界（检视 5/6）
    zones = [False] * len(command)
    quote = None  # 当前所处引号字符（" 或 '），None = 引号外
    i = 0
    while i < len(command):
        ch = command[i]
        if quote is None:
            if ch in "\"'":
                script_mode = script_quote_open.get(i) == ch
                if not script_mode:
                    zones[i] = True  # 普通开引号：字面区起点
                # 脚本定界开引号：只进入引号态、不设字面区——脚本内部
                # 是待执行内容，其边界字符是真实命令位（bash -c "x;
                # pwsh -enc" 的 ; 分段）；闭合引号恢复普通扫描，其后分
                # 隔符照常生效（bash -c "x" ; pwsh -enc 曾整体失效）。
                quote = ch
            elif ch == "\\" and i + 1 < len(command):
                i += 1  # 引号外转义：跳过被转义字符
        else:
            if ch == quote:
                quote = None  # 闭合：恢复引号外扫描
                script_mode = False
            elif not script_mode:
                zones[i] = True
                if quote == '"' and ch == "\\" and i + 1 < len(command):
                    i += 1  # 双引号内转义：跳过下一字符（仍属引号区）
        i += 1
    return zones


def ps_encoded_command_hit(command: str) -> bool:
    """launcher 的 flag 段内出现 -EncodedCommand 任意合法前缀缩写 → True.

    词法四件套：段边界（; | || && & 换行）；launcher 最长匹配含 .exe；
    带值 flag 成对消费其取值（取值不参与匹配）；遇非 flag token 即停。
    每个 token 先剥一层包裹引号再做 ``-`` 前缀与缩写匹配。launcher 之前
    的段前缀必须是包装命令链（见 ``_PS_WRAPPER_HEAD_RE`` 注释），纯文本
    提及（引号内的 ``pwsh -enc`` 字样）不视为命令位。

    扫描有界：段边界用单调推进指针增量维护（launcher 位置递增）；flag
    段 token 惰性消费且以 ``_PS_FLAG_SEGMENT_MAX`` 封顶——超上限的连续
    旗标段在真实调用中不存在（实测 < 10 个），属对抗构造，取严 DENY
    （fail-closed，性能缺口 4 的 O(k·n) 有界化）。段边界只在**非引号区**
    生效（检视 I-A：``echo "step1; pwsh -enc AAAA"`` 的 ``;`` 在引号内
    是字符串字面量不是命令分隔，引号内提及不得变 DENY）。
    """
    # 预扫描引号区：bare 与双引号区内的边界字符不算段边界（bash 双引号
    # 内 ``;`` 字面量、单引号内一切字面）；只有引号外的 ;|&() 才分段。
    quote_zone: list[bool] = _ps_quote_zones(command)
    boundary = 0  # 最后一个段边界字符之后的下标（当前命令段起点）
    scanned = 0  # 边界扫描已推进到的位置（launcher 位置单调递增，不回退）
    for launcher in _PS_LAUNCHER_TOKEN_RE.finditer(command):
        word = _PS_LAUNCHER_WORD_RE.search(launcher.group())
        word_start = launcher.start() + word.start()
        while scanned < word_start:
            if command[scanned] in _PS_SEGMENT_BOUNDARY and not quote_zone[scanned]:
                boundary = scanned + 1
            scanned += 1
        segment_start = boundary
        if not _ps_is_wrapper_chain(command, segment_start, word_start):
            continue  # 文本提及：launcher 不在命令位
        tokens = _ps_flag_tokens(command, launcher.end())
        tok = next(tokens, None)
        flags_seen = 0
        while tok is not None:
            if not tok.startswith("-"):
                break  # 非旗标实参：flag 段结束
            flags_seen += 1
            if flags_seen > _PS_FLAG_SEGMENT_MAX:
                return True  # 对抗构造：超界取严（fail-closed）
            name = _ps_flag_name(tok)
            # 任意无歧义前缀（-e/-en/-enc/-enco/-encod/-encode/-encodedc/…/
            # -encodedcommand）一次覆盖，手工枚举会漏 -encode/-encodedc 等中间
            # 前缀（检视 Medium：枚举截断与旧全拼正则之间留 fail-open 缝）。
            if (
                name
                and _PS_ENCODED_COMMAND_CANONICAL.startswith(name)
                or name in _PS_SHORT_ENCODED_EXTRA
            ):
                return True
            # -Command/-File 之后全是脚本文本/脚本实参，不再是 powershell 旗标
            if _ps_flag_matches_prefix(name, _PS_STOP_FLAG_NAMES):
                break
            # 带值 flag 消费其取值（引号内整体一个 token；取值不参与匹配）。
            # 取值本身形如旗标（-ExecutionPolicy Bypass 后紧跟 -enc）时
            # 不消费它——交由下一轮循环继续按旗标判定。
            if _ps_flag_matches_prefix(name, _PS_VALUE_FLAG_NAMES):
                value = next(tokens, None)
                if value is not None and value.startswith("-"):
                    tok = value
                else:
                    tok = next(tokens, None)
            else:
                tok = next(tokens, None)
    return False


class InjectionComponent:
    """Block shell syntax that hides a command from static inspection."""

    @staticmethod
    def configure(config: Mapping[str, object]) -> None:
        """Accept the complete engine config; the patterns are code-defined."""
        del config

    async def evaluate(
        self,
        tool_name: str,
        tool_args: Mapping[str, object],
        *,
        route: RouteContext | None = None,
    ) -> PermissionResult | None:
        """Evaluate the command with the pattern table selected by ``route``."""
        del tool_name
        if route is None or not route.is_shell:
            return None
        # Structure / injection is about the whole view, not each leaf.
        if route.kind is CandidateKind.SUBCOMMAND:
            return None
        raw = tool_args.get("command")
        command = raw if isinstance(raw, str) else ""
        # UNKNOWN (e.g. mcp_exec_command without shell_type) uses the bash AST
        # for split; apply POSIX injection too so $() / <() are not fail-open
        # after structure stopped lifting on substitution.
        if route.command_dialect in (
            CommandDialect.POSIX_SHELL,
            CommandDialect.UNKNOWN,
        ):
            # bash 入口收到的 PowerShell 载荷同样要按 PS 规则审（命令位锚定，
            # 见 _CROSS_DIALECT_PS_RULES 注释）。
            rules, kind = _POSIX_SHELL_RULES, "Shell"
        elif route.command_dialect is CommandDialect.POWERSHELL:
            rules, kind = _POWERSHELL_RULES, "PowerShell"
        elif route.command_dialect is CommandDialect.CMD:
            # cmd 没有 bash 的 $() / 反引号 / <()，POSIX 表不适用；但 PS 构造
            # 经 cmd 同样危险：powershell.exe 能从 cmd 启动（嵌套解释器），且
            # 通用入口（mcp_exec_command）的 shell_type 来自模型参数、可谎报
            # 方言——命令位的 PS 构造按 fail-closed 审（检视意见：shell_type=
            # "cmd" 复现 #6957 的 fail-open 路径）。
            rules, kind = _CROSS_DIALECT_PS_RULES, "Shell"
        else:
            return None
        # -EncodedCommand 任意前缀缩写（-enc/-e/…）走 flag 段词法判定；三条
        # 方言路径的规则表都含 ``nested encoded command``，先查后进正则表。
        # 表内全拼正则保留（命中重叠无害，语义一致）。
        if ps_encoded_command_hit(command):
            return PermissionResult(
                permission=PermissionLevel.DENY,
                matched_rule="nested encoded command",
                reason=f"{kind} injection detected: nested encoded command",
            )
        for pattern, label in rules:
            if pattern.search(command):
                return PermissionResult(
                    permission=PermissionLevel.DENY,
                    matched_rule=label,
                    reason=f"{kind} injection detected: {label}",
                )
        return PermissionResult(permission=PermissionLevel.ALLOW)


__all__ = ["InjectionComponent", "ps_encoded_command_hit"]

# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""流式脱敏：只暂存可能继续匹配的尾部，结束时必须调用 finish。"""

from __future__ import annotations

import regex

_STARS = "＊＊＊＊"
# 普通英文单词也可能是邮箱前缀。不能为等一个 @ 阻塞一整段回复。
_MAX_PENDING = 64
_TIMEOUT = 0.01
_DEFAULT_CONTEXT = [{
    "keywords": ["password", "passsword", "passwd", "pwd", "passphrase", "密码", "口令"],
    "separators": [":", "：", "=", "是", "为", "is"],
}]
_QUOTES = {'"': '"', "'": "'", '`': '`', '“': '”', '‘': '’'}
# 无引号值允许空格和英文逗号；中文行文标点是启发式边界。
_LINE_END = regex.compile(r"[，。；！？\r\n]")
# 英文句读需有后续空白；只有明确的下一字段提示才把空格视作边界。
_END = regex.compile(
    _LINE_END.pattern + r"|[.!?;](?=\s)|[ \t]and[ \t]{1,8}(?:e-?mail|phone|token|password)(?=[ \t:=])",
    regex.I,
)


def _terms(values: object) -> list[str]:
    if not isinstance(values, list):
        return []
    valid = {v.strip() for v in values[:64] if isinstance(v, str) and 0 < len(v.strip()) <= 64}
    return sorted(valid, key=len, reverse=True)


def _context_patterns(context_rules: list[dict] | None):
    rules = _DEFAULT_CONTEXT if context_rules is None else context_rules
    prefixes, fields = [], []
    # 配置项是字面量，不允许把关键词当正则执行。保留“是否”和 issue 的消歧。
    guards = {"是": r"(?=[^否])", "is": r"(?=[ \t])"}
    for rule in rules[:32] if isinstance(rules, list) else []:
        if not isinstance(rule, dict):
            continue
        keys = _terms(rule.get("keywords"))
        separators = _terms(rule.get("separators"))
        if not keys or not separators:
            continue
        key = "|".join(map(regex.escape, keys))
        sep = "|".join(regex.escape(v) + guards.get(v.lower(), "") for v in separators)
        fields.append(key)
        prefixes.append(rf"(?:{key})(?:[\"'`]|\*\*)?[ \t]{{0,8}}(?:{sep})")
    if not prefixes:
        return None, None
    return regex.compile("|".join(prefixes), regex.I), regex.compile("(?:" + "|".join(fields) + ")$", regex.I)


_DEFAULT_PATTERNS = _context_patterns(None)


def is_password_field(key: object, *, context_rules: list[dict] | None = None) -> bool:
    """结构化字段保留键名，隐藏整个值。"""
    _, field = _DEFAULT_PATTERNS if context_rules is None else _context_patterns(context_rules)
    return isinstance(key, str) and field is not None and field.search(key.strip()) is not None


def _display_secret(secret: str) -> str:
    shown = min(7, max(0, len(secret) - 4))
    head = min(3, shown)
    tail = shown - head
    return secret[:head] + _STARS + (secret[-tail:] if tail else "")


class StreamSensitiveMask:
    """每条独立消息使用一个实例。空规则保持旧版直通语义。"""

    def __init__(self, patterns: list[str], *, context_rules: list[dict] | None = None) -> None:
        self._prefix = _DEFAULT_PATTERNS[0] if context_rules is None and patterns else None
        if context_rules is not None:
            self._prefix = _context_patterns(context_rules)[0]
        self._patterns = [regex.compile(pattern) for pattern in patterns]
        self._pending = ""
        self._before = ""
        self._value = False
        self._quote: str | None = None
        self._escaped = False

    def _regular(self, text: str, final: bool) -> str:
        # 保留短前文供词边界、负向断言和 URL 的 :// 回看，不重复发出。
        start = len(self._before)
        data = self._before + text
        cut = len(data)
        spans = []
        for pattern in self._patterns:
            try:
                for match in pattern.finditer(data, start, partial=not final, timeout=_TIMEOUT):
                    left, right = match.span()
                    if left == right:
                        continue
                    if not final and right == len(data):
                        # JWT 通常远超一个单词的长度，只为已识别的令牌前缀延长等待。
                        token = data.startswith(("eyJ", "sk-", "rk-", "pk-", "ak-"), left)
                        limit = 4096 if token else _MAX_PENDING
                        if right - left <= limit:
                            cut = min(cut, left)
                    if not match.partial:
                        spans.append((left, right))
            except TimeoutError:
                # 单条自定义规则超时不阻断其他规则或吞掉待发文本。
                continue
        # 合并交叠命中，避免短规则抢先替换后暴露长规则的后半段。
        merged = []
        for left, right in sorted(spans):
            if merged and left < merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], right))
            else:
                merged.append((left, right))
        pieces = []
        cursor = start
        for left, right in merged:
            if left >= cut:
                break
            if right > cut:
                cut = left
                break
            pieces.extend((data[cursor:left], _display_secret(data[left:right])))
            cursor = right
        pieces.append(data[cursor:cut])
        self._before = data[max(0, cut - 8):cut]
        self._pending = data[cut:]
        return "".join(pieces)

    def _consume_value(self, text: str, out: list[str]) -> str:
        if self._quote is None:
            stripped = text.lstrip(" \t")
            out.append(text[:len(text) - len(stripped)])
            if not stripped:
                return ""
            text = stripped
            self._quote = _QUOTES.get(text[0], "")
            if self._quote:
                out.append(text[0])
                text = text[1:]
            if self._quote or not _LINE_END.match(text):
                out.append(_STARS)
        if self._quote:
            for index, char in enumerate(text):
                if char in "\r\n" or (not self._escaped and char == self._quote):
                    break
                self._escaped = not self._escaped and char == "\\"
            else:
                return ""
        else:
            end = _END.search(text, partial=True)
            if end is None or end.partial:
                # 仅暂存待确认的边界（例如帧尾的句点），绝不作为普通正文收尾。
                self._pending = text[end.start():] if end else ""
                return ""
            index = end.start()
        self._value = self._escaped = False
        self._quote = None
        self._before = ""
        return text[index:]

    def push(self, chunk: str) -> str:
        if not chunk or (not self._patterns and self._prefix is None):
            return chunk
        text = self._pending + chunk
        self._pending = ""
        out = []
        while text:
            if self._value:
                text = self._consume_value(text, out)
                continue
            prefix = self._prefix.search(text, partial=True) if self._prefix else None
            if prefix is None or prefix.partial:
                cut = prefix.start() if prefix else len(text)
                out.append(self._regular(text[:cut], False))
                self._pending += text[cut:]
                break
            out.append(self._regular(text[:prefix.start()], True))
            out.append(prefix.group())
            self._value = True
            text = text[prefix.end():]
        return "".join(out)

    def finish(self) -> str:
        result = "" if self._value else self._regular(self._pending, True)
        self._pending = ""
        self._before = ""
        self._value = self._escaped = False
        self._quote = None
        return result


def mask_complete(text: str, patterns: list[str], *, context_rules: list[dict] | None = None) -> str:
    """完整文本与流式输入共用密码边界和替换逻辑。"""
    masker = StreamSensitiveMask(patterns, context_rules=context_rules)
    return masker.push(text) + masker.finish()

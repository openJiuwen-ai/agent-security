# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""命令文本归一化原语（NFKC + 不可见 Unicode 剥离）。

零宽字符（U+200B-F）、双向控制符（U+202A-E / U+2066-F）、BOM（U+FEFF）、
软连字符（U+00AD）等不可见码点可以拆散关键词本身（如 ``r\\u200bm``），明文
正则与语法树拆分都看不到。检测前先 NFKC 归一化再剥离不可见码点，让被拆散
的关键词重新可见。作为 contentguard 包内公共原语提供。
"""

from __future__ import annotations

import unicodedata

_INVISIBLE_RANGES = (
    (0x00AD, 0x00AD),  # soft hyphen
    (0x034F, 0x034F),  # combining grapheme joiner
    (0x061C, 0x061C),  # arabic letter mark
    (0x115F, 0x1160),  # hangul fillers
    (0x17B4, 0x17B5),  # khmer vowel inherent
    (0x180B, 0x180E),  # mongolian variation selectors / vowel separator
    (0x200B, 0x200F),  # zero-width / LRM / RLM
    (0x202A, 0x202E),  # bidi overrides
    (0x2060, 0x2065),  # word joiner 等
    (0x2066, 0x206F),  # bidi isolates
    (0x3164, 0x3164),  # hangul filler
    (0xFE00, 0xFE0F),  # variation selectors
    (0xFEFF, 0xFEFF),  # BOM / zero-width no-break space
    (0xFFA0, 0xFFA0),  # halfwidth hangul filler
    (0xFFF9, 0xFFFB),  # interlinear annotation
    (0xE0001, 0xE0001),  # language tag
    (0xE0020, 0xE007F),  # tag characters
    (0xE0100, 0xE01EF),  # variation selectors supplement
)


def _build_invisible_set() -> frozenset[int]:
    """展开区间表为码点集合，避免逐字符线性区间扫描。"""

    codes: set[int] = set()
    for low, high in _INVISIBLE_RANGES:
        codes.update(range(low, high + 1))
    return frozenset(codes)


_INVISIBLE_CODES = _build_invisible_set()


def strip_invisible(text: str) -> str:
    """剥离不可见 Unicode 码点。"""

    if not text:
        return text
    return "".join(ch for ch in text if ord(ch) not in _INVISIBLE_CODES)


def nfkc_normalize(text: str) -> str:
    """NFKC 归一（全角→半角、组合字符合并等）。"""

    if not text:
        return text
    return unicodedata.normalize("NFKC", text)


def normalize_command_text(text: str) -> str:
    """标准归一管线：NFKC → 不可见码点剥离。"""

    return strip_invisible(nfkc_normalize(text))


__all__ = ["nfkc_normalize", "normalize_command_text", "strip_invisible"]

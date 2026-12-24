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
    (0x061C, 0x061C),  # arabic letter mark
    (0x200B, 0x200F),  # zero-width / LRM / RLM
    (0x202A, 0x202E),  # bidi overrides
    (0x2060, 0x2064),  # word joiner 等
    (0x2066, 0x206F),  # bidi isolates
    (0xFEFF, 0xFEFF),  # BOM / zero-width no-break space
)


def _is_invisible(ch: str) -> bool:
    code = ord(ch)
    return any(low <= code <= high for low, high in _INVISIBLE_RANGES)


def strip_invisible(text: str) -> str:
    """剥离不可见 Unicode 码点。"""

    if not text:
        return text
    return "".join(ch for ch in text if not _is_invisible(ch))


def nfkc_normalize(text: str) -> str:
    """NFKC 归一（全角→半角、组合字符合并等）。"""

    if not text:
        return text
    return unicodedata.normalize("NFKC", text)


def normalize_command_text(text: str) -> str:
    """标准归一管线：NFKC → 不可见码点剥离。"""

    return strip_invisible(nfkc_normalize(text))


__all__ = ["nfkc_normalize", "normalize_command_text", "strip_invisible"]

# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""密钥编码变体识别。

密钥被 base64/hex/base32 编码后输出时，调用方的明文正则全部失效。这里
不做任何“猜测解码”：调用方的 pattern 仍是密钥发现的唯一事实来源，先用
:func:`collect_matches` 在文本上收集命中值，再对观察到的密钥值生成
明文 + base64 + base64url + hex + base32 五种形态的 ``re.escape`` 正则，
拼进调用方既有 pattern 列表喂 :class:`~security_mask.stream_mask.StreamSensitiveMask`，
编码形态同样命中脱敏。纯函数、零依赖、零内置规则。
"""

from __future__ import annotations

import base64
import re

# 短串几乎必是噪声（也避免为随机短串生成大量变体），超长串编码后膨胀
# 过大，两者都不生成变体；调用方自己的明文 pattern 不受此限制。
_MIN_SECRET_LEN = 8
_MAX_SECRET_LEN = 256
# 单次生成的正则数量上限，防调用方传入海量命中值时列表无界膨胀。
_MAX_VARIANTS = 1024


def collect_matches(text: str, patterns: list[str]) -> list[str]:
    """用调用方自己的 pattern 在文本中收集命中值（去重、保序）。"""

    if not isinstance(text, str) or not text:
        return []
    secrets: list[str] = []
    seen: set[str] = set()
    for pattern in patterns or []:
        if not isinstance(pattern, str) or not pattern:
            continue
        for match in re.compile(pattern).finditer(text):
            value = match.group(0)
            if value and value not in seen:
                seen.add(value)
                secrets.append(value)
    return secrets


def _encoded_forms(secret: str) -> list[str]:
    """规范形态 + 常见等价形态（大写 hex、无填充 base64/base64url）。

    工具链常输出大写 hex（hexdump 等），JWT 与大量 API 输出去填充的
    base64/base64url；这些等价形态与规范形态同样命中脱敏。
    """

    try:
        raw = secret.encode("utf-8")
    except UnicodeEncodeError:
        # 含不可编码字符（如 surrogateescape 还原出的孤立代理项）的值：只保留
        # 其明文形态，编码形态无法生成，也不影响其他值的变体生成。
        return [secret]
    b64 = base64.b64encode(raw).decode("ascii")
    b64url = base64.urlsafe_b64encode(raw).decode("ascii")
    forms = [
        secret,
        b64,
        b64.rstrip("="),
        b64url,
        b64url.rstrip("="),
        raw.hex(),
        raw.hex().upper(),
        base64.b32encode(raw).decode("ascii"),
    ]
    return [form for form in forms if form]


def build_secret_patterns(secrets: list[str]) -> list[str]:
    """对观察到的密钥值生成各形态的精确匹配正则（含等价形态）。

    长度不在 ``[8, 256]`` 区间的串不生成变体（含明文形态——调用方自己的
    pattern 已覆盖明文命中）；输入数量封顶 1024，防调用方传入海量命中值
    时正则列表无界膨胀；空输入安全返回空列表。
    """

    patterns: list[str] = []
    seen: set[str] = set()
    for secret in secrets or []:
        if len(patterns) >= _MAX_VARIANTS:
            break
        if not isinstance(secret, str):
            continue
        if not _MIN_SECRET_LEN <= len(secret) <= _MAX_SECRET_LEN:
            continue
        for form in _encoded_forms(secret):
            if form not in seen:
                seen.add(form)
                patterns.append(re.escape(form))
                if len(patterns) >= _MAX_VARIANTS:
                    break
    return patterns


__all__ = ["build_secret_patterns", "collect_matches"]

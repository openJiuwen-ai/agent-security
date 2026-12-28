# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""观察到的密钥值的编码变体正则。

collect_matches 用调用方自己的正则在文本里收集命中值——密钥发现的
唯一事实来源仍是调用方规则。build_secret_patterns 对观察到的密钥值
生成明文与 base64（含无填充）、base64url（含无填充）、hex、base32
编码形态的字面正则，拼进调用方既有 pattern 列表喂
StreamSensitiveMask，编码形态同样命中脱敏。

只覆盖连续形态：编码串里夹换行（MIME 76 列）不在覆盖范围；去掉
padding 的 base64/base64url（JWT 等 API 输出形态）已生成专门模式。
编码形态与明文同走 stream_mask 的挂起与部分匹配机制——候选等待上限
64 个字符（已知令牌前缀 4096），超长候选或超时规则可能漏匹配。hex
形态约为明文两倍、base64 约 4/3 倍：明文超过约 32 字符后变体也超过
挂起上限，流式分块若恰好落在变体中间会漏匹配，批式 mask_complete
对整段一次匹配不受此限。含中文行文标点或引号边界的值按引擎的边界
规则处理（见 stream_mask 说明）。
"""

from __future__ import annotations

import base64
import binascii
import logging

import regex

from security_mask.stream_mask import _TIMEOUT

_LOGGER = logging.getLogger(__name__)

# 窗口外的串不生成变体：过短的编码形态容易被普通文本撞上，超长正则
# 没有脱敏价值还拖慢每个 chunk 的扫描。
_MIN_SECRET_LEN = 8
_MAX_SECRET_LEN = 256

# 变体总条数封顶（与社区收敛口径一致）：海量观察值时防正则列表无界
# 膨胀——打码耗时随规则数线性增长，超出按输入序截断并告警。
_MAX_VARIANTS = 1024

# hex/base32 字母表大小写不分语义，scoped 内联组一条正则覆盖两形态。
# base64 大小写敏感，必须精确匹配。
_CASE_FOLD = "(?i:{})"


def collect_matches(text: str, patterns: list[str]) -> list[str]:
    """用调用方的正则收集文本中的命中值，按文本首现顺序去重返回。

    与 stream_mask 共用 regex 引擎与超时约定：调用方规则能用的语法由
    引擎决定（如 ``\\p{L}``），标准库 re 不接受的扩展语法这里同样可用；
    单条规则匹配超时丢弃该条观察结果并计数告警，不阻断其他规则；
    规则编译失败仍按调用方错误直接抛出。

    观察规则应当只匹配值本身：无捕获组时取整段匹配，规则若含
    ``key=`` 等上下文前缀会把上下文一并当作密钥展开成错误变体；此类
    规则请用捕获组（本函数取第一个捕获组的内容与起点）或 lookbehind
    重写。捕获组必须用于取值——用于 alternation 等无需引用的分组
    用途请写成非捕获 ``(?:...)``，否则 ``group(1)`` 会把组内容（如
    ``(sk|rk)-...`` 的前缀 ``sk``）误当作观察值，短于窗口下限时静默
    无变体；**被反向引用的组不能改非捕获**（``([A-Z]{4})\\1`` 去掉
    捕获后编号 1 不存在、编译失败），此类规则请把完整观察值放入第一
    捕获组并同步调整内部引用编号（如 ``(([A-Z]{4})\\2)``），或改用
    独立的取值规则。重叠规则会得到重叠的观察值（各按各自规则展开
    变体），这里不做最长命中收敛——密钥发现的唯一事实来源仍是调用方
    规则。
    """
    found: list[tuple[int, int, str]] = []
    timed_out = 0
    for order, pattern in enumerate(patterns):
        hits: list[tuple[int, str]] = []
        try:
            for match in regex.compile(pattern).finditer(text, timeout=_TIMEOUT):
                group_index = 1 if match.groups() else 0
                value = match.group(group_index)
                if value:
                    hits.append((match.start(group_index), value))
        except TimeoutError:
            timed_out += 1
            continue
        for start, value in hits:
            found.append((start, order, value))
    found.sort(key=lambda item: (item[0], item[1]))
    result: list[str] = []
    seen: set[str] = set()
    for _, _, value in found:
        if value not in seen:
            seen.add(value)
            result.append(value)
    if timed_out:
        _LOGGER.warning("%d 条规则匹配超时（单条上限 %s 秒），已丢弃其观察结果", timed_out, _TIMEOUT)
    return result


def build_secret_patterns(secrets: list[str]) -> list[str]:
    """为观察到的密钥值生成明文与各编码形态的字面正则。"""
    patterns: list[str] = []
    seen_secrets: set[str] = set()
    seen_patterns: set[str] = set()
    truncated = False
    unencodable = 0
    for secret in secrets:
        if len(patterns) >= _MAX_VARIANTS:
            truncated = True
            break
        if not _MIN_SECRET_LEN <= len(secret) <= _MAX_SECRET_LEN:
            continue
        if secret in seen_secrets:
            continue
        seen_secrets.add(secret)
        try:
            raw = secret.encode("utf-8")
        except UnicodeEncodeError:
            unencodable += 1
            continue
        hexed = binascii.hexlify(raw).decode("ascii")
        b32 = base64.b32encode(raw).decode("ascii")
        b64 = base64.b64encode(raw).decode("ascii")
        b64url = base64.urlsafe_b64encode(raw).decode("ascii")
        candidates = [
            regex.escape(secret),
            regex.escape(b64),
            regex.escape(b64.rstrip("=")),  # 无填充形态（JWT 等 API 输出）
            regex.escape(b64url),
            regex.escape(b64url.rstrip("=")),
            _CASE_FOLD.format(regex.escape(hexed)),
            _CASE_FOLD.format(regex.escape(b32)),
        ]
        for candidate in candidates:
            if len(patterns) >= _MAX_VARIANTS:
                truncated = True
                break
            if candidate not in seen_patterns:  # b64 与 b64url 同串等场景去重
                seen_patterns.add(candidate)
                patterns.append(candidate)
    if truncated:
        _LOGGER.warning(
            "变体数量已达上限 %d，超出部分未生成（调用方应收敛观察表规模）",
            _MAX_VARIANTS,
        )
    if unencodable:
        # 告警只记数量，不落任何观察值内容——观察值本身就是敏感原文，进日志
        # 等于库自己制造一条留存原文的泄露通道。
        _LOGGER.warning(
            "%d 个观察值含无法按 UTF-8 编码的字符（如 surrogateescape 产物），已跳过其变体生成",
            unencodable,
        )
    return patterns

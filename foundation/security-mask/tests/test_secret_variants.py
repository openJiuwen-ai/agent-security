# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""secret_variants：观察-登记-展开-打码闭环测试。

全部密钥值运行时现算（仓库纪律：测试夹具严禁真实密钥形态），
测试不持有任何常量密钥字面量。
"""

import base64
import binascii
import logging
import secrets as _random

from security_mask import (
    StreamSensitiveMask,
    build_secret_patterns,
    collect_matches,
    mask_complete,
)

# 运行时生成假密钥（sk- + 16 个十六进制字符），非真实凭证
_SECRET = "sk-" + _random.token_hex(8)
_CALLER_PATTERNS = [r"sk-[A-Za-z0-9]{16,}"]


def _b64(value: str) -> str:
    return base64.b64encode(value.encode("utf-8")).decode("ascii")


def _secret_with_mixed_case_b64() -> str:
    """生成 base64 形态同时含大小写字母的假密钥（供大小写敏感用例）。"""
    while True:
        s = "sk-" + _random.token_hex(8)
        b = base64.b64encode(s.encode("utf-8")).decode("ascii")
        if any(c.islower() for c in b) and any(c.isupper() for c in b):
            return s


def _secret_with_plain_b64_alphabet() -> str:
    """生成 base64 形态不含 +/ 的假密钥（此时 b64 与 b64url 同串，供去重用例）。"""
    while True:
        s = "sk-" + _random.token_hex(8)
        b = base64.b64encode(s.encode("utf-8")).decode("ascii")
        if "+" not in b and "/" not in b:
            return s


def test_collect_matches_dedup_and_order() -> None:
    other = "sk-" + _random.token_hex(8)
    text = f"a={_SECRET} b={_SECRET} c={other}"
    hits = collect_matches(text, _CALLER_PATTERNS)
    assert hits[0] == _SECRET
    assert len(hits) == 2  # 同值去重、保持首现顺序
    assert collect_matches("", _CALLER_PATTERNS) == []
    assert collect_matches("没有命中", _CALLER_PATTERNS) == []
    assert collect_matches(text, []) == []


def test_closed_loop_masks_plaintext_and_base64() -> None:
    """闭环：观察 → 展开 → 拼回列表 → 明文与 base64 同段双双打码。"""
    text = f"key 是 {_SECRET}，备份一份：{_b64(_SECRET)}"
    patterns = _CALLER_PATTERNS + build_secret_patterns(collect_matches(text, _CALLER_PATTERNS))
    masked = mask_complete(text, patterns)
    assert _SECRET not in masked
    assert _b64(_SECRET) not in masked
    assert "＊＊＊＊" in masked


def test_all_five_forms_masked() -> None:
    raw = _SECRET.encode("utf-8")
    forms = {
        "明文": _SECRET,
        "base64": base64.b64encode(raw).decode("ascii"),
        "base64url": base64.urlsafe_b64encode(raw).decode("ascii"),
        "hex小写": binascii.hexlify(raw).decode("ascii"),
        "hex大写": binascii.hexlify(raw).decode("ascii").upper(),
        "base32大写": base64.b32encode(raw).decode("ascii"),
        "base32小写": base64.b32encode(raw).decode("ascii").lower(),
    }
    patterns = build_secret_patterns([_SECRET])
    for name, form in forms.items():
        masked = mask_complete(f"形态{name}：{form}。", patterns)
        assert form not in masked, f"{name} 形态未打码: {masked}"


def test_base64_case_sensitive() -> None:
    secret = _secret_with_mixed_case_b64()
    b64 = base64.b64encode(secret.encode("utf-8")).decode("ascii")
    patterns = build_secret_patterns([secret])
    assert "＊＊＊＊" in mask_complete(f"v={b64}。", patterns)
    # 整串转小写后是"别的值的合法 base64"，必须不命中（误报红线）
    assert mask_complete(f"v={b64.lower()}。", patterns) == f"v={b64.lower()}。"


def test_length_window_boundaries() -> None:
    assert build_secret_patterns(["a" * 7]) == []
    assert len(build_secret_patterns(["a" * 8])) >= 1
    assert len(build_secret_patterns(["a" * 256])) >= 1
    assert build_secret_patterns(["a" * 257]) == []
    assert build_secret_patterns([]) == []


def test_dedupe_and_duplicate_secrets() -> None:
    secret = _secret_with_plain_b64_alphabet()
    patterns = build_secret_patterns([secret, secret])  # 重复密钥只出一组
    assert patterns == build_secret_patterns([secret])
    # b64 与 b64url 同串时去重：明文 + b64(=b64url) + b64无填充 + hex + base32 = 5 条
    assert len(patterns) == 5


def test_regex_metacharacters_escaped() -> None:
    """密钥含正则元字符时五形态精确命中（re.escape 完备性，批式入口验证）。"""
    secret = "p@$$" + _random.token_hex(4) + "!/#.+"  # 运行时构造，含 @ $ ! / # . +
    raw = secret.encode("utf-8")
    forms = [
        secret,
        base64.b64encode(raw).decode("ascii"),
        base64.urlsafe_b64encode(raw).decode("ascii"),
        binascii.hexlify(raw).decode("ascii"),
        base64.b32encode(raw).decode("ascii"),
    ]
    patterns = build_secret_patterns([secret])
    for form in forms:
        masked = mask_complete(f"v={form}。", patterns)
        assert form not in masked, f"元字符密钥形态未打码: {masked}"


def test_streaming_encoded_split_across_pushes() -> None:
    """编码串跨 push 且中间无分隔符：挂起收拢，finish 后打码。"""
    b64 = _b64(_SECRET)
    masker = StreamSensitiveMask(_CALLER_PATTERNS + build_secret_patterns([_SECRET]))
    assert masker.push("备份：" + b64[:10]) == "备份："
    out = masker.push(b64[10:] + "，请收好")
    assert "＊＊＊＊" in out
    assert b64 not in out


def test_streaming_encoded_with_trailing_delimiter() -> None:
    """编码串后紧跟分隔符：当段即出打码结果。"""
    b64 = _b64(_SECRET)
    masker = StreamSensitiveMask(_CALLER_PATTERNS + build_secret_patterns([_SECRET]))
    out = masker.push("备份：" + b64 + "。")
    assert "＊＊＊＊" in out


def test_no_builtin_rules_and_switch_off() -> None:
    """零内置规则：空观察表恒空；空 pattern 列表下行为逐字节不变。"""
    assert build_secret_patterns([]) == []
    assert mask_complete("备份一份：c2stYWJjZGVmMTIzNDU2", _CALLER_PATTERNS + build_secret_patterns([])) == (
        "备份一份：c2stYWJjZGVmMTIzNDU2"
    )


def test_batch_plaintext_with_delimiter_masks_at_text_end() -> None:
    """含分隔符的明文在文本末尾也必须被打码（批式入口对全文一次匹配）。"""
    secret = "fake " + _random.token_hex(4) + "key"
    patterns = build_secret_patterns([secret])
    masked = mask_complete(secret, patterns)
    assert secret not in masked, f"文本末尾的含分隔符明文漏出: {masked}"
    assert "＊＊＊＊" in masked


def test_unencodable_observed_value_skipped_not_fatal() -> None:
    """不可 UTF-8 编码的观察值（surrogateescape 产物）跳过，不中断整批生成。"""
    text = b"sk_fake_key sk_fake_\xff".decode("utf-8", "surrogateescape")
    hits = collect_matches(text, [r"sk_fake_\S+"])
    assert len(hits) == 2
    patterns = build_secret_patterns(hits)
    assert len(patterns) >= 4  # 第一个正常值的变体仍在


def test_unencodable_warning_has_no_observed_value(caplog) -> None:
    """跳过告警只记数量，不得把观察值（敏感原文）的任何可读片段写进日志。"""
    text = b"sk_fake_key sk_fake_\xff".decode("utf-8", "surrogateescape")
    hits = collect_matches(text, [r"sk_fake_\S+"])
    with caplog.at_level(logging.WARNING, logger="security_mask.secret_variants"):
        patterns = build_secret_patterns(hits)
    assert len(patterns) >= 4  # 正常观察值仍生成变体
    assert "sk_fake" not in caplog.text


def test_collect_matches_orders_by_text_first_occurrence() -> None:
    """多规则时按文本首现顺序返回，不按规则传入顺序。"""
    hits = collect_matches("bb_fake1 aa_fake2", [r"aa_fake2", r"bb_fake1"])
    assert hits == ["bb_fake1", "aa_fake2"]


def test_variant_count_capped() -> None:
    """变体总条数封顶 1024（与社区收敛口径一致），超出按输入序截断。"""
    values = ["sk-" + _random.token_hex(8) for _ in range(300)]
    assert len(build_secret_patterns(values)) == 1024


def test_unpadded_base64_forms_masked() -> None:
    """无填充 base64/base64url（JWT 等 API 输出形态）同样命中。"""
    raw = _SECRET.encode("utf-8")
    patterns = build_secret_patterns([_SECRET])
    for form in (
        base64.b64encode(raw).decode("ascii").rstrip("="),
        base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="),
    ):
        masked = mask_complete(f"形态：{form}。", patterns)
        assert form not in masked, f"无填充形态未打码: {masked}"


def test_collect_matches_uses_engine_regex_syntax() -> None:
    """collect_matches 与引擎共用 regex 引擎：扩展语法规则可用（标准库 re 会编译报错）。"""
    assert collect_matches("abcdefghij", [r"\p{L}{8,}"]) == ["abcdefghij"]


def test_collect_matches_timeout_isolated_per_rule(caplog) -> None:
    """单条规则匹配超时：丢弃该条观察结果并告警，其他规则照常返回。"""
    text = "aa_fake1 " + "a" * 40 + "b bb_fake2"
    with caplog.at_level(logging.WARNING, logger="security_mask.secret_variants"):
        hits = collect_matches(text, [r"aa_fake1", r"(a|aa)+$", r"bb_fake2"])
    assert hits == ["aa_fake1", "bb_fake2"]  # 病态规则超时被丢弃，其余两条照常
    assert "1 条规则匹配超时" in caplog.text


def test_batch_masks_long_variant_beyond_pending_limit() -> None:
    """超过挂起上限的长编码形态（hex≈明文2倍）：批式整段一次匹配仍打码。"""
    hexed = binascii.hexlify(("a" * 40).encode()).decode()  # 80 字符 > 挂起上限 64
    masked = mask_complete(f"值是{hexed}。", [hexed])
    assert hexed not in masked
    assert "＊＊＊＊" in masked


def test_streaming_long_variant_masked_when_not_split() -> None:
    """长编码形态未被分块切开时照常打码；跨块漏匹配是引擎已声明的限制。"""
    hexed = binascii.hexlify(("a" * 40).encode()).decode()
    masker = StreamSensitiveMask([hexed])
    out = masker.push(f"值是{hexed}。")
    assert hexed not in out
    assert "＊＊＊＊" in out


def test_collect_matches_captures_group_when_present() -> None:
    """规则含捕获组时取第一个捕获组：上下文规则只收值本身，不展开错误变体。"""
    hits = collect_matches("token: sk-fake1234 end", [r"token[:=]\s*(sk-[a-z0-9]+)"])
    assert hits == ["sk-fake1234"]


def test_collect_matches_groupless_rule_keeps_whole_match() -> None:
    """无捕获组保持整段匹配（向后兼容）；观察规则应只匹配值本身（README 已注明）。"""
    hits = collect_matches("token: sk-fake1234", [r"sk-[a-z0-9]+"])
    assert hits == ["sk-fake1234"]


def test_collect_matches_overlapping_rules_return_overlapping_values() -> None:
    """重叠规则得到重叠观察值，不按最长命中收敛（事实来源是调用方规则）。"""
    hits = collect_matches("xxaaa", [r"a{1,2}", r"a+"])
    assert hits == ["aa", "aaa", "a"]


def test_collect_matches_non_capturing_group_keeps_whole_match() -> None:
    """alternation 等分组用途写成非捕获 (?:...)：无捕获组语义回归整段匹配。"""
    hits = collect_matches("rk-abcdefgh123456", [r"(?:sk|rk)-[a-z0-9]+"])
    assert hits == ["rk-abcdefgh123456"]


def test_collect_matches_capturing_alternation_group_is_documented_trap() -> None:
    """取值用途约束的已知边界：捕获式 alternation 组取到组内容（docstring/README 已注明）。"""
    hits = collect_matches("rk-abcdefgh123456", [r"(sk|rk)-[a-z0-9]+"])
    assert hits == ["rk"]


def test_collect_matches_orders_by_value_start_not_whole_match() -> None:
    """捕获组取值按组内起点排序：上下文捕获与普通规则交错时仍按值首现序。"""
    hits = collect_matches(
        "row firstAAA secondBB", [r"row \w+ (secondBB)", r"firstAAA"]
    )
    assert hits == ["firstAAA", "secondBB"]


def test_collect_matches_backreference_group_with_value_wrapping() -> None:
    """反向引用组保留捕获：完整值包进第一捕获组并同步内部引用编号（文档建议写法）。"""
    hits = collect_matches("CODE_ABCDABCD_END", [r"(([A-Z]{4})\2)"])
    assert hits == ["ABCDABCD"]

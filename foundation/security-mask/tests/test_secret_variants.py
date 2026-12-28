# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

import base64

from security_mask.secret_variants import build_secret_patterns, collect_matches
from security_mask.stream_mask import mask_complete

_KEY = r"(?:sk|rk|pk|ak)-[A-Za-z0-9]{8,}"


def test_collect_matches_returns_deduped_values_in_order() -> None:
    text = "密钥 sk-abcdef999 与 sk-abcdef999、rk-ghij12345 同现"
    assert collect_matches(text, [_KEY]) == ["sk-abcdef999", "rk-ghij12345"]


def test_collect_matches_empty_inputs_return_empty() -> None:
    assert collect_matches("", [_KEY]) == []
    assert collect_matches("sk-abcdef999", []) == []
    assert collect_matches("sk-abcdef999", [""]) == []


def test_plaintext_and_base64_both_masked() -> None:
    secret = "sk-abcdef999"
    encoded = base64.b64encode(secret.encode("utf-8")).decode("ascii")
    text = f"明文 {secret} 与编码 {encoded} 同现"
    patterns = [_KEY]
    variants = build_secret_patterns(collect_matches(text, patterns))
    masked = mask_complete(text, patterns + variants)
    assert secret not in masked
    assert encoded not in masked


def test_all_encoded_forms_masked() -> None:
    secret = "sk-abcdefgh1234"
    raw = secret.encode("utf-8")
    b64 = base64.b64encode(raw).decode("ascii")
    b64url = base64.urlsafe_b64encode(raw).decode("ascii")
    forms = [
        secret,
        b64,
        b64.rstrip("="),  # JWT / API 常见的无填充形态
        b64url,
        b64url.rstrip("="),
        raw.hex(),
        raw.hex().upper(),  # hexdump 等工具链的大写 hex 形态
        base64.b32encode(raw).decode("ascii"),
    ]
    text = " ".join(forms)
    variants = build_secret_patterns([secret])
    masked = mask_complete(text, [_KEY] + variants)
    for form in forms:
        assert form not in masked


def test_length_bounds_generate_no_variants() -> None:
    assert build_secret_patterns(["sk-abc"]) == []  # len < 8
    assert build_secret_patterns(["x" * 257]) == []  # len > 256
    assert build_secret_patterns([]) == []
    # 闭区间端点：len == 8 与 len == 256 均生成变体。
    assert build_secret_patterns(["x" * 8])
    assert build_secret_patterns(["x" * 256])


def test_variant_count_capped() -> None:
    secrets = ["sk-" + "a" * 8 + str(i) for i in range(2000)]
    assert len(build_secret_patterns(secrets)) == 1024


def test_non_string_and_duplicate_entries() -> None:
    once = build_secret_patterns(["sk-abcdef999"])
    twice = build_secret_patterns(["sk-abcdef999", "sk-abcdef999", None, 123])
    assert twice == once
    assert once  # 有效串仍生成变体


def test_unencodable_value_keeps_other_variants() -> None:
    good_a = "sk-fake-aaaaaaaa"
    good_b = "sk-fake-bbbbbbbb"
    bad = b"sk_fake_\xff".decode("utf-8", "surrogateescape")
    variants = build_secret_patterns([good_a, bad, good_b])
    b64_a = base64.b64encode(good_a.encode("utf-8")).decode("ascii")
    b64_b = base64.b64encode(good_b.encode("utf-8")).decode("ascii")
    masked = mask_complete(f"{good_a} {b64_a} {bad} {good_b} {b64_b}", [_KEY] + variants)
    assert good_a not in masked
    assert good_b not in masked
    assert b64_a not in masked
    assert b64_b not in masked
    # 不可编码值只保留明文形态，不影响其他值的变体生成。
    assert bad in variants


def test_switch_off_is_empty_pattern_list() -> None:
    assert mask_complete("sk-abcdef999", []) == "sk-abcdef999"

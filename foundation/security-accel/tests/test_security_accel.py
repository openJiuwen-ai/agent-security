# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Differential parity & edge-case tests for security_accel native vs fallback kernels."""

from __future__ import annotations

import random
from dataclasses import dataclass
from enum import IntEnum

import pytest
import security_accel
from security_accel import _fallback as fb
from security_accel.regex_prefilter import extract_required_literals


def test_native_extension_loaded() -> None:
    assert security_accel.NATIVE_AVAILABLE is True


@pytest.mark.parametrize(
    "text",
    [
        "",
        "sk-abc123._-+/=@%",
        "hello world",
        "token=sk-abc123",
        "中文token=abc",
        "abc\ndef",
        "a:b/c",
        "🚀emoji_prefix_sk-123",
        "trailing_space ",
        " leading_space",
    ],
)
def test_last_delimiter_parity(text: str) -> None:
    assert security_accel.last_delimiter(text) == fb.last_delimiter(text)


def test_resolve_and_mask_parity_and_fuzz() -> None:
    cases = [
        ("hello", []),
        ("abcd", [(0, 4)]),
        ("abcde", [(0, 5)]),
        ("abcdefghij", [(0, 10)]),
        ("abcdefghijk", [(0, 11)]),
        ("token=sk-abcdefghijklmnop end", [(6, 25), (6, 15), (10, 25)]),
        ("中文前缀sk-1234567890abcdef中文后缀", [(4, 23)]),
        ("🚀sk-1234567890abcdef🔥", [(1, 20)]),
    ]
    for text, spans in cases:
        assert security_accel.resolve_and_mask(text, spans) == fb.resolve_and_mask(text, spans)

    # Stress > 32 spans (triggers O(M log M) std::set path) with random overlapping intervals
    rng = random.Random(42)
    long_text = "".join(rng.choices("abcdefghijklmnopqrstuvwxyz0123456789 -_", k=800))
    spans = []
    for _ in range(150):
        s = rng.randint(0, len(long_text) - 2)
        e = min(len(long_text), s + rng.randint(1, 40))
        spans.append((s, e))
    assert security_accel.resolve_and_mask(long_text, spans) == fb.resolve_and_mask(long_text, spans)


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "/",
        "//",
        "///",
        "/a/b/c",
        "/a//b///c/",
        "C:\\Users\\dev\\file.txt",
        "C:\\Users\\\\dev\\",
        "//server/share//dir/file/",
        "\\\\server\\share\\file",
        "/中文/路径//测试/",
    ],
)
def test_normalize_path_parity(raw: str) -> None:
    assert security_accel.normalize_path(raw) == fb.normalize_path(raw)


def test_glob_match_and_parents_parity() -> None:
    patterns = [
        "**/.env",
        "**/.env*",
        "**/.ssh/**",
        "**/.ssh/*",
        "**/*id_rsa*",
        "/etc/sudoers.d/**",
        "C:/Windows/System32/**",
        "/workspace/project/*.py",
        "/workspace/project/src/?/a.py",
        "*/dev/null",
        "**/secret/*.pem",
    ]
    paths = [
        "/workspace/project/.env",
        "/workspace/project/.env.local",
        "/home/user/.ssh/id_rsa",
        "/home/user/.ssh/sub/key",
        "/etc/sudoers.d/admin",
        "/etc/sudoers.d",
        "C:/Windows/System32/cmd.exe",
        "c:/windows/system32/drivers/etc/hosts",
        "/workspace/project/app.py",
        "/workspace/project/src/x/a.py",
        "/workspace/project/src/xy/a.py",
        "/dev/null",
        "/tmp/dev/null",
        "/a/b/secret/cert.pem",
        "relative/path/.env",
    ]
    for pat in patterns:
        for ic in (False, True):
            for qw in (True, False):
                cg_nat = security_accel.CompiledGlob(pat, ic, qw)
                cg_fb = fb.CompiledGlob(pat, ic, qw)
                for p in paths:
                    assert security_accel.glob_match(pat, p, ic, qw) == fb.glob_match(pat, p, ic, qw), (pat, p, ic, qw)
                    assert cg_nat.match(p) == cg_fb.match(p), (pat, p, ic, qw)
                    if qw:
                        assert cg_nat.match_with_parents(p) == cg_fb.match_with_parents(p), (pat, p, ic)


def test_aho_corasick_parity() -> None:
    pats = [
        ("sk-", 1),
        ("ghp_", 2),
        ("subprocess.Popen", 3),
        ("eval(", 4),
        ("PRIVATE KEY", 5),
        ("sub", 6),
        ("process", 7),
        ("@", 8),
    ]
    texts = [
        "",
        "no matches here at all",
        "calling SUBPROCESS.POPEN and Eval(x)",
        "sk-123456 and user@example.com with ghp_token",
        "-----BEGIN RSA PRIVATE KEY-----",
    ]
    for ic in (False, True):
        ac_nat = security_accel.AhoCorasickMatcher(pats, ignore_case=ic)
        ac_fb = fb.AhoCorasickMatcher(pats, ignore_case=ic)
        for t in texts:
            assert sorted(ac_nat.match_ids(t)) == sorted(ac_fb.match_ids(t))
            assert ac_nat.has_any(t) == ac_fb.has_any(t)


def _ipv4(*octets: int) -> str:
    return ".".join(str(octet) for octet in octets)


def _ipv6(*parts: str) -> str:
    return ":".join(parts)


def test_cidr_table_parity() -> None:
    cidrs = [
        f"{_ipv4(10, 0, 0, 0)}/8",
        f"{_ipv4(172, 16, 0, 0)}/12",
        f"{_ipv4(192, 168, 0, 0)}/16",
        f"{_ipv4(192, 168, 1, 0)}/24",
        f"{_ipv4(127, 0, 0, 1)}/32",
        f"{_ipv4(169, 254, 0, 0)}/16",
        f"{_ipv6('', '', '1')}/128",
        f"{_ipv6('fc00', '', '')}/7",
        f"{_ipv6('2001', 'db8', '', '')}/32",
        "invalid-cidr",
    ]
    t_nat = security_accel.CompiledCidrTable(cidrs)
    t_fb = fb.CompiledCidrTable(cidrs)
    ips = [
        _ipv4(10, 0, 0, 1),
        _ipv4(10, 255, 255, 255),
        _ipv4(11, 0, 0, 1),
        _ipv4(172, 15, 255, 255),
        _ipv4(172, 16, 0, 1),
        _ipv4(172, 31, 255, 255),
        _ipv4(172, 32, 0, 1),
        _ipv4(192, 168, 1, 5),
        _ipv4(127, 0, 0, 1),
        _ipv4(127, 0, 0, 2),
        _ipv4(169, 254, 169, 254),
        _ipv4(8, 8, 8, 8),
        _ipv6("", "", "1"),
        _ipv6("", "", "2"),
        _ipv6("fd12", "3456", "", "1"),
        _ipv6("2001", "db8", "", "dead", "beef"),
        _ipv6("2001", "db9", "", "1"),
        "not-an-ip",
        f"0{_ipv4(1, 2, 3, 4)}",
        "",
    ]
    for ip in ips:
        assert t_nat.contains(ip) == t_fb.contains(ip), ip


def test_line_index_parity() -> None:
    text = "line1\nline2\n\nline4\n中文行5\nlast"
    idx_nat = security_accel.LineIndex(text)
    idx_fb = fb.LineIndex(text)
    for off in range(len(text) + 1):
        expected = text[:off].count("\n") + 1
        assert idx_nat.line_at(off) == expected
        assert idx_fb.line_at(off) == expected


def test_vrec_codec_parity() -> None:
    class DummyType(IntEnum):
        INVALID = 0
        STRING = 1
        BYTES = 2

    @dataclass
    class DummyField:
        name: str
        type: DummyType
        encrypted: bool
        data: bytes

    class DummyError(Exception):
        pass

    type_map = tuple(
        DummyType(i) if i in (0, 1, 2) else DummyType.INVALID for i in range(256)
    )
    fields = [
        DummyField("alpha", DummyType.STRING, True, b"secret-bytes"),
        DummyField("中文名", DummyType.BYTES, False, b"\x00\x01\xff"),
        DummyField("empty", DummyType.STRING, False, b""),
    ]
    enc_nat = security_accel.vrec_encode(fields, DummyError)
    enc_fb = fb.vrec_encode(fields, DummyError)
    assert enc_nat == enc_fb

    dec_nat = security_accel.vrec_decode(enc_nat, type_map, DummyType.INVALID, DummyField, DummyError)
    dec_fb = fb.vrec_decode(enc_fb, type_map, DummyType.INVALID, DummyField, DummyError)
    assert dec_nat == fields == dec_fb

    with pytest.raises(DummyError, match="bad magic"):
        security_accel.vrec_decode(b"XXXX\x01\x00\x00", type_map, DummyType.INVALID, DummyField, DummyError)
    with pytest.raises(DummyError, match="shorter than the header"):
        security_accel.vrec_decode(b"VR", type_map, DummyType.INVALID, DummyField, DummyError)
    with pytest.raises(DummyError, match="truncated"):
        security_accel.vrec_decode(enc_nat[:-3], type_map, DummyType.INVALID, DummyField, DummyError)


def test_regex_prefilter_soundness() -> None:
    patterns = [
        (r"sk-[A-Za-z0-9]{16,}", 0, ["sk-"]),
        (r"(?i)(?:subprocess\.Popen|os\.system)\s*\(", 0, ["subprocess.Popen", "os.system"]),
        (r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----", 0, ["PRIVATE KEY-----"]),
        (r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", 0, ["@"]),
        (r"\d{13,19}", 0, None),
        (r"foo|bar.*", 0, ["foo", "bar"]),
        (r"foo|.+", 0, None),
    ]
    for pat, flags, expected in patterns:
        lits, _ic = extract_required_literals(pat, flags)
        assert lits == expected, (pat, lits)


def test_compiled_glob_set_parity() -> None:
    pats = ["**/.env", "**/.env*", "**/.ssh/**", "/etc/sudoers.d/**", "**/id_rsa"]
    paths = [
        "/workspace/.env",
        "/workspace/.env.local",
        "/home/u/.ssh/id_rsa",
        "/etc/sudoers.d",
        "/etc/sudoers.d/wheel",
        "/workspace/src/main.py",
    ]
    for ic in (False, True):
        gs_nat = security_accel.CompiledGlobSet(pats, ic, True)
        gs_fb = fb.CompiledGlobSet(pats, ic, True)
        for p in paths:
            assert gs_nat.match_any(p) == gs_fb.match_any(p), (p, ic)
            assert gs_nat.match_all_parents(p) == gs_fb.match_all_parents(p), (p, ic)


@pytest.mark.skipif(security_accel.SM4GCM is None, reason="native extension not built")
def test_native_sm4_gcm_openssl_byte_parity() -> None:
    import os

    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    assert security_accel.SM4GCM is not None
    cipher_secret = os.urandom(16)
    sm4 = security_accel.SM4GCM(cipher_secret)

    for length in (0, 1, 7, 15, 16, 17, 31, 32, 33, 156, 1024):
        nonce = os.urandom(12)
        pt = os.urandom(length)
        native_ct = sm4.encrypt(nonce, pt)

        enc = Cipher(algorithms.SM4(cipher_secret), modes.GCM(nonce)).encryptor()
        ossl_ct = enc.update(pt) + enc.finalize() + enc.tag
        assert native_ct == ossl_ct, f"SM4-GCM ciphertext/tag mismatch at len={length}"

        assert sm4.decrypt(nonce, ossl_ct) == pt
        # Tamper 1 bit in tag -> must fail auth and return None
        tampered = bytearray(ossl_ct)
        tampered[-1] ^= 0x01
        assert sm4.decrypt(nonce, bytes(tampered)) is None
        if length > 0:
            tampered_body = bytearray(ossl_ct)
            tampered_body[0] ^= 0x80
            assert sm4.decrypt(nonce, bytes(tampered_body)) is None


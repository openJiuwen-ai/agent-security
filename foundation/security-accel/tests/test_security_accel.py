# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Differential parity & edge-case tests for security_accel native vs fallback kernels."""

from __future__ import annotations

import random
import re
from dataclasses import dataclass
from enum import IntEnum

import pytest
import security_accel
from security_accel import _fallback as fb
from security_accel.regex_prefilter import (
    extract_ascii_prefilter,
    extract_required_literals,
    pattern_requires_non_ascii,
)


@pytest.mark.skipif(not security_accel.NATIVE_AVAILABLE, reason="native extension not built")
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
        ("abcdefghijkl", [(0, 6), (2, 8), (4, 10), (6, 12)]),
        ("abcdefghijkl", [(0, 6), (3, 12)]),
        ("abcdefgh", [(0, 4), (4, 8)]),
        ("中文前缀sk-1234567890abcdef中文后缀", [(4, 23)]),
        ("🚀sk-1234567890abcdef🔥", [(1, 20)]),
        ("🔒🔑🛡🔐", [(0, 4)]),
        ("abc🔒🔑🛡🔐defg", [(0, 11)]),
    ]
    for text, spans in cases:
        got = security_accel.resolve_and_mask(text, spans)
        want = fb.resolve_and_mask(text, spans)
        assert got == want
        assert hash(got) == hash(want)
    assert security_accel.resolve_and_mask("abcdefghijkl", [(0, 6), (2, 8), (4, 10), (6, 12)]) == (
        "abc＊＊＊＊ijkl"
    )
    assert security_accel.resolve_and_mask("abcdefgh", [(0, 4), (4, 8)]) == "＊＊＊＊＊＊＊＊"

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
    ("raw", "expected"),
    [
        ("", ""),
        ("/", "/"),
        ("//", "/"),
        ("///", "/"),
        ("\\", "/"),
        ("\\\\", "/"),
        ("\\/", "/"),
        ("///a//b/", "/a/b"),
        ("/a/b/c", "/a/b/c"),
        ("/a//b///c/", "/a/b/c"),
        ("C:\\Users\\dev\\file.txt", "C:/Users/dev/file.txt"),
        ("C:\\Users\\\\dev\\", "C:/Users/dev"),
        ("//server/share//dir/file/", "//server/share/dir/file"),
        ("\\\\server\\share\\file", "//server/share/file"),
        ("/中文/路径//测试/", "/中文/路径/测试"),
    ],
)
def test_normalize_path_parity(raw: str, expected: str) -> None:
    nat = security_accel.normalize_path(raw)
    fallback_res = fb.normalize_path(raw)
    assert nat == expected
    assert fallback_res == expected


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
        (r"(?i)(?:subprocess\.Popen|os\.system)\s*\(", 0, ["ubproce", "tem"]),
        (r"(?ai)(?:subprocess\.Popen|os\.system)\s*\(", 0, ["subprocess.Popen", "os.system"]),
        (r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----", 0, ["PRIVATE KEY-----"]),
        (r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", 0, ["@"]),
        (r"\d{13,19}", 0, None),
        (r"foo|bar.*", 0, ["foo", "bar"]),
        (r"foo|.+", 0, None),
    ]
    for pat, flags, expected in patterns:
        lits, _ic = extract_required_literals(pat, flags)
        assert lits == expected, (pat, lits)


def test_aho_corasick_unicode_ignore_case_parity() -> None:
    pats = [
        ("CAFÉ", 1),
        ("über", 2),
        ("Straße", 3),
        ("ПРИВЕТ", 4),
        ("ΑΛΦΑ", 5),
        ("kelvin", 6),
        ("\u212aelvin", 7),
        ("İndex", 8),
        ("中文Token", 9),
    ]
    texts = [
        "",
        "plain ascii text with KELVIN and token",
        "visiting café and ÜBER strasse",
        "berlin straße and STRASSE",
        "привет мир and αλφα",
        "temperature \u212aelvin measurement",
        "turkish i\u0307ndex and İNDEX",
        "中文token_123",
    ]
    for ic in (False, True):
        ac_nat = security_accel.AhoCorasickMatcher(pats, ignore_case=ic)
        ac_fb = fb.AhoCorasickMatcher(pats, ignore_case=ic)
        for text in texts:
            assert sorted(ac_nat.match_ids(text)) == sorted(ac_fb.match_ids(text)), (text, ic)
            assert ac_nat.has_any(text) == ac_fb.has_any(text), (text, ic)


def test_glob_unicode_ignore_case_parity() -> None:
    patterns = [
        "**/CAFÉ/**",
        "**/café/*.txt",
        "**/Straße/**",
        "**/STRASSE/*",
        "**/ПРИВЕТ/*.py",
        "**/ÜBER_?.md",
        "**/kelvin/*",
        "**/s*",
        "**/i*",
        "**/σ*",
    ]
    paths = [
        "/docs/café/menu.txt",
        "/docs/CAFÉ/sub/item.md",
        "/eu/straße/map.json",
        "/eu/STRASSE/map.json",
        "/ru/привет/app.py",
        "/de/über_é.md",
        "/lab/\u212aelvin/data.csv",
        "/dir/\u017fecret.key",
        "/dir/\u0130ndex.py",
        "/dir/\u0131tem.py",
        "/gr/\u03c2igma.txt",
        "/ascii/only/file.txt",
    ]
    for ic in (False, True):
        gs_nat = security_accel.CompiledGlobSet(patterns, ic, True)
        gs_fb = fb.CompiledGlobSet(patterns, ic, True)
        for path in paths:
            assert gs_nat.match_any(path) == gs_fb.match_any(path), (path, ic)
            assert gs_nat.match_all_parents(path) == gs_fb.match_all_parents(path), (path, ic)
        for pat in patterns:
            cg_nat = security_accel.CompiledGlob(pat, ic, True)
            cg_fb = fb.CompiledGlob(pat, ic, True)
            for path in paths:
                assert security_accel.glob_match(pat, path, ic, True) == fb.glob_match(
                    pat, path, ic, True
                ), (pat, path, ic)
                assert cg_nat.match(path) == cg_fb.match(path), (pat, path, ic)
                assert cg_nat.match_with_parents(path) == cg_fb.match_with_parents(path), (
                    pat,
                    path,
                    ic,
                )


def test_regex_prefilter_unicode_ignore_case_differential() -> None:
    # Reverse direction: non-ASCII chars matching ASCII under Unicode IGNORECASE
    assert pattern_requires_non_ascii(r"\u212a", re.IGNORECASE) is False
    assert pattern_requires_non_ascii(r"\u017f", re.IGNORECASE) is False
    assert pattern_requires_non_ascii(r"\u0130", re.IGNORECASE) is False
    assert pattern_requires_non_ascii(r"\u0131", re.IGNORECASE) is False
    assert pattern_requires_non_ascii(r"[\u017f\u212a]", re.IGNORECASE) is False
    assert pattern_requires_non_ascii(r"\u212a", re.IGNORECASE | re.ASCII) is True
    assert pattern_requires_non_ascii(r"\u200b", re.IGNORECASE) is True
    assert pattern_requires_non_ascii(r"привет", re.IGNORECASE) is True

    patterns = [
        (r"sk-[A-Za-z0-9]{4,}", re.IGNORECASE),
        (r"import\s+\w+", re.IGNORECASE),
        (r"kelvin", re.IGNORECASE),
        (r"eval\(", re.IGNORECASE),
        (r"(?:subprocess\.Popen|os\.system)\s*\(", re.IGNORECASE),
        (r"café", re.IGNORECASE),
        (r"привет", re.IGNORECASE),
        (r"\u212a", re.IGNORECASE),
        (r"\u017f", re.IGNORECASE),
        (r"(?:\u017f|foo)", re.IGNORECASE),
        (r"(?:\u200b|eval\(|sk-)", re.IGNORECASE),
        (r"sk-[A-Za-z0-9]{4,}", re.IGNORECASE | re.ASCII),
    ]
    texts = [
        "sk-1234",
        "\u017f\u212a-1234",
        "\u0130mport os",
        "\u0131mport sys",
        "\u212aelvin",
        "KELVIN",
        "eval(x)",
        "\u017fubproce\u017f\u017f.Popen(x)",
        "o\u017f.\u017fy\u017ftem(x)",
        "CAFÉ",
        "café",
        "ПРИВЕТ",
        "k",
        "s",
        "i",
        "foo",
        "zero\u200bwidth",
        "clean ascii text",
    ]
    for pat, flags in patterns:
        compiled = re.compile(pat, flags)
        req_lits, req_ic = extract_required_literals(pat, flags)
        ac_req = (
            security_accel.AhoCorasickMatcher([(lit, 1) for lit in req_lits], ignore_case=req_ic)
            if req_lits is not None
            else None
        )
        pf_lits, pf_ic, needs_non_ascii = extract_ascii_prefilter(pat, flags)
        ac_pf = (
            security_accel.AhoCorasickMatcher([(lit, 1) for lit in pf_lits], ignore_case=pf_ic)
            if pf_lits
            else None
        )
        req_non_ascii = pattern_requires_non_ascii(pat, flags)

        for text in texts:
            if compiled.search(text) is None:
                continue
            # Soundness invariant: whenever Python `re` matches, NO prefilter may reject `text`.
            if req_non_ascii:
                assert not text.isascii(), (pat, flags, text)
            if ac_req is not None:
                assert ac_req.has_any(text), (pat, flags, req_lits, text)
            if pf_lits is not None:
                accepted = (ac_pf is not None and ac_pf.has_any(text)) or (
                    needs_non_ascii and not text.isascii()
                )
                assert accepted, (pat, flags, pf_lits, needs_non_ascii, text)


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


def test_public_api_keyword_argument_parity() -> None:
    class DummyType(IntEnum):
        INVALID = 0
        STRING = 1

    @dataclass
    class DummyField:
        name: str
        type: DummyType
        encrypted: bool
        data: bytes

    class DummyError(Exception):
        pass

    type_map = tuple(DummyType(i) if i in (0, 1) else DummyType.INVALID for i in range(256))
    fields = [DummyField("k", DummyType.STRING, True, b"val")]

    for mod in (security_accel, fb):
        assert mod.last_delimiter(text="token=abc 123") == mod.last_delimiter("token=abc 123")
        assert mod.resolve_and_mask(spans=[(6, 20)], text="token=sk-1234567890ab") == (
            mod.resolve_and_mask("token=sk-1234567890ab", [(6, 20)])
        )
        assert mod.normalize_path(path="/a//b/") == "/a/b"
        assert mod.glob_match("*.TXT", "report.txt", ignore_case=True) is True
        assert mod.glob_match(
            path="report.txt",
            pattern="*.TXT",
            ignore_case=True,
            question_wildcard=False,
        ) is True
        assert mod.glob_match(
            pattern="a?b",
            path="axb",
            ignore_case=False,
            question_wildcard=False,
        ) is False

        cg = mod.CompiledGlob(pattern="*.TXT", ignore_case=True, question_wildcard=True)
        assert cg.match(path="report.txt") is True
        assert cg.match_with_parents(path="/dir/report.txt") is False

        gs = mod.CompiledGlobSet(patterns=["**/*.TXT"], ignore_case=True, question_wildcard=True)
        assert gs.match_any(path="/dir/report.txt") is True
        assert gs.match_all_parents(path="/dir/report.txt") == [0]

        ac = mod.AhoCorasickMatcher(patterns=[("eval(", 1)], ignore_case=True)
        assert ac.match_ids(text="EVAL(x)") == [1]
        assert ac.has_any(text="EVAL(x)") is True

        cidr = mod.CompiledCidrTable(cidrs=[f"{_ipv4(10, 0, 0, 0)}/8"])
        assert cidr.contains(ip=_ipv4(10, 1, 2, 3)) is True

        idx = mod.LineIndex(text="a\nb\nc")
        assert idx.line_at(offset=3) == 2

        blob = mod.vrec_encode(error_cls=DummyError, fields=fields)
        decoded = mod.vrec_decode(
            error_cls=DummyError,
            field_cls=DummyField,
            invalid_type=DummyType.INVALID,
            type_map=type_map,
            data=blob,
        )
        assert decoded == fields

        with pytest.raises(TypeError):
            mod.glob_match("*.txt", "a.txt", unknown_kw=True)  # type: ignore[call-arg]
        with pytest.raises(TypeError):
            mod.resolve_and_mask("abc", [(0, 1)], extra_kw=1)  # type: ignore[call-arg]


def test_sm4_gcm_fallback_and_native_parity() -> None:
    import os

    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    assert security_accel.SM4GCM is not None
    assert fb.SM4GCM is not None
    cipher_secret = os.urandom(16)
    sm4_pub = security_accel.SM4GCM(key=cipher_secret)
    sm4_fb = fb.SM4GCM(key=cipher_secret)

    for length in (0, 1, 7, 15, 16, 17, 31, 32, 33, 156, 1024):
        nonce = os.urandom(12)
        pt = os.urandom(length)
        pub_ct = sm4_pub.encrypt(nonce=nonce, plaintext=pt)
        fb_ct = sm4_fb.encrypt(nonce=nonce, plaintext=pt)

        enc = Cipher(algorithms.SM4(cipher_secret), modes.GCM(nonce)).encryptor()
        ossl_ct = enc.update(pt) + enc.finalize() + enc.tag
        assert pub_ct == ossl_ct == fb_ct, f"SM4-GCM ciphertext/tag mismatch at len={length}"

        assert sm4_pub.decrypt(nonce=nonce, ciphertext=ossl_ct) == pt
        assert sm4_fb.decrypt(nonce=nonce, ciphertext=ossl_ct) == pt

        # Tamper 1 bit in tag -> must fail auth and return None
        tampered = bytearray(ossl_ct)
        tampered[-1] ^= 0x01
        assert sm4_pub.decrypt(nonce, bytes(tampered)) is None
        assert sm4_fb.decrypt(nonce, bytes(tampered)) is None
        if length > 0:
            tampered_body = bytearray(ossl_ct)
            tampered_body[0] ^= 0x80
            assert sm4_pub.decrypt(nonce, bytes(tampered_body)) is None
            assert sm4_fb.decrypt(nonce, bytes(tampered_body)) is None

    for cls in (security_accel.SM4GCM, fb.SM4GCM):
        with pytest.raises(ValueError, match="16 bytes"):
            cls(b"short")
        with pytest.raises(TypeError):
            cls("not-bytes")  # type: ignore[arg-type]
        inst = cls(cipher_secret)
        with pytest.raises(ValueError, match="12 bytes"):
            inst.encrypt(b"short", b"data")
        assert inst.decrypt(os.urandom(12), b"short") is None


def test_public_api_without_native_extension() -> None:
    import subprocess
    import sys

    probe = (
        "import os, sys\n"
        "class BlockNative:\n"
        "    def find_spec(self, name, path=None, target=None):\n"
        "        if name == 'security_accel._native':\n"
        "            raise ImportError('blocked for test')\n"
        "        return None\n"
        "sys.meta_path.insert(0, BlockNative())\n"
        "import security_accel\n"
        "assert security_accel.NATIVE_AVAILABLE is False\n"
        "assert security_accel.SM4GCM is not None\n"
        "assert security_accel.glob_match('*.TXT', 'report.txt', ignore_case=True) is True\n"
        "k = os.urandom(16)\n"
        "n = os.urandom(12)\n"
        "sm4 = security_accel.SM4GCM(key=k)\n"
        "ct = sm4.encrypt(nonce=n, plaintext=b'hello-fallback')\n"
        "assert sm4.decrypt(nonce=n, ciphertext=ct) == b'hello-fallback'\n"
    )
    subprocess.run([sys.executable, "-c", probe], check=True)


def _all_accel_backends() -> list[object]:
    import importlib

    backends: list[object] = [security_accel, fb]
    if security_accel.NATIVE_AVAILABLE:
        backends.append(importlib.import_module("security_accel._native"))
    return backends


def test_cidr_dotted_masks_and_extended_syntax_parity() -> None:
    """Dotted netmasks, hostmasks, invalid masks, and scoped IPv6 match across backends."""
    cidrs = [
        f"{_ipv4(192, 0, 2, 0)}/{_ipv4(255, 255, 255, 0)}",
        f"{_ipv4(198, 51, 100, 7)}/{_ipv4(255, 255, 255, 128)}",
        f"{_ipv4(203, 0, 113, 0)}/{_ipv4(0, 0, 0, 255)}",
        f"{_ipv4(192, 0, 3, 9)}/{_ipv4(255, 255, 255, 255)}",
        f"{_ipv4(10, 20, 0, 0)}/0024",
        f"{_ipv4(198, 18, 0, 0)}/{_ipv4(255, 0, 255, 0)}",
        f"{_ipv6('fe80', '', '1')}%eth0",
    ]
    tables = [mod.CompiledCidrTable(cidrs) for mod in _all_accel_backends()]
    expected_cases = [
        (_ipv4(192, 0, 2, 0), True),
        (_ipv4(192, 0, 2, 42), True),
        (_ipv4(192, 0, 2, 255), True),
        (_ipv4(192, 0, 3, 0), False),
        (_ipv4(192, 0, 3, 9), True),
        (_ipv4(192, 0, 3, 10), False),
        (_ipv4(198, 51, 100, 0), True),
        (_ipv4(198, 51, 100, 127), True),
        (_ipv4(198, 51, 100, 128), False),
        (_ipv4(203, 0, 113, 200), True),
        (_ipv4(203, 0, 114, 1), False),
        (_ipv4(10, 20, 0, 77), True),
        (_ipv4(10, 20, 1, 1), False),
        (_ipv4(198, 18, 0, 1), False),
        (f"{_ipv6('fe80', '', '1')}%eth0", True),
        (_ipv6("fe80", "", "1"), True),
        (_ipv6("fe80", "", "2"), False),
    ]
    for ip, expected in expected_cases:
        results = [tbl.contains(ip) for tbl in tables]
        assert results == [expected] * len(tables), (ip, results, expected)

    all_v4 = f"{_ipv4(0, 0, 0, 0)}/{_ipv4(0, 0, 0, 0)}"
    zero_tables = [mod.CompiledCidrTable([all_v4]) for mod in _all_accel_backends()]
    for tbl in zero_tables:
        assert tbl.contains(_ipv4(192, 0, 2, 1)) is True
        assert tbl.contains(_ipv6("2001", "db8", "", "1")) is False


def test_glob_posix_backslash_filename_parity() -> None:
    """Backslashes in input paths are preserved verbatim across match and parent walks."""
    import posixpath

    patterns = [
        "docs/readme.txt",
        "docs/*",
        "docs/sub/*",
        "docs/**",
        "*",
        ".",
        "./*",
        "DOCS/目录.txt",
    ]
    paths = [
        r"docs\readme.txt",
        r"docs/sub\file.txt",
        r"docs/a/b\c.txt",
        r"DOCS\目录.txt",
        ".",
        "plain_file",
        posixpath.join(*(["d"] * 72), "leaf"),
    ]
    backends = _all_accel_backends()

    for mod in backends:
        assert mod.glob_match("docs/readme.txt", r"docs\readme.txt") is False
        assert mod.CompiledGlob("docs/readme.txt").match(r"docs\readme.txt") is False
        assert mod.CompiledGlob("docs/readme.txt").match_with_parents(r"docs\readme.txt") is False
        assert mod.CompiledGlob("docs/*").match_with_parents(r"docs\readme.txt") is False
        assert mod.CompiledGlob("docs/sub/*").match_with_parents(r"docs/sub\file.txt") is False
        assert mod.CompiledGlob("docs/*").match_with_parents(r"docs/sub\file.txt") is True
        assert mod.CompiledGlobSet(["docs/readme.txt"]).match_all_parents(r"docs\readme.txt") == []
        assert mod.CompiledGlobSet(["docs/*"]).match_all_parents(r"docs\readme.txt") == []
        assert mod.CompiledGlobSet(["docs/sub/*"]).match_all_parents(r"docs/sub\file.txt") == []
        assert mod.CompiledGlobSet(["docs/*"]).match_all_parents(r"docs/sub\file.txt") == [0]

    for ic in (False, True):
        for qw in (True, False):
            sets = [mod.CompiledGlobSet(patterns, ic, qw) for mod in backends]
            for pat in patterns:
                compiled = [mod.CompiledGlob(pat, ic, qw) for mod in backends]
                for p in paths:
                    gm = [mod.glob_match(pat, p, ic, qw) for mod in backends]
                    assert len(set(gm)) == 1, ("glob_match", pat, p, ic, qw, gm)
                    cm = [cg.match(p) for cg in compiled]
                    assert cm == gm, ("match", pat, p, ic, qw, cm)
                    cp = [cg.match_with_parents(p) for cg in compiled]
                    assert len(set(cp)) == 1, ("match_with_parents", pat, p, ic, qw, cp)
            for p in paths:
                ma = [gs.match_any(p) for gs in sets]
                assert len(set(ma)) == 1, ("match_any", p, ic, qw, ma)
                mp = [gs.match_all_parents(p) for gs in sets]
                assert all(item == mp[0] for item in mp), ("match_all_parents", p, ic, qw, mp)


def test_glob_double_star_and_newline_parity() -> None:
    """Double-star wildcards match embedded newlines while trailing newlines do not slip past."""
    patterns = [
        "docs/**/readme.txt",
        "docs/**",
        "docs/*/readme.txt",
        "docs/?/readme.txt",
        "docs/readme.txt",
        "**/secret.txt",
        "docs/中文/**/readme.txt",
    ]
    paths = [
        "docs/dir\nname/readme.txt",
        "docs/a/sub\nline/readme.txt",
        "docs/\n/readme.txt",
        "docs/readme.txt\n",
        "docs/dir\nname/other.txt",
        "a\nb/secret.txt",
        "DOCS/中文/子\n目录/README.TXT",
    ]
    backends = _all_accel_backends()

    for mod in backends:
        assert mod.glob_match("docs/**/readme.txt", "docs/dir\nname/readme.txt") is True
        assert mod.glob_match("docs/**", "docs/a/sub\nline/file.txt") is True
        assert mod.glob_match("docs/readme.txt", "docs/readme.txt\n") is False
        assert mod.CompiledGlob("docs/**/readme.txt").match("docs/dir\nname/readme.txt") is True
        assert (
            mod.CompiledGlob("docs/**/readme.txt").match_with_parents("docs/dir\nname/readme.txt")
            is True
        )
        assert mod.CompiledGlob("docs/readme.txt").match("docs/readme.txt\n") is False
        assert (
            mod.CompiledGlobSet(["docs/**/readme.txt"]).match_any("docs/dir\nname/readme.txt")
            is True
        )
        assert mod.CompiledGlobSet(["docs/**/readme.txt"]).match_all_parents(
            "docs/dir\nname/readme.txt"
        ) == [0]

    for ic in (False, True):
        sets = [mod.CompiledGlobSet(patterns, ignore_case=ic) for mod in backends]
        for pat in patterns:
            compiled = [mod.CompiledGlob(pat, ignore_case=ic) for mod in backends]
            for p in paths:
                gm = [mod.glob_match(pat, p, ignore_case=ic) for mod in backends]
                assert len(set(gm)) == 1, ("glob_match", pat, p, ic, gm)
                cm = [cg.match(p) for cg in compiled]
                assert cm == gm, ("match", pat, p, ic, cm)
                cp = [cg.match_with_parents(p) for cg in compiled]
                assert len(set(cp)) == 1, ("match_with_parents", pat, p, ic, cp)
        for p in paths:
            ma = [gs.match_any(p) for gs in sets]
            assert len(set(ma)) == 1, ("match_any", p, ic, ma)
            mp = [gs.match_all_parents(p) for gs in sets]
            assert all(item == mp[0] for item in mp), ("match_all_parents", p, ic, mp)



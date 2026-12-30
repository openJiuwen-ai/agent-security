# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Business-contract conformance tests between ``security_mask`` and ``security_accel``.

Owned by ``security_mask`` so ``foundation/security-accel`` never reverse-depends on
business components. Both the pure-Python fallback and the compiled native backend
(when built) are validated directly against the live ``security_mask.stream_mask``
implementation before callers wire in acceleration.
"""

from __future__ import annotations

import importlib
import re
from typing import Any

import pytest
import regex

from security_mask.stream_mask import StreamSensitiveMask, mask_complete

security_accel = pytest.importorskip("security_accel")
accel_fallback = pytest.importorskip("security_accel._fallback")

_KEY_PATTERN = r"(?:tok|sec|key)-[A-Za-z0-9]{4,}"
_EMAIL_PATTERN = r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
_PHONE_PATTERN = r"(?<!\d)1[3-9]\d[ -]?\d{4}[ -]?\d{4}(?!\d)"
_TOKEN_CHARSET = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-+/=@%"
)
_TOKEN_PREFIXES = ("eyJ", "sk-", "rk-", "pk-", "ak-")
_MAX_PENDING = 64
_TOKEN_PENDING_LIMIT = 4096
_LOOKBACK_CHARS = 8
_REGEX_TIMEOUT = 0.01


def _build_backends() -> list[Any]:
    backends: list[Any] = [
        pytest.param(security_accel, id="public"),
        pytest.param(accel_fallback, id="fallback"),
    ]
    if security_accel.NATIVE_AVAILABLE:
        accel_native = importlib.import_module("security_accel._native")
        backends.append(pytest.param(accel_native, id="native"))
    return backends


_BACKENDS = _build_backends()


def _collect_spans(text: str, raw_patterns: list[str]) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for raw_pattern in raw_patterns:
        pattern = regex.compile(raw_pattern)
        for match in pattern.finditer(text):
            if match.start() < match.end():
                spans.append((match.start(), match.end()))
    return spans


def _reference_last_delimiter(sample: str) -> int:
    """Reference specification for the standalone token-delimiter scanning primitive."""
    for idx in range(len(sample) - 1, -1, -1):
        if sample[idx] not in _TOKEN_CHARSET:
            return idx
    return -1


def _apply_pending_cut(data: str, left: int, right: int, cut: int) -> int:
    if right != len(data):
        return cut
    is_token = data.startswith(_TOKEN_PREFIXES, left)
    limit = _TOKEN_PENDING_LIMIT if is_token else _MAX_PENDING
    return min(cut, left) if right - left <= limit else cut


def _iter_pattern_matches(pattern: Any, data: str, start: int, final: bool) -> list[Any]:
    try:
        return list(pattern.finditer(data, start, partial=not final, timeout=_REGEX_TIMEOUT))
    except TimeoutError:
        return []


def _collect_stream_step(
    compiled: list[Any],
    data: str,
    start: int,
    final: bool,
) -> tuple[int, list[tuple[int, int]]]:
    cut = len(data)
    spans: list[tuple[int, int]] = []
    for pattern in compiled:
        for match in _iter_pattern_matches(pattern, data, start, final):
            left, right = match.span()
            if left == right:
                continue
            if not final:
                cut = _apply_pending_cut(data, left, right, cut)
            if not match.partial:
                spans.append((left, right))
    return cut, spans


def _pull_cut_before_crossing_spans(spans: list[tuple[int, int]], cut: int) -> int:
    changed = True
    while changed:
        changed = False
        for left, right in spans:
            if left < cut < right:
                cut = left
                changed = True
    return cut


def _run_stream_window(
    backend: Any,
    compiled: list[Any],
    state: tuple[str, str],
    final: bool,
) -> tuple[str, str, str]:
    before, text = state
    start = len(before)
    data = before + text
    cut, spans = _collect_stream_step(compiled, data, start, final)
    cut = _pull_cut_before_crossing_spans(spans, cut)
    ready_spans = [(left - start, right - start) for left, right in spans if right <= cut]
    emitted_piece = backend.resolve_and_mask(data[start:cut], ready_spans)
    next_before = data[max(0, cut - _LOOKBACK_CHARS):cut]
    next_pending = data[cut:]
    return emitted_piece, next_before, next_pending


def _stream_mask_with_backend(
    backend: Any,
    chunks: list[str],
    raw_patterns: list[str],
) -> tuple[list[str], str]:
    """Streaming driver mirroring ``StreamSensitiveMask`` partial-match & pending rules."""
    compiled = [regex.compile(pattern) for pattern in raw_patterns]
    pending = ""
    before = ""
    emitted: list[str] = []
    for chunk in chunks:
        if not chunk or not compiled:
            emitted.append(chunk)
            continue
        piece, before, pending = _run_stream_window(
            backend,
            compiled,
            (before, pending + chunk),
            False,
        )
        emitted.append(piece)
    if not compiled:
        return emitted, ""
    tail, _, _ = _run_stream_window(backend, compiled, (before, pending), True)
    return emitted, tail


@pytest.mark.parametrize("backend", _BACKENDS)
@pytest.mark.parametrize(
    ("secret", "expected"),
    [
        ("a", "＊＊＊＊"),
        ("ab", "＊＊＊＊"),
        ("abc", "＊＊＊＊"),
        ("abcd", "＊＊＊＊"),
        ("abcde", "a＊＊＊＊"),
        ("abcdef", "ab＊＊＊＊"),
        ("abcdefg", "abc＊＊＊＊"),
        ("abcdefgh", "abc＊＊＊＊h"),
        ("abcdefghi", "abc＊＊＊＊hi"),
        ("abcdefghij", "abc＊＊＊＊hij"),
        ("abcdefghijk", "abc＊＊＊＊hijk"),
        ("abcdefghijkl", "abc＊＊＊＊ijkl"),
        ("0123456789abcdef", "012＊＊＊＊cdef"),
        ("abc🔒🔑🛡🔐defg", "abc＊＊＊＊defg"),
    ],
)
def test_display_secret_pinned_length_boundaries(
    backend: Any,
    secret: str,
    expected: str,
) -> None:
    """Every short-value and head/tail retention boundary matches ``mask_complete``."""
    escaped = [re.escape(secret)]
    assert mask_complete(secret, escaped, context_rules=[]) == expected
    got = backend.resolve_and_mask(secret, [(0, len(secret))])
    assert got == expected
    assert hash(got) == hash(expected)


@pytest.mark.parametrize("backend", _BACKENDS)
@pytest.mark.parametrize(
    "alphabet",
    [
        pytest.param("0123456789abcdefghijABCDEFGHIJ", id="ascii-1byte"),
        pytest.param("零一二三四五六七八九甲乙丙丁戊己庚辛壬癸子丑寅卯", id="cjk-2byte"),
        pytest.param("🔒🔑🛡🔐🔏🔓🗝🧪📦🧩🧭🧰🧲🧿🪞🪟🧱🧮🧲🧾🎯🎲🎳🎸", id="emoji-4byte"),
    ],
)
@pytest.mark.parametrize("length", [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 15, 24])
def test_display_secret_unicode_width_boundaries(
    backend: Any,
    alphabet: str,
    length: int,
) -> None:
    """Short and full-length masking parity holds across 1-byte, 2-byte, and 4-byte Unicode."""
    secret = alphabet[:length]
    expected = mask_complete(secret, [re.escape(secret)], context_rules=[])
    got = backend.resolve_and_mask(secret, [(0, len(secret))])
    assert got == expected
    assert hash(got) == hash(expected)

    wrapped = f"前{secret}后"
    start = 1
    end = start + len(secret)
    wrapped_expected = f"前{expected}后"
    wrapped_got = backend.resolve_and_mask(wrapped, [(start, end)])
    assert wrapped_got == wrapped_expected
    assert hash(wrapped_got) == hash(wrapped_expected)


@pytest.mark.parametrize("backend", _BACKENDS)
def test_last_delimiter_primitive_ascii_and_unicode_contract(backend: Any) -> None:
    """Verify the standalone delimiter primitive across all 128 ASCII chars and Unicode."""
    samples = [
        "",
        "AZaz09._-+/=@%",
        "tok-abc，请查收",
        "tok-abc🔐tail",
        "prefix\tmiddle\nend",
        "éàü",
    ]
    for code in range(128):
        ch = chr(code)
        samples.append(ch)
        samples.append(f"tok{ch}")
        samples.append(f"tok{ch}tail")

    for sample in samples:
        assert backend.last_delimiter(sample) == _reference_last_delimiter(sample)


@pytest.mark.parametrize("backend", _BACKENDS)
@pytest.mark.parametrize(
    ("text", "raw_patterns", "pinned"),
    [
        pytest.param(
            "plain text without secrets",
            [_KEY_PATTERN],
            "plain text without secrets",
            id="no-match",
        ),
        pytest.param(
            "tok-abcdef999",
            [r"tok-[A-Za-z0-9]+", r"abcdef"],
            "tok＊＊＊＊f999",
            id="nested-overlap-merged",
        ),
        pytest.param(
            "abcdefghijkl",
            [r"abcdef", r"defghijkl"],
            "abc＊＊＊＊ijkl",
            id="partial-overlap-merged",
        ),
        pytest.param(
            "abcdefghijkl",
            [r"abcdef", r"cdefgh", r"efghij", r"ghijkl"],
            "abc＊＊＊＊ijkl",
            id="chained-overlaps-merged",
        ),
        pytest.param(
            "abcd efgh",
            [r"abcd", r"efgh"],
            "＊＊＊＊ ＊＊＊＊",
            id="adjacent-with-space-independent",
        ),
        pytest.param(
            "abcdefgh",
            [r"abcd", r"efgh"],
            "＊＊＊＊＊＊＊＊",
            id="touching-spans-stay-independent",
        ),
        pytest.param(
            "abcdefghijklm",
            [r"abcdef", r"defghi", r"jklm"],
            "abc＊＊＊＊hi＊＊＊＊",
            id="merged-overlap-then-touching-span",
        ),
        pytest.param(
            "**tok-hppn87Eb9EY**",
            [_KEY_PATTERN],
            "**tok＊＊＊＊b9EY**",
            id="markdown-bold",
        ),
        pytest.param(
            "a@b.co 和 tok-abcdef999，另附 🔐sec-12345678🔐。",
            [_EMAIL_PATTERN, _KEY_PATTERN],
            "a@＊＊＊＊ 和 tok＊＊＊＊f999，另附 🔐sec＊＊＊＊5678🔐。",
            id="mixed-unicode-multi-span",
        ),
        pytest.param("tok-abcdef999", [], "tok-abcdef999", id="empty-patterns"),
    ],
)
def test_resolve_and_mask_matches_stream_mask_core(
    backend: Any,
    text: str,
    raw_patterns: list[str],
    pinned: str,
) -> None:
    """Overlap merging and touching-span independence match live ``mask_complete``."""
    expected = mask_complete(text, raw_patterns, context_rules=[])
    assert expected == pinned
    spans = _collect_spans(text, raw_patterns)
    assert backend.resolve_and_mask(text, spans) == expected


@pytest.mark.parametrize("backend", _BACKENDS)
def test_resolve_and_mask_large_chained_and_touching_spans(backend: Any) -> None:
    """Exercise >32 mixed chained-overlap and touching spans against ``mask_complete``."""
    tokens = [f"tok-item{idx:04d}xy" for idx in range(45)]
    text = " ".join(tokens)
    raw_patterns = [r"tok-item[0-9]{4}", r"item[0-9]{4}xy", r"[0-9]{4}xy"]
    spans = _collect_spans(text, raw_patterns)
    assert len(spans) > 32
    expected = mask_complete(text, raw_patterns, context_rules=[])
    assert backend.resolve_and_mask(text, spans) == expected


@pytest.mark.parametrize("backend", _BACKENDS)
@pytest.mark.parametrize(
    ("chunks", "raw_patterns"),
    [
        pytest.param(
            ["sk-abc", "def999", "AZaz09._-+/=@%", ""],
            [],
            id="empty-rules-passthrough",
        ),
        pytest.param(
            ["密钥是tok-abc", "def999，请查收"],
            [_KEY_PATTERN],
            id="cross-chunk-token-with-cjk",
        ),
        pytest.param(
            ["密钥是tok-abc", "def999"],
            [_KEY_PATTERN],
            id="cross-chunk-flushed-on-finish",
        ),
        pytest.param(
            ["电话138", " 3848 ", "3848尾巴"],
            [_PHONE_PATTERN],
            id="cross-chunk-lookbehind-phone",
        ),
        pytest.param(
            ["eyJ" + "a" * 50, "a" * 40 + "." + "b" * 45, "." + "c" * 30],
            [r"eyJ[a-z]+\.[a-z]+\.[a-z]+"],
            id="cross-chunk-long-jwt-token",
        ),
        pytest.param(
            ["abcde", "fghijkl"],
            [r"abcdef", r"defghijkl"],
            id="cross-chunk-partial-overlap-merge",
        ),
        pytest.param(
            ["ab", "cd", "ef", "gh"],
            [r"abcd", r"efgh"],
            id="cross-chunk-touching-spans-independent",
        ),
        pytest.param(
            ["**tok-hppn", "87Eb9EY** 和 a@", "b.co!"],
            [_EMAIL_PATTERN, _KEY_PATTERN],
            id="cross-chunk-markdown-and-email",
        ),
        pytest.param(
            ["短值ab", "cd与abc", "de和abcde", "fgh"],
            [r"abcdefgh", r"abcde", r"abcd"],
            id="cross-chunk-short-boundaries",
        ),
    ],
)
def test_streaming_chunks_match_stream_sensitive_mask(
    backend: Any,
    chunks: list[str],
    raw_patterns: list[str],
) -> None:
    """Chunk-by-chunk emission matches ``StreamSensitiveMask`` and ``mask_complete``."""
    ref_masker = StreamSensitiveMask(raw_patterns, context_rules=[])
    ref_emitted = [ref_masker.push(chunk) for chunk in chunks]
    ref_tail = ref_masker.finish()

    got_emitted, got_tail = _stream_mask_with_backend(backend, chunks, raw_patterns)
    assert got_emitted == ref_emitted
    assert got_tail == ref_tail
    full = "".join(chunks)
    assert "".join(got_emitted) + got_tail == mask_complete(full, raw_patterns, context_rules=[])
    if not raw_patterns:
        default_empty = StreamSensitiveMask([])
        assert [default_empty.push(c) for c in chunks] == chunks
        assert default_empty.finish() == ""

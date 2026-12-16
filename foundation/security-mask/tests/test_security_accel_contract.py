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

from security_mask.stream_mask import StreamSensitiveMask, mask_complete

security_accel = pytest.importorskip("security_accel")
accel_fallback = pytest.importorskip("security_accel._fallback")

_KEY_PATTERN = r"(?:tok|sec|key)-[A-Za-z0-9]{4,}"
_EMAIL_PATTERN = r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"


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


def _collect_spans(text: str, patterns: list[re.Pattern[str]]) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for pattern in patterns:
        for match in pattern.finditer(text):
            if match.start() < match.end():
                spans.append((match.start(), match.end()))
    return spans


def _public_mask_whole(text: str, raw_patterns: list[str]) -> str:
    """Run ``mask_complete`` over ``text`` in one shot without splitting on internal delimiters."""
    return mask_complete(text + "\n", raw_patterns)[:-1]


def _public_last_delimiter(sample: str) -> int:
    """Observe ``StreamSensitiveMask`` delimiter splitting through its public ``push`` API."""
    emitted = StreamSensitiveMask([]).push(sample)
    return len(emitted) - 1


def _stream_mask_with_backend(
    backend: Any,
    chunks: list[str],
    raw_patterns: list[str],
) -> tuple[list[str], str]:
    """Reference streaming driver exercising ``backend.last_delimiter`` and ``resolve_and_mask``."""
    compiled = [re.compile(pattern) for pattern in raw_patterns]
    pending = ""
    emitted: list[str] = []
    for chunk in chunks:
        if not chunk:
            emitted.append("")
            continue
        cut = backend.last_delimiter(chunk)
        if cut < 0:
            pending += chunk
            emitted.append("")
            continue
        ready = pending + chunk[:cut + 1]
        pending = chunk[cut + 1:]
        emitted.append(backend.resolve_and_mask(ready, _collect_spans(ready, compiled)))
    tail = backend.resolve_and_mask(pending, _collect_spans(pending, compiled))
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
    assert _public_mask_whole(secret, escaped) == expected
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
    expected = _public_mask_whole(secret, [re.escape(secret)])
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
def test_last_delimiter_matches_token_charset_for_all_ascii_and_unicode(backend: Any) -> None:
    """Every ASCII code point plus multi-byte Unicode matches ``StreamSensitiveMask.push``."""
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
        expected = _public_last_delimiter(sample)
        assert backend.last_delimiter(sample) == expected


@pytest.mark.parametrize("backend", _BACKENDS)
@pytest.mark.parametrize(
    ("text", "raw_patterns"),
    [
        pytest.param("plain text without secrets", [_KEY_PATTERN], id="no-match"),
        pytest.param("tok-abcdef999", [r"tok-[A-Za-z0-9]+", r"abcdef"], id="longest-overlap"),
        pytest.param(
            "abcdefghijkl",
            [r"abcdef", r"cdefgh", r"efghij", r"ghijkl"],
            id="equal-len-tiebreak",
        ),
        pytest.param("abcd efgh", [r"abcd", r"efgh"], id="short-adjacent-space"),
        pytest.param("abcdefgh", [r"abcd", r"efgh"], id="short-touching-spans"),
        pytest.param("**tok-hppn87Eb9EY**", [_KEY_PATTERN], id="markdown-bold"),
        pytest.param(
            "a@b.co 和 tok-abcdef999，另附 🔐sec-12345678🔐。",
            [_EMAIL_PATTERN, _KEY_PATTERN],
            id="mixed-unicode-multi-span",
        ),
        pytest.param("tok-abcdef999", [], id="empty-patterns"),
    ],
)
def test_resolve_and_mask_matches_stream_mask_core(
    backend: Any,
    text: str,
    raw_patterns: list[str],
) -> None:
    """Overlap resolution, tie-breaking, and redaction match ``mask_complete``."""
    compiled = [re.compile(pattern) for pattern in raw_patterns]
    spans = _collect_spans(text, compiled)
    expected = _public_mask_whole(text, raw_patterns)
    assert backend.resolve_and_mask(text, spans) == expected


@pytest.mark.parametrize("backend", _BACKENDS)
def test_resolve_and_mask_large_overlap_set_matches_stream_mask(backend: Any) -> None:
    """Exercise the >32-span O(M log M) interval resolver against ``mask_complete``."""
    tokens = [f"tok-item{idx:04d}xy" for idx in range(45)]
    text = " ".join(tokens)
    raw_patterns = [r"tok-item[0-9]{4}xy", r"item[0-9]{4}", r"[0-9]{4}xy"]
    compiled = [re.compile(pattern) for pattern in raw_patterns]
    spans = _collect_spans(text, compiled)
    assert len(spans) > 32
    expected = _public_mask_whole(text, raw_patterns)
    assert backend.resolve_and_mask(text, spans) == expected


@pytest.mark.parametrize("backend", _BACKENDS)
@pytest.mark.parametrize(
    ("chunks", "raw_patterns"),
    [
        pytest.param(
            ["密钥是tok-abc", "def999，请查收"],
            [_KEY_PATTERN],
            id="split-token-cjk-delimiter",
        ),
        pytest.param(
            ["密钥是tok-abc", "def999"],
            [_KEY_PATTERN],
            id="pending-flushed-on-finish",
        ),
        pytest.param(
            ["", "tok-abc", "", "def99"],
            [_KEY_PATTERN],
            id="empty-and-delimiter-free-chunks",
        ),
        pytest.param(
            ["**tok-hppn", "87Eb9EY** 和 a@", "b.co!"],
            [_EMAIL_PATTERN, _KEY_PATTERN],
            id="markdown-and-email-split",
        ),
        pytest.param(
            ["短值abcd", "与abcde和", "abcdefgh"],
            [r"abcdefgh", r"abcde", r"abcd"],
            id="short-boundary-values-streamed",
        ),
    ],
)
def test_streaming_chunks_match_stream_sensitive_mask(
    backend: Any,
    chunks: list[str],
    raw_patterns: list[str],
) -> None:
    """Chunk-by-chunk emission matches ``StreamSensitiveMask`` and ``mask_complete``."""
    ref_masker = StreamSensitiveMask(raw_patterns)
    ref_emitted = [ref_masker.push(chunk) for chunk in chunks]
    ref_tail = ref_masker.finish()

    got_emitted, got_tail = _stream_mask_with_backend(backend, chunks, raw_patterns)
    assert got_emitted == ref_emitted
    assert got_tail == ref_tail
    assert "".join(got_emitted) + got_tail == mask_complete("".join(chunks), raw_patterns)

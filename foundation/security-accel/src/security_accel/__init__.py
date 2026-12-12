# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Native C++17 acceleration kernel for openJiuwen agent-security.

Automatically loads the compiled CPython C-API extension ``_native`` when
available, and transparently falls back to ``_fallback`` otherwise.
"""

from __future__ import annotations

try:
    from . import _native as _backend

    NATIVE_AVAILABLE = True
except ImportError:
    from . import _fallback as _backend

    NATIVE_AVAILABLE = False

from .regex_prefilter import (
    extract_ascii_prefilter,
    extract_required_literals,
    pattern_requires_non_ascii,
)

AhoCorasickMatcher = _backend.AhoCorasickMatcher
CompiledCidrTable = _backend.CompiledCidrTable
CompiledGlob = _backend.CompiledGlob
CompiledGlobSet = _backend.CompiledGlobSet
LineIndex = _backend.LineIndex
SM4GCM = getattr(_backend, "SM4GCM", None)
glob_match = _backend.glob_match
last_delimiter = _backend.last_delimiter
normalize_path = _backend.normalize_path
resolve_and_mask = _backend.resolve_and_mask
vrec_decode = _backend.vrec_decode
vrec_encode = _backend.vrec_encode

__all__ = [
    "NATIVE_AVAILABLE",
    "SM4GCM",
    "AhoCorasickMatcher",
    "CompiledCidrTable",
    "CompiledGlob",
    "CompiledGlobSet",
    "LineIndex",
    "extract_ascii_prefilter",
    "extract_required_literals",
    "glob_match",
    "last_delimiter",
    "normalize_path",
    "pattern_requires_non_ascii",
    "resolve_and_mask",
    "vrec_decode",
    "vrec_encode",
]

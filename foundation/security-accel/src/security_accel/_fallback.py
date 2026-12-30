# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Pure-Python fallback kernels with 100% semantic parity to ``security_accel._native``."""

from __future__ import annotations

import bisect
import ipaddress
import posixpath
import re
import struct
from collections import deque
from collections.abc import Sequence
from functools import lru_cache
from typing import Any

_TOKEN_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-+/=@%"
)
_HEAD = 3
_TAIL = 4
_MIN_HIDDEN = 4
_STARS = "＊＊＊＊"

_VREC_HEADER = struct.Struct(">4sBH")
_U16 = struct.Struct(">H")
_BB_U32 = struct.Struct(">BBI")


def last_delimiter(text: str) -> int:
    for i in range(len(text) - 1, -1, -1):
        if text[i] not in _TOKEN_CHARS:
            return i
    return -1


def _display_secret(secret: str) -> str:
    length = len(secret)
    if length <= _MIN_HIDDEN:
        return _STARS
    if length >= _HEAD + _TAIL + _MIN_HIDDEN:
        head, tail = _HEAD, _TAIL
    else:
        shown = length - _MIN_HIDDEN
        head = min(_HEAD, shown)
        tail = shown - head
    if tail:
        return secret[:head] + _STARS + secret[-tail:]
    return secret[:head] + _STARS


def resolve_and_mask(text: str, spans: Sequence[tuple[int, int]]) -> str:
    n = len(text)
    valid = [(max(0, s), min(n, e)) for s, e in spans if s < e and e > 0 and s < n]
    if not valid:
        return text
    valid.sort()
    merged: list[tuple[int, int]] = []
    for s, e in valid:
        if merged and s < merged[-1][1]:
            if e > merged[-1][1]:
                merged[-1] = (merged[-1][0], e)
        else:
            merged.append((s, e))

    pieces: list[str] = []
    cursor = 0
    for s, e in merged:
        pieces.append(text[cursor:s])
        pieces.append(_display_secret(text[s:e]))
        cursor = e
    pieces.append(text[cursor:])
    return "".join(pieces)


def normalize_path(path: str) -> str:
    text = str(path).replace("\\", "/")
    if not text:
        return ""
    if text.startswith("//") and len(text) > 2 and text[2] != "/":
        body = text[2:]
        while "//" in body:
            body = body.replace("//", "/")
        return posixpath.join("//", body.rstrip("/"))
    while "//" in text:
        text = text.replace("//", "/")
    if len(text) > 1 and text.endswith("/"):
        text = text.rstrip("/")
    return text or "/"


@lru_cache(maxsize=1024)
def _compile_glob_re(pattern: str, ignore_case: bool, question_wildcard: bool) -> re.Pattern[str]:
    source = pattern.replace("\\", "/")
    pieces: list[str] = [r"\A"]
    i = 0
    while i < len(source):
        if source.startswith("**/", i):
            pieces.append("(?:.*/)?")
            i += 3
        elif source.startswith("**", i):
            pieces.append(".*")
            i += 2
        elif source[i] == "*":
            pieces.append("[^/]*")
            i += 1
        elif question_wildcard and source[i] == "?":
            pieces.append("[^/]")
            i += 1
        else:
            pieces.append(re.escape(source[i]))
            i += 1
    pieces.append(r"\Z")
    flags = re.DOTALL | (re.IGNORECASE if ignore_case else 0)
    return re.compile("".join(pieces), flags)


def _has_drive_prefix(path: str) -> bool:
    if len(path) < 2 or path[1] != ":":
        return False
    return path[0].isascii() and path[0].isalpha()


def _iter_parent_paths(path: str) -> list[str]:
    """Compute POSIX '/' parent paths (preserving 'X:/' drive roots) without rewriting '\\'."""
    n = len(path)
    if n == 0:
        return []
    anchor = 0
    if _has_drive_prefix(path):
        anchor = 3 if (n >= 3 and path[2] == "/") else 2
    elif path[0] == "/":
        anchor = 1

    cur = n
    while cur > anchor and path[cur - 1] == "/":
        cur -= 1

    parents: list[str] = []
    while cur > anchor:
        pos = cur
        while pos > anchor and path[pos - 1] != "/":
            pos -= 1
        if pos == anchor:
            if anchor > 0:
                parents.append(path[:anchor])
            elif path[:cur] != ".":
                parents.append(".")
            break
        parent_len = pos - 1
        while parent_len > anchor and path[parent_len - 1] == "/":
            parent_len -= 1
        parent_len = max(parent_len, anchor)
        parents.append(path[:parent_len])
        cur = parent_len
    return parents


def glob_match(
    pattern: str,
    path: str,
    ignore_case: bool = False,
    question_wildcard: bool = True,
) -> bool:
    return _compile_glob_re(pattern, ignore_case, question_wildcard).match(path) is not None


class CompiledGlob:
    __slots__ = ("_re",)

    def __init__(
        self,
        pattern: str,
        ignore_case: bool = False,
        question_wildcard: bool = True,
    ) -> None:
        self._re = _compile_glob_re(pattern, ignore_case, question_wildcard)

    def match(self, path: str) -> bool:
        return self._re.match(path) is not None

    def match_with_parents(self, path: str) -> bool:
        if not path:
            return False
        if self._re.match(path) is not None:
            return True
        for p in _iter_parent_paths(path):
            if (
                self._re.match(p) is not None
                or self._re.match(p + "/") is not None
                or self._re.match(p + "/*") is not None
            ):
                return True
        return False


class CompiledGlobSet:
    __slots__ = ("_entries", "_ignore_case")

    def __init__(
        self,
        patterns: Sequence[str],
        ignore_case: bool = False,
        question_wildcard: bool = True,
    ) -> None:
        self._ignore_case = bool(ignore_case)
        entries = []
        for p in patterns:
            g = CompiledGlob(p, ignore_case, question_wildcard)
            unified = p.replace("\\", "/")
            if unified.endswith("/**"):
                base = unified[:-3]
                bn = normalize_path(base)
                bc = bn.casefold() if ignore_case else bn
                entries.append((g, CompiledGlob(base, ignore_case, question_wildcard), bc))
            else:
                entries.append((g, None, None))
        self._entries = tuple(entries)

    def match_any(self, path: str) -> bool:
        if not path:
            return False
        cmp_p = path.casefold() if self._ignore_case else path
        for g, bg, bc in self._entries:
            if g.match(path):
                return True
            if bg is not None:
                if bg.match(path):
                    return True
                if bc and (cmp_p == bc or cmp_p.startswith(bc + "/")):
                    return True
        return False

    def match_all_parents(self, path: str) -> list[int]:
        if not path:
            return []
        return [i for i, (g, _bg, _bc) in enumerate(self._entries) if g.match_with_parents(path)]


class AhoCorasickMatcher:
    __slots__ = ("_fail", "_goto", "_ignore_case", "_out")

    def __init__(self, patterns: Sequence[tuple[str, int]], ignore_case: bool = False) -> None:
        self._ignore_case = bool(ignore_case)
        goto: list[dict[str, int]] = [{}]
        out: list[set[int]] = [set()]
        for pat, rid in patterns:
            if not pat:
                continue
            s = pat.lower() if self._ignore_case else pat
            st = 0
            for ch in s:
                nxt = goto[st].get(ch)
                if nxt is None:
                    nxt = len(goto)
                    goto[st][ch] = nxt
                    goto.append({})
                    out.append(set())
                st = nxt
            out[st].add(int(rid))

        fail = [0] * len(goto)
        q: deque[int] = deque()
        for nxt in goto[0].values():
            q.append(nxt)
        while q:
            u = q.popleft()
            for ch, v in goto[u].items():
                f = fail[u]
                while f and ch not in goto[f]:
                    f = fail[f]
                fail[v] = goto[f].get(ch, 0)
                if out[fail[v]]:
                    out[v].update(out[fail[v]])
                q.append(v)

        self._goto = goto
        self._fail = fail
        self._out = [tuple(sorted(s)) for s in out]

    def match_ids(self, text: str) -> list[int]:
        if not text:
            return []
        s = text.lower() if self._ignore_case else text
        st = 0
        goto = self._goto
        fail = self._fail
        out = self._out
        matched: set[int] = set()
        for ch in s:
            while st and ch not in goto[st]:
                st = fail[st]
            st = goto[st].get(ch, 0)
            if out[st]:
                matched.update(out[st])
        return sorted(matched)

    def has_any(self, text: str) -> bool:
        if not text:
            return False
        s = text.lower() if self._ignore_case else text
        st = 0
        goto = self._goto
        fail = self._fail
        out = self._out
        for ch in s:
            while st and ch not in goto[st]:
                st = fail[st]
            st = goto[st].get(ch, 0)
            if out[st]:
                return True
        return False


class CompiledCidrTable:
    __slots__ = ("_v4", "_v6")

    def __init__(self, cidrs: Sequence[str]) -> None:
        v4: list[tuple[int, int]] = []
        v6: list[tuple[int, int]] = []
        for c in cidrs:
            try:
                net = ipaddress.ip_network(str(c), strict=False)
            except ValueError:
                continue
            lo = int(net.network_address)
            hi = int(net.broadcast_address)
            if net.version == 4:
                v4.append((lo, hi))
            else:
                v6.append((lo, hi))
        self._v4 = self._merge(v4)
        self._v6 = self._merge(v6)

    @staticmethod
    def _merge(ranges: list[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
        if not ranges:
            return ()
        ranges.sort()
        merged = [ranges[0]]
        for lo, hi in ranges[1:]:
            plo, phi = merged[-1]
            if lo <= phi + 1:
                if hi > phi:
                    merged[-1] = (plo, hi)
            else:
                merged.append((lo, hi))
        return tuple(merged)

    def contains(self, ip: str) -> bool:
        if not ip:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        ranges = self._v4 if addr.version == 4 else self._v6
        if not ranges:
            return False
        val = int(addr)
        lo, hi = 0, len(ranges)
        while lo < hi:
            mid = (lo + hi) // 2
            if ranges[mid][0] <= val:
                lo = mid + 1
            else:
                hi = mid
        return lo > 0 and val <= ranges[lo - 1][1]


class LineIndex:
    __slots__ = ("_newlines",)

    def __init__(self, text: str) -> None:
        newlines: list[int] = []
        pos = text.find("\n")
        while pos != -1:
            newlines.append(pos)
            pos = text.find("\n", pos + 1)
        self._newlines = newlines

    def line_at(self, offset: int) -> int:
        return bisect.bisect_left(self._newlines, offset) + 1


class SM4GCM:
    """Pure-Python SM4-GCM fallback backed by ``cryptography`` (OpenSSL)."""

    __slots__ = ("_key",)

    def __init__(self, key: bytes | bytearray | memoryview) -> None:
        raw_key = memoryview(key).tobytes()
        if len(raw_key) != 16:
            raise ValueError("SM4GCM key must be 16 bytes")
        self._load_backend()
        self._key = raw_key

    @staticmethod
    def _load_backend() -> tuple[Any, Any]:
        try:
            from cryptography import exceptions as crypto_exceptions
            from cryptography.hazmat.primitives import ciphers as crypto_ciphers
        except ImportError as exc:
            raise ImportError(
                "SM4GCM fallback requires 'cryptography>=43' when the native C++17 "
                "extension is not built."
            ) from exc
        if not hasattr(crypto_ciphers.algorithms, "SM4"):
            raise RuntimeError("Installed cryptography backend does not support SM4")
        return crypto_ciphers, crypto_exceptions

    def encrypt(
        self,
        nonce: bytes | bytearray | memoryview,
        plaintext: bytes | bytearray | memoryview,
    ) -> bytes:
        raw_nonce = memoryview(nonce).tobytes()
        if len(raw_nonce) != 12:
            raise ValueError("nonce must be 12 bytes")
        raw_pt = memoryview(plaintext).tobytes()
        crypto_ciphers, _crypto_exceptions = self._load_backend()
        enc = crypto_ciphers.Cipher(
            crypto_ciphers.algorithms.SM4(self._key),
            crypto_ciphers.modes.GCM(raw_nonce),
        ).encryptor()
        return enc.update(raw_pt) + enc.finalize() + enc.tag

    def decrypt(
        self,
        nonce: bytes | bytearray | memoryview,
        ciphertext: bytes | bytearray | memoryview,
    ) -> bytes | None:
        raw_nonce = memoryview(nonce).tobytes()
        if len(raw_nonce) != 12:
            raise ValueError("nonce must be 12 bytes")
        raw_ct = memoryview(ciphertext).tobytes()
        if len(raw_ct) < 16:
            return None
        body = raw_ct[:-16]
        tag = raw_ct[-16:]
        crypto_ciphers, crypto_exceptions = self._load_backend()
        dec = crypto_ciphers.Cipher(
            crypto_ciphers.algorithms.SM4(self._key),
            crypto_ciphers.modes.GCM(raw_nonce, tag),
        ).decryptor()
        try:
            return dec.update(body) + dec.finalize()
        except crypto_exceptions.InvalidTag:
            return None


def vrec_encode(fields: Sequence[Any], error_cls: type[Exception]) -> bytes:
    count = len(fields)
    if count > 0xFFFF:
        raise error_cls(f"vault: container: {count} fields exceeds the {0xFFFF} limit")
    parts: list[bytes] = [_VREC_HEADER.pack(b"VREC", 0x01, count)]
    for f in fields:
        name = f.name.encode("utf-8")
        if len(name) > 0xFFFF:
            raise error_cls(f"vault: container: field name {f.name!r} is too long")
        data = f.data
        if len(data) > 0xFFFFFFFF:
            raise error_cls(f"vault: container: field {f.name!r} value is too long")
        parts.append(_U16.pack(len(name)))
        parts.append(name)
        parts.append(_BB_U32.pack(int(f.type), 1 if f.encrypted else 0, len(data)))
        parts.append(data)
    return b"".join(parts)


def vrec_decode(
    data: bytes,
    type_map: tuple[Any, ...],
    invalid_type: Any,
    field_cls: type[Any],
    error_cls: type[Exception],
) -> list[Any]:
    total = len(data)
    if total < 7:
        raise error_cls(f"vault: container: {total} bytes is shorter than the header")
    if data[0:4] != b"VREC":
        raise error_cls(f"vault: container: bad magic {data[0:4]!r}")
    if data[4] != 0x01:
        raise error_cls(f"vault: container: unsupported format 0x{data[4]:02x}")
    count = _U16.unpack_from(data, 5)[0]
    out: list[Any] = []
    off = 7
    mv = memoryview(data)
    for i in range(count):
        if off + 2 > total:
            raise error_cls(f"vault: container: truncated at field {i} name length")
        nlen = _U16.unpack_from(mv, off)[0]
        off += 2
        if off + nlen > total:
            raise error_cls(f"vault: container: truncated at field {i} name")
        name_end = off + nlen
        name = bytes(mv[off:name_end]).decode("utf-8", "replace")
        off = name_end
        if off + 2 > total:
            raise error_cls(f"vault: container: truncated at field {i} header")
        tcode = data[off]
        flags = data[off + 1]
        off += 2
        if off + 4 > total:
            raise error_cls(f"vault: container: truncated at field {i} value length")
        vlen = struct.unpack_from(">I", mv, off)[0]
        off += 4
        if off + vlen > total:
            raise error_cls(f"vault: container: truncated at field {i} value")
        val_end = off + vlen
        val = bytes(mv[off:val_end])
        off = val_end
        typ = type_map[tcode] if tcode < len(type_map) else invalid_type
        out.append(field_cls(name=name, type=typ, encrypted=bool(flags & 1), data=val))
    return out

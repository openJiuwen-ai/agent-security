# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Sound regex AST literal extractor for Aho-Corasick multi-pattern prefiltering.

Every returned literal list ``[L_1, ..., L_k]`` satisfies the mathematical
soundness invariant:

    ``re.search(pattern, text, flags) is not None``  ==>
    at least one ``L_i`` occurs as a substring of ``text`` (respecting case flag).

Under Unicode ``re.IGNORECASE`` (without ``re.ASCII``), Python's ``re`` engine
matches certain ASCII letters against non-ASCII code points (such as ``i`` with
``U+0130``/``U+0131``, ``s`` with ``U+017F``, and ``k`` with ``U+212A``). This
module accounts for those cross-ASCII equivalences in both directions so
prefiltering never drops a match that ``re`` would accept.
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Any

try:
    import re._parser as _sre_parse  # Python 3.11+
except ImportError:  # pragma: no cover
    import sre_parse as _sre_parse  # type: ignore[no-redef]

try:
    import re._casefix as _sre_casefix  # Python 3.11+
except ImportError:  # pragma: no cover
    _sre_casefix = None

_MAX_BRANCH_LITERALS = 128
_MAX_IN_EXPAND = 10
_MAX_PRODUCT_EXPAND = 8


@lru_cache(maxsize=1)
def _cross_ascii_ic_tables() -> tuple[frozenset[str], frozenset[int]]:
    """Return ``(ascii_chars_matching_non_ascii, non_ascii_codepoints_matching_ascii)``.

    Computed against the active Python ``re`` engine so soundness tracks the
    runtime's exact Unicode ``re.IGNORECASE`` semantics.
    """
    candidates: set[int] = {0x0130, 0x0131, 0x017F, 0x212A}
    if _sre_casefix is not None:
        extra = getattr(_sre_casefix, "_EXTRA_CASES", {})
        for key_cp, targets in extra.items():
            if key_cp < 128:
                for tgt in targets:
                    if tgt >= 128:
                        candidates.add(tgt)
            else:
                if any(tgt < 128 for tgt in targets):
                    candidates.add(key_cp)

    ascii_letters = [chr(code) for code in range(128) if chr(code).isalpha()]
    ascii_with_non_ascii: set[str] = set()
    non_ascii_matching_ascii: set[int] = set()
    for cp in candidates:
        ch = chr(cp)
        for letter in ascii_letters:
            if re.fullmatch(letter, ch, re.IGNORECASE):
                non_ascii_matching_ascii.add(cp)
                ascii_with_non_ascii.add(letter)
                ascii_with_non_ascii.add(letter.lower())
                ascii_with_non_ascii.add(letter.upper())
    return frozenset(ascii_with_non_ascii), frozenset(non_ascii_matching_ascii)


def _subpattern_flags(
    ignore_case: bool,
    ascii_only: bool,
    add_flags: int,
    del_flags: int,
) -> tuple[bool, bool]:
    sub_ic = (ignore_case or bool(add_flags & re.IGNORECASE)) and not bool(
        del_flags & re.IGNORECASE
    )
    sub_ascii = (
        (ascii_only or bool(add_flags & re.ASCII))
        and not bool(del_flags & re.ASCII)
        and not bool(add_flags & re.UNICODE)
    )
    return sub_ic, sub_ascii


def _non_ascii_codepoint_matches_ascii(cp: int, unicode_ic: bool) -> bool:
    if not unicode_ic:
        return False
    _ascii_set, non_ascii_set = _cross_ascii_ic_tables()
    return cp in non_ascii_set


def _subpattern_requires_non_ascii(
    sub: Any,
    ignore_case: bool = False,
    ascii_only: bool = False,
) -> bool:
    """Return True if every match of ``sub`` MUST consume a char impossible on pure-ASCII text."""
    unicode_ic = ignore_case and not ascii_only
    _ascii_set, non_ascii_set = _cross_ascii_ic_tables() if unicode_ic else (frozenset(), frozenset())

    for op, av in sub:
        name = str(op)
        if name == "LITERAL":
            if av >= 128 and not _non_ascii_codepoint_matches_ascii(av, unicode_ic):
                return True
        elif name == "IN":
            is_neg = False
            all_strict_non_ascii = True
            has_any = False
            for iop, iav in av:
                iname = str(iop)
                if iname == "NEGATE":
                    is_neg = True
                    break
                has_any = True
                if iname == "LITERAL":
                    if iav < 128 or (unicode_ic and iav in non_ascii_set):
                        all_strict_non_ascii = False
                        break
                elif iname == "RANGE":
                    lo, hi = iav
                    if lo < 128 or (
                        unicode_ic and any(lo <= cp <= hi for cp in non_ascii_set)
                    ):
                        all_strict_non_ascii = False
                        break
                else:
                    all_strict_non_ascii = False
                    break
            if not is_neg and has_any and all_strict_non_ascii:
                return True
        elif name == "SUBPATTERN":
            _grp, add_flags, del_flags, inner = av
            sub_ic, sub_ascii = _subpattern_flags(ignore_case, ascii_only, add_flags, del_flags)
            if _subpattern_requires_non_ascii(inner, sub_ic, sub_ascii):
                return True
        elif name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            if av[0] >= 1 and _subpattern_requires_non_ascii(av[2], ignore_case, ascii_only):
                return True
        elif name == "BRANCH":
            branches = av[1]
            if branches and all(
                _subpattern_requires_non_ascii(b, ignore_case, ascii_only) for b in branches
            ):
                return True
        elif name == "ASSERT":
            _dir, inner = av
            if _subpattern_requires_non_ascii(inner, ignore_case, ascii_only):
                return True
    return False


def pattern_requires_non_ascii(pattern: str, flags: int = 0) -> bool:
    """Return True if a match of ``pattern`` is mathematically impossible on pure-ASCII text."""
    try:
        parsed = _sre_parse.parse(pattern, flags)
    except re.error:
        return False
    effective_flags = parsed.state.flags | flags
    ignore_case = bool(effective_flags & re.IGNORECASE)
    ascii_only = bool(effective_flags & re.ASCII)
    return _subpattern_requires_non_ascii(parsed, ignore_case, ascii_only)


def _char_is_safe_literal(ch: str, unicode_ic: bool, strict_unicode_ic: bool) -> bool:
    if not ch.isascii():
        return False
    if unicode_ic and strict_unicode_ic:
        ascii_set, _non_ascii_set = _cross_ascii_ic_tables()
        if ch in ascii_set:
            return False
    return True


def _expand_small_charclass(
    av: Any,
    *,
    unicode_ic: bool,
    strict_unicode_ic: bool,
) -> list[str] | None:
    """Expand a small positive ASCII character class (e.g. ``[3-9]`` or ``[baprs]``)."""
    chars: list[str] = []
    for item_op, item_av in av:
        name = str(item_op)
        if name == "NEGATE":
            return None
        if name == "LITERAL":
            ch = chr(item_av)
            if not _char_is_safe_literal(ch, unicode_ic, strict_unicode_ic):
                return None
            chars.append(ch)
        elif name == "RANGE":
            lo, hi = item_av
            if hi >= 128 or (hi - lo + 1) > _MAX_IN_EXPAND:
                return None
            for code in range(lo, hi + 1):
                ch = chr(code)
                if not _char_is_safe_literal(ch, unicode_ic, strict_unicode_ic):
                    return None
                chars.append(ch)
        else:
            return None
        if len(chars) > _MAX_IN_EXPAND:
            return None
    return chars if chars else None


def _extract_from_subpattern(
    sub: Any,
    ignore_case: bool,
    ascii_only: bool = False,
    *,
    strict_unicode_ic: bool = True,
) -> tuple[list[str] | None, bool]:
    """Return ``(required_literals_or_None, has_effective_ignore_case)``.

    Inspects a parsed ``SubPattern`` sequence and returns the highest-selectivity
    disjunction of required ASCII literals (longest minimum length, fewest
    alternatives). When ``strict_unicode_ic`` is True, characters that have
    non-ASCII ``re.IGNORECASE`` partners are excluded under Unicode ``IGNORECASE``
    so the resulting literals are sound for all Unicode inputs.
    """
    unicode_ic = ignore_case and not ascii_only
    best: list[str] | None = None
    best_score: tuple[int, int] = (-1, 0)

    def _consider(cands: list[str] | None) -> None:
        nonlocal best, best_score
        if not cands:
            return
        if any(not c or not c.isascii() for c in cands):
            return
        min_len = min(len(c) for c in cands)
        score = (min_len, -len(cands))
        if score > best_score:
            best = cands
            best_score = score

    active: list[str] | None = None

    def _flush_active() -> None:
        nonlocal active
        if active:
            _consider(active)
            active = None

    for op, av in sub:
        op_name = str(op)
        if op_name == "LITERAL":
            ch = chr(av)
            if _char_is_safe_literal(ch, unicode_ic, strict_unicode_ic):
                if active is None:
                    active = [ch]
                else:
                    active = [s + ch for s in active]
            else:
                _flush_active()
            continue

        if op_name == "IN":
            expanded = _expand_small_charclass(
                av,
                unicode_ic=unicode_ic,
                strict_unicode_ic=strict_unicode_ic,
            )
            if expanded is not None:
                if active is None:
                    if len(expanded) <= _MAX_PRODUCT_EXPAND:
                        active = list(expanded)
                        continue
                elif (
                    len(active[0]) < 4
                    and len(active) * len(expanded) <= _MAX_PRODUCT_EXPAND
                ):
                    active = [a + b for a in active for b in expanded]
                    continue
            _flush_active()
            continue

        _flush_active()

        if op_name == "SUBPATTERN":
            _grp, add_flags, del_flags, inner = av
            sub_ic, sub_ascii = _subpattern_flags(ignore_case, ascii_only, add_flags, del_flags)
            cands, _ = _extract_from_subpattern(
                inner,
                sub_ic,
                sub_ascii,
                strict_unicode_ic=strict_unicode_ic,
            )
            if cands is not None and sub_ic == ignore_case:
                _consider(cands)
        elif op_name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            min_r, _max_r, inner = av
            if min_r >= 1:
                cands, _ = _extract_from_subpattern(
                    inner,
                    ignore_case,
                    ascii_only,
                    strict_unicode_ic=strict_unicode_ic,
                )
                _consider(cands)
        elif op_name == "BRANCH":
            _none, branches = av
            merged: list[str] = []
            ok = True
            for br in branches:
                cands, _ = _extract_from_subpattern(
                    br,
                    ignore_case,
                    ascii_only,
                    strict_unicode_ic=strict_unicode_ic,
                )
                if not cands:
                    ok = False
                    break
                merged.extend(cands)
                if len(merged) > _MAX_BRANCH_LITERALS:
                    ok = False
                    break
            if ok and merged:
                seen: set[str] = set()
                uniq: list[str] = []
                for lit in merged:
                    key = lit.lower() if ignore_case else lit
                    if key not in seen:
                        seen.add(key)
                        uniq.append(lit)
                _consider(uniq)
        elif op_name == "ASSERT":
            _dir, inner = av
            cands, _ = _extract_from_subpattern(
                inner,
                ignore_case,
                ascii_only,
                strict_unicode_ic=strict_unicode_ic,
            )
            _consider(cands)

    _flush_active()
    return best, ignore_case


def _meets_length_policy(
    cands: list[str],
    min_literal_len: int,
    allow_rare_single_chars: frozenset[str],
) -> bool:
    min_len = min(len(c) for c in cands)
    return min_len >= min_literal_len or (
        min_len == 1 and all(c in allow_rare_single_chars for c in cands)
    )


def extract_required_literals(
    pattern: str,
    flags: int = 0,
    *,
    min_literal_len: int = 2,
    allow_rare_single_chars: frozenset[str] = frozenset({"@"}),
) -> tuple[list[str] | None, bool]:
    """Extract a disjunction of mandatory ASCII literals sound for ALL Unicode texts.

    Returns ``(literals_or_None, ignore_case)``.
    """
    try:
        parsed = _sre_parse.parse(pattern, flags)
    except re.error:
        return None, bool(flags & re.IGNORECASE)

    effective_flags = parsed.state.flags | flags
    ic = bool(effective_flags & re.IGNORECASE)
    ascii_only = bool(effective_flags & re.ASCII)
    cands, _ = _extract_from_subpattern(
        parsed,
        ic,
        ascii_only,
        strict_unicode_ic=True,
    )
    if not cands or not _meets_length_policy(cands, min_literal_len, allow_rare_single_chars):
        return None, ic
    return cands, ic


def extract_ascii_prefilter(
    pattern: str,
    flags: int = 0,
    *,
    min_literal_len: int = 2,
    allow_rare_single_chars: frozenset[str] = frozenset({"@"}),
) -> tuple[list[str] | None, bool, bool]:
    """Return ``(ascii_literals_or_None, ignore_case, needs_non_ascii_fallback)``.

    Soundness contract for callers:
    - On pure-ASCII inputs (``text.isascii()``): a regex match is impossible
      unless at least one returned ASCII literal matches ``text``.
    - On non-ASCII inputs: if ``needs_non_ascii_fallback`` is False, the ASCII
      literals remain unconditionally sound even on arbitrary Unicode inputs;
      if ``needs_non_ascii_fallback`` is True, the caller MUST also evaluate
      the full regex directly.
    """
    lits, ic = extract_required_literals(
        pattern,
        flags,
        min_literal_len=min_literal_len,
        allow_rare_single_chars=allow_rare_single_chars,
    )
    if lits is not None:
        return lits, ic, False

    try:
        parsed = _sre_parse.parse(pattern, flags)
    except re.error:
        return None, ic, False

    effective_flags = parsed.state.flags | flags
    ic = bool(effective_flags & re.IGNORECASE)
    ascii_only = bool(effective_flags & re.ASCII)

    if _subpattern_requires_non_ascii(parsed, ic, ascii_only):
        return [], ic, True

    # Under Unicode IGNORECASE, literals containing cross-ASCII chars (i/k/s)
    # are still 100% sound on pure-ASCII inputs as long as non-ASCII inputs fall
    # back to the standard regex engine.
    if ic and not ascii_only:
        ascii_only_cands, _ = _extract_from_subpattern(
            parsed,
            ic,
            ascii_only,
            strict_unicode_ic=False,
        )
        if ascii_only_cands and _meets_length_policy(
            ascii_only_cands, min_literal_len, allow_rare_single_chars
        ):
            return ascii_only_cands, ic, True

    # Check top-level BRANCH where every branch is either strictly non-ASCII or
    # has mandatory ASCII literals on pure-ASCII inputs.
    top = parsed
    while len(top) == 1 and str(top[0][0]) == "SUBPATTERN":
        _grp, add_flags, del_flags, inner = top[0][1]
        ic, ascii_only = _subpattern_flags(ic, ascii_only, add_flags, del_flags)
        top = inner
    if len(top) == 1 and str(top[0][0]) == "BRANCH":
        branches = top[0][1][1]
        ascii_lits: list[str] = []
        has_non_ascii_branch = False
        ok = True
        for br in branches:
            if _subpattern_requires_non_ascii(br, ic, ascii_only):
                has_non_ascii_branch = True
                continue
            cands, _ = _extract_from_subpattern(
                br,
                ic,
                ascii_only,
                strict_unicode_ic=False,
            )
            if not cands or not _meets_length_policy(
                cands, min_literal_len, allow_rare_single_chars
            ):
                ok = False
                break
            ascii_lits.extend(cands)
            if len(ascii_lits) > _MAX_BRANCH_LITERALS:
                ok = False
                break
        if ok and has_non_ascii_branch:
            seen: set[str] = set()
            uniq: list[str] = []
            for lit in ascii_lits:
                key = lit.lower() if ic else lit
                if key not in seen:
                    seen.add(key)
                    uniq.append(lit)
            return uniq, ic, True

    return None, ic, False

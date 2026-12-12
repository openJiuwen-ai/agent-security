# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Sound regex AST literal extractor for Aho-Corasick multi-pattern prefiltering.

Every returned literal list ``[L_1, ..., L_k]`` satisfies the mathematical
soundness invariant:

    ``re.search(pattern, text) is not None``  ==>
    at least one ``L_i`` occurs as a substring of ``text`` (respecting case flag).

If no mandatory ASCII literal can be proven, returns ``None`` so the caller runs
the regex unconditionally (zero false negatives).
"""

from __future__ import annotations

import re

try:
    import re._parser as _sre_parse  # Python 3.11+
except ImportError:  # pragma: no cover
    import sre_parse as _sre_parse  # type: ignore[no-redef]

_MAX_BRANCH_LITERALS = 128
_MAX_IN_EXPAND = 10
_MAX_PRODUCT_EXPAND = 8


def _subpattern_requires_non_ascii(sub: Any) -> bool:
    """Return True if every match of ``sub`` MUST contain at least one non-ASCII char."""
    for op, av in sub:
        name = str(op)
        if name == "LITERAL" and av >= 128:
            return True
        if name == "IN":
            # Positive char class where every member is >= 128
            is_neg = False
            all_non_ascii = True
            has_any = False
            for iop, iav in av:
                iname = str(iop)
                if iname == "NEGATE":
                    is_neg = True
                    break
                has_any = True
                if iname == "LITERAL":
                    if iav < 128:
                        all_non_ascii = False
                        break
                elif iname == "RANGE":
                    if iav[0] < 128:
                        all_non_ascii = False
                        break
                else:
                    all_non_ascii = False
                    break
            if not is_neg and has_any and all_non_ascii:
                return True
        elif name == "SUBPATTERN":
            if _subpattern_requires_non_ascii(av[3]):
                return True
        elif name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            if av[0] >= 1 and _subpattern_requires_non_ascii(av[2]):
                return True
        elif name == "BRANCH":
            branches = av[1]
            if branches and all(_subpattern_requires_non_ascii(b) for b in branches):
                return True
    return False


def pattern_requires_non_ascii(pattern: str, flags: int = 0) -> bool:
    """Return True if a match of ``pattern`` is mathematically impossible on pure-ASCII text."""
    try:
        parsed = _sre_parse.parse(pattern, flags)
    except re.error:
        return False
    return _subpattern_requires_non_ascii(parsed)


def _expand_small_charclass(av: Any) -> list[str] | None:
    """Expand a small positive ASCII character class (e.g. ``[3-9]`` or ``[baprs]``)."""
    chars: list[str] = []
    for item_op, item_av in av:
        name = str(item_op)
        if name == "NEGATE":
            return None
        if name == "LITERAL":
            ch = chr(item_av)
            if not ch.isascii():
                return None
            chars.append(ch)
        elif name == "RANGE":
            lo, hi = item_av
            if hi >= 128 or (hi - lo + 1) > _MAX_IN_EXPAND:
                return None
            for code in range(lo, hi + 1):
                chars.append(chr(code))
        else:
            return None
        if len(chars) > _MAX_IN_EXPAND:
            return None
    return chars if chars else None


def _extract_from_subpattern(
    sub: Any,
    ignore_case: bool,
) -> tuple[list[str] | None, bool]:
    """Return ``(required_literals_or_None, has_effective_ignore_case)``.

    Inspects a parsed ``SubPattern`` sequence and returns the highest-selectivity
    disjunction of required ASCII literals (longest minimum length, fewest
    alternatives).
    """
    best: list[str] | None = None
    best_score: tuple[int, int] = (-1, 0)

    def _consider(cands: list[str] | None) -> None:
        nonlocal best, best_score
        if not cands:
            return
        # Ensure all literals are non-empty ASCII so C++ ASCII case-folding is 100% sound.
        if any(not c or not c.isascii() for c in cands):
            return
        min_len = min(len(c) for c in cands)
        score = (min_len, -len(cands))
        if score > best_score:
            best = cands
            best_score = score

    # Track active product of adjacent literal / small-IN tokens (e.g. `1[3-9]`, `xox[baprs]-`).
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
            if ch.isascii():
                if active is None:
                    active = [ch]
                else:
                    active = [s + ch for s in active]
            else:
                _flush_active()
            continue

        if op_name == "IN":
            expanded = _expand_small_charclass(av)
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
            # (group, add_flags, del_flags, subpattern)
            _grp, add_flags, del_flags, inner = av
            sub_ic = (ignore_case or bool(add_flags & re.IGNORECASE)) and not bool(
                del_flags & re.IGNORECASE
            )
            cands, _ = _extract_from_subpattern(inner, sub_ic)
            # Only safe to lift up if case-sensitivity matches caller's matcher
            if cands is not None and sub_ic == ignore_case:
                _consider(cands)
        elif op_name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            min_r, _max_r, inner = av
            if min_r >= 1:
                cands, _ = _extract_from_subpattern(inner, ignore_case)
                _consider(cands)
        elif op_name == "BRANCH":
            _none, branches = av
            merged: list[str] = []
            ok = True
            for br in branches:
                cands, _ = _extract_from_subpattern(br, ignore_case)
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
            # Positive lookahead/lookbehind (?=...) / (?<=...) MUST match!
            _dir, inner = av
            cands, _ = _extract_from_subpattern(inner, ignore_case)
            _consider(cands)

    _flush_active()
    return best, ignore_case


def extract_required_literals(
    pattern: str,
    flags: int = 0,
    *,
    min_literal_len: int = 2,
    allow_rare_single_chars: frozenset[str] = frozenset({"@"}),
) -> tuple[list[str] | None, bool]:
    """Extract a sound disjunction of mandatory ASCII literals from ``pattern``.

    Returns ``(literals_or_None, ignore_case)``.
    """
    try:
        parsed = _sre_parse.parse(pattern, flags)
    except re.error:
        return None, bool(flags & re.IGNORECASE)

    effective_flags = parsed.state.flags | flags
    ic = bool(effective_flags & re.IGNORECASE)
    cands, _ = _extract_from_subpattern(parsed, ic)
    if not cands:
        return None, ic

    min_len = min(len(c) for c in cands)
    if min_len < min_literal_len and not (
        min_len == 1 and all(c in allow_rare_single_chars for c in cands)
    ):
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

    Handles hybrid patterns (like invisible-control-char rules) whose branches
    are EITHER strictly non-ASCII OR have mandatory ASCII literals: on pure-ASCII
    inputs, only the ASCII literals can match; on non-ASCII inputs, the caller
    also runs the regex via ``needs_non_ascii_fallback``.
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

    if _subpattern_requires_non_ascii(parsed):
        return [], ic, True

    # Check top-level BRANCH where every branch is either non-ASCII-only or has ASCII literals
    top = parsed
    while len(top) == 1 and str(top[0][0]) == "SUBPATTERN":
        top = top[0][1][3]
    if len(top) == 1 and str(top[0][0]) == "BRANCH":
        branches = top[0][1][1]
        ascii_lits: list[str] = []
        has_non_ascii_branch = False
        ok = True
        for br in branches:
            if _subpattern_requires_non_ascii(br):
                has_non_ascii_branch = True
                continue
            cands, _ = _extract_from_subpattern(br, ic)
            if not cands:
                ok = False
                break
            min_l = min(len(c) for c in cands)
            if min_l < min_literal_len and not (
                min_l == 1 and all(c in allow_rare_single_chars for c in cands)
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


# Avoid importing typing.Any at module top only to keep startup tiny.
from typing import Any

"""Finding deduplication helper.

§coverage: regex and semgrep rule sets intentionally overlap — the same code
point often matches both a regex rule and a semgrep rule (e.g. ``shell=True``
matches ``regex-rce-subprocess-shell-true`` AND ``python-rce-subprocess-shell-true``).
Without dedup the validators receive duplicate findings, waste LLM calls
verifying the same evidence twice, and the summary risk score double-counts
the same risk.

This helper collapses findings that point to the same source location
(`file_path` + `line_number`) AND the same matched evidence text. The first
occurrence wins; subsequent duplicates are dropped. ``refers_to`` and
``rule_id`` from dropped duplicates are merged into the survivor so the
validator can still trace all originating rule_ids.
"""

from __future__ import annotations

from security_skill_scan.core.types import Finding


def dedup_findings(findings: list[Finding]) -> list[Finding]:
    """Deduplicate findings by ``(file_path, line_number, evidence)``.

    Findings with the same file path, line number, and evidence text are
    considered duplicates (the same source location matched by multiple
    rules). The first occurrence is kept; later duplicates are dropped.

    The survivor's ``refers_to`` tuple is extended with the dropped finding's
    ``rule_id`` so downstream consumers can still see every rule that fired
    at that location. ``Finding`` is frozen, so the survivor is rebuilt with
    the merged ``refers_to``.

    Args:
        findings: Findings to dedup (order preserved for survivors).

    Returns:
        A new list with duplicates collapsed. Empty input → empty output.
    """
    if not findings:
        return []

    seen: dict[tuple[str | None, int | None, str | None], int] = {}
    out: list[Finding] = []
    for f in findings:
        key = (f.file_path, f.line_number, f.evidence)
        idx = seen.get(key)
        if idx is None:
            seen[key] = len(out)
            out.append(f)
        else:
            survivor = out[idx]
            # Merge the duplicate's source chain into survivor.refers_to.
            merged_refs = tuple(
                dict.fromkeys(
                    rid
                    for rid in (*survivor.refers_to, *f.refers_to, f.rule_id)
                    if rid
                )
            )
            # Finding is frozen — rebuild with extended refers_to.
            out[idx] = Finding(
                rule_id=survivor.rule_id,
                severity=survivor.severity,
                confidence=survivor.confidence,
                file_path=survivor.file_path,
                line_number=survivor.line_number,
                evidence=survivor.evidence,
                refers_to=merged_refs,
                verdict=survivor.verdict,
                risk_point=survivor.risk_point,
                stage=survivor.stage,
                category=survivor.category or f.category,
            )
    return out

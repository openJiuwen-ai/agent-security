"""Coverage-gap findings — direct signals for incomplete analysis.

§coverage: when a stage cannot analyse its input *fully* (the prompt was too
big, the validator's evidence was clipped), the absence of a finding is not
evidence of the absence of risk.  Silently returning fewer findings makes an
unscanned skill indistinguishable from a clean one, so the gap itself is
emitted as a **direct** finding:

* ``verdict`` is ``None``  → no validator can suppress it (the whole point is
  that the analysis did not finish);
* it carries a **score floor** (``0.30``) so a partially-completed scan can
  never look *clean*; under the bundled thresholds that lands in ``low``, not
  ``medium`` — a stricter floor is a scoring-policy choice, not a bug fix;
* it uses a dedicated pseudo-stage (:data:`COVERAGE_GAP_STAGE`) so its
  provenance stays honest — it is not the output of a content scanner and
  must not be attributed to one.  ``configs/summary.yaml`` maps the
  pseudo-stage into the ``integrity`` bucket, next to the other
  "what could not be read" findings.

Two mechanisms produce these findings today:

* **prompt truncation** — an LLM stage had to trim the content it sent to
  the model (see :func:`fit_parts_to_budget`);
* **evidence truncation** — a validator's ``reason`` was longer than the
  limit and had to be clipped (the verdict itself is preserved).

The severity/confidence of a coverage-gap finding are *floors*, not claims
about the underlying risk: they say "this was not fully analysed", and they
never exceed the severity of the finding they are attached to.
"""

from __future__ import annotations

from collections.abc import Sequence

from security_skill_scan.core.types import Finding, Severity

COVERAGE_GAP_STAGE = "coverage_gap"
"""Pseudo-stage name carried by every coverage-gap finding."""

MIN_COVERAGE_GAP_RISK = 0.30
"""Risk floor for coverage-gap findings.

The bundled ``medium`` threshold is ``0.35`` (``summary.yaml``), so a gap on
its own scores ``low`` even though its severity is raised to ``medium``.
Raising this floor to ``0.35`` would put every gap in the ``medium`` bucket;
that changes how results are ranked, so it is left as an operator decision.
"""

DEFAULT_COVERAGE_GAP_SEVERITY: Severity = "medium"
"""Severity assigned to a coverage gap with no attached finding."""

_SEVERITY_ORDER: tuple[Severity, ...] = ("none", "low", "medium", "high", "critical")
"""Severity ranking used to raise a severity to a floor."""


def severity_weight(severity: str) -> float:
    """Return the live severity weight for *severity*.

    Read from the active summary config (the same table the risk formula
    uses) so a coverage-gap floor can never drift from the scoring rules.
    The import is deferred to call time to keep this module free of import
    cycles.
    """
    from security_skill_scan.stages.summary_stage import SEVERITY_WEIGHT

    return SEVERITY_WEIGHT.get(severity, 0.0)


def floor_severity(
    severity: str,
    floor: Severity = DEFAULT_COVERAGE_GAP_SEVERITY,
) -> Severity:
    """Return *severity* raised to at least *floor*.

    Unknown severity strings are mapped to the floor rather than passed
    through — a coverage gap must never end up with an unscored severity.
    """
    try:
        current = _SEVERITY_ORDER.index(severity)  # type: ignore[arg-type]
    except ValueError:
        return floor
    target = _SEVERITY_ORDER.index(floor)
    return _SEVERITY_ORDER[max(current, target)]


def make_coverage_gap_finding(
    *,
    rule_id: str,
    risk_point: str,
    evidence: str,
    severity: str = DEFAULT_COVERAGE_GAP_SEVERITY,
    confidence: float = 0.6,
    file_path: str | None = None,
    line_number: int | None = None,
    stage: str = COVERAGE_GAP_STAGE,
    min_risk: float = MIN_COVERAGE_GAP_RISK,
) -> Finding:
    """Build a direct coverage-gap finding with a risk floor.

    Args:
        rule_id: Stable identifier, e.g. ``coverage_gap.llm_tp4.prompt_truncated``.
        risk_point: Human-readable description of the gap.
        evidence: What exactly was dropped / clipped.
        severity: Severity of the finding the gap is attached to.  Raised to
            at least ``medium``.
        confidence: Confidence attached to the gap.  Raised when needed so
            that ``confidence * severity_weight >= min_risk``.
        file_path: Optional file the gap is anchored to.
        line_number: Optional line the gap is anchored to.
        stage: Pseudo-stage name (see :data:`COVERAGE_GAP_STAGE`).
        min_risk: Minimum risk contribution.

    Returns:
        A :class:`Finding` with ``verdict=None`` (never suppressible) and a
        severity/confidence pair that scores at least *min_risk*.
    """
    sev = floor_severity(severity)
    weight = severity_weight(sev)
    conf = float(confidence)
    if weight > 0.0:
        if conf * weight < min_risk:
            conf = min(1.0, min_risk / weight)
    else:
        # No weight configured for this severity — fall back to a plain
        # confidence floor so the finding still carries a non-zero score.
        conf = min(1.0, max(conf, min_risk))
    return Finding(
        rule_id=rule_id,
        severity=sev,
        confidence=round(conf, 4),
        file_path=file_path,
        line_number=line_number,
        evidence=evidence,
        verdict=None,
        risk_point=risk_point,
        stage=stage,
    )


# ─── Prompt-budget fitting ──────────────────────────────────────────────────

_MARKER_RESERVE = 512
"""Chars reserved for the truncation marker while fitting parts to a budget."""

_MARKER_PREFIX = "[CONTENT TRUNCATED]"


def _truncation_marker(prefix: str, omitted: Sequence[str]) -> str:
    """Build the marker naming the omitted parts."""
    listed = ", ".join(omitted)
    return (
        f"{prefix} {len(omitted)} file(s) omitted from this prompt because of "
        f"the prompt-size budget: {listed}"
    )


def fit_parts_to_budget(
    parts: Sequence[tuple[str, str]],
    budget_chars: int,
    *,
    marker_prefix: str = _MARKER_PREFIX,
) -> tuple[str, list[str]]:
    """Join ``(label, text)`` parts so the result fits *budget_chars*.

    Whole parts are kept in their original order.  A part that does not fit
    is dropped **entirely** rather than cut in half: handing an LLM half a
    source file produces a worse verdict than handing it none.  The dropped
    parts are named in an explicit marker so the model knows the view it
    received is partial (and so the gap can be reported upstream).

    Args:
        parts: ``(label, text)`` pairs, in the order they should appear.
        budget_chars: Maximum length of the returned text.  ``<= 0`` returns
            just the marker.
        marker_prefix: Prefix of the truncation marker.

    Returns:
        ``(rendered_text, omitted_labels)``.
    """
    if not parts:
        return "", []

    def _select(limit: int) -> list[bool]:
        selected: list[bool] = []
        used = 0
        for _label, text in parts:
            cost = len(text) + (2 if any(selected) else 0)
            if used + cost > limit:
                selected.append(False)
                continue
            selected.append(True)
            used += cost
        return selected

    # Only reserve room for the truncation marker when something is actually
    # dropped: when every part fits, no marker is rendered and the parts may
    # use the full budget.
    keep = _select(budget_chars)
    if not all(keep):
        keep = _select(max(0, budget_chars - _MARKER_RESERVE))

    # A single part larger than the whole budget used to make ``keep`` all
    # false, so the rendered prompt was just a marker (or, with budget 0, an
    # empty string).  The caller then sent an empty prompt and lost all
    # coverage.  Keep a truncated prefix of the first part instead: partial
    # evidence is still evidence, and the omitted labels make the loss
    # explicit.
    if parts and not any(keep):
        first_label, first_text = parts[0]
        omitted = [f"{first_label} (partial)"]
        omitted.extend(label for label, _ in parts[1:])
        marker = _truncation_marker(marker_prefix, omitted)
        body_budget = max(0, budget_chars - len(marker) - 2)
        body = first_text[:body_budget]
        rendered = f"{body}\n\n{marker}" if marker else body
        if len(rendered) > budget_chars:
            rendered = rendered[:budget_chars]
        return rendered, omitted

    def _render() -> tuple[str, list[str]]:
        omitted = [label for (label, _), k in zip(parts, keep) if not k]
        body = "\n\n".join(text for (_label, text), k in zip(parts, keep) if k)
        if not omitted:
            return body, omitted
        marker = _truncation_marker(marker_prefix, omitted)
        return f"{body}\n\n{marker}", omitted

    rendered, omitted = _render()
    # The marker itself can exceed the reserve — drop trailing parts until
    # the whole block fits.
    while len(rendered) > budget_chars and any(keep):
        for idx in range(len(keep) - 1, -1, -1):
            if keep[idx]:
                keep[idx] = False
                break
        rendered, omitted = _render()
    if len(rendered) > budget_chars:
        rendered = rendered[:budget_chars]
    return rendered, omitted


__all__ = [
    "COVERAGE_GAP_STAGE",
    "DEFAULT_COVERAGE_GAP_SEVERITY",
    "MIN_COVERAGE_GAP_RISK",
    "fit_parts_to_budget",
    "floor_severity",
    "make_coverage_gap_finding",
    "severity_weight",
]

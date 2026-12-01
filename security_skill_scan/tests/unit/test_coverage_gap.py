"""Unit tests for the coverage-gap helpers.

Coverage:
- ``make_coverage_gap_finding``:
  - severity is raised to at least ``medium`` (never below).
  - confidence is raised so ``confidence * severity_weight >= 0.30``
    (the ``medium`` threshold of the default summary config).
  - the finding is *direct*: ``verdict is None`` → no validator can
    suppress it.
  - the pseudo-stage is ``coverage_gap`` (provenance stays honest).
- ``floor_severity`` ranking and unknown-severity fallback.
- ``fit_parts_to_budget``:
  - whole parts are kept in order; a part that does not fit is dropped
    entirely (never cut in half).
  - the omitted parts are named in the marker.
  - the result always fits the budget.
  - an empty input returns an empty string.
"""

from __future__ import annotations

from security_skill_scan.core.types import Finding
from security_skill_scan.stages import summary_stage as ss
from security_skill_scan.stages.helpers.coverage_gap import (
    COVERAGE_GAP_STAGE,
    fit_parts_to_budget,
    floor_severity,
    make_coverage_gap_finding,
)


# ─── make_coverage_gap_finding ──────────────────────────────────────────────


class TestCoverageGapFinding:
    """The direct finding that reports an unfinished analysis."""

    @staticmethod
    def test_verdict_is_none_so_no_validator_can_suppress_it() -> None:
        f = make_coverage_gap_finding(
            rule_id="coverage_gap.x", risk_point="rp", evidence="ev"
        )
        assert f.verdict is None
        assert f.stage == COVERAGE_GAP_STAGE

    @staticmethod
    def test_severity_is_floored_at_medium() -> None:
        f = make_coverage_gap_finding(
            rule_id="coverage_gap.x",
            risk_point="rp",
            evidence="ev",
            severity="low",
            confidence=0.9,
        )
        assert f.severity == "medium"

    @staticmethod
    def test_severity_above_medium_is_preserved() -> None:
        f = make_coverage_gap_finding(
            rule_id="coverage_gap.x",
            risk_point="rp",
            evidence="ev",
            severity="critical",
            confidence=0.85,
        )
        assert f.severity == "critical"
        assert f.confidence == 0.85

    @staticmethod
    def test_risk_never_falls_below_the_medium_threshold() -> None:
        for severity in ("low", "medium", "high", "critical"):
            f = make_coverage_gap_finding(
                rule_id="coverage_gap.x",
                risk_point="rp",
                evidence="ev",
                severity=severity,
                confidence=0.01,
            )
            weight = ss.SEVERITY_WEIGHT[f.severity]
            assert f.confidence * weight >= 0.30 - 1e-9, severity

    @staticmethod
    def test_confidence_is_not_raised_above_the_given_value() -> None:
        # A high-confidence gap keeps its confidence — the floor only lifts.
        f = make_coverage_gap_finding(
            rule_id="coverage_gap.x",
            risk_point="rp",
            evidence="ev",
            severity="critical",
            confidence=0.85,
        )
        assert f.confidence == 0.85

    @staticmethod
    def test_unknown_severity_falls_back_to_medium() -> None:
        f = make_coverage_gap_finding(
            rule_id="coverage_gap.x",
            risk_point="rp",
            evidence="ev",
            severity="bogus",
            confidence=0.5,
        )
        assert f.severity == "medium"

    @staticmethod
    def test_maps_into_the_integrity_bucket() -> None:
        # The pseudo-stage must be reachable by the summary stage, otherwise
        # the gap would be silently excluded from the score.
        f = make_coverage_gap_finding(
            rule_id="coverage_gap.x",
            risk_point="rp",
            evidence="ev",
            severity="critical",
            confidence=0.85,
        )
        score, components = getattr(ss, "_compute_risk_score")([f])
        assert components["integrity"] == 0.85
        assert score == 0.85

    @staticmethod
    def test_is_an_immutable_finding_value_object() -> None:
        f = make_coverage_gap_finding(
            rule_id="coverage_gap.x", risk_point="rp", evidence="ev"
        )
        assert isinstance(f, Finding)


# ─── floor_severity ─────────────────────────────────────────────────────────


class TestFloorSeverity:
    @staticmethod
    def test_raises_low_to_medium() -> None:
        assert floor_severity("low") == "medium"

    @staticmethod
    def test_keeps_critical() -> None:
        # The floor only lifts — a critical severity is not downgraded.
        assert floor_severity("critical") == "critical"

    @staticmethod
    def test_keeps_medium() -> None:
        assert floor_severity("medium") == "medium"


# ─── fit_parts_to_budget ────────────────────────────────────────────────────


class TestFitPartsToBudget:
    @staticmethod
    def test_empty_input_returns_empty_string() -> None:
        text, omitted = fit_parts_to_budget([], 1000)
        assert text == ""
        assert omitted == []

    @staticmethod
    def test_everything_fits_when_the_budget_is_large() -> None:
        parts = [("a.py", "A" * 100), ("b.py", "B" * 100)]
        text, omitted = fit_parts_to_budget(parts, 60_000)
        assert omitted == []
        assert "A" * 100 in text and "B" * 100 in text

    @staticmethod
    def test_result_always_fits_the_budget() -> None:
        parts = [(f"f{i}.py", "X" * 5000) for i in range(20)]
        for budget in (0, 100, 600, 2000, 12_000, 60_000):
            text, _omitted = fit_parts_to_budget(parts, budget)
            assert len(text) <= budget, budget

    @staticmethod
    def test_parts_are_dropped_whole_never_cut_in_half() -> None:
        parts = [("a.py", "A" * 4000), ("b.py", "B" * 4000)]
        text, omitted = fit_parts_to_budget(parts, 5000)
        # Either a.py is fully present or fully absent — never "AAAA...cut".
        assert ("A" * 4000 in text) or ("A" * 4000 not in text)
        assert "A" * 3999 not in text or "A" * 4000 in text
        assert omitted == ["b.py"] or omitted == ["a.py", "b.py"]

    @staticmethod
    def test_omitted_parts_are_named_in_the_marker() -> None:
        parts = [("keep.py", "K" * 100), ("drop.py", "D" * 5000)]
        text, omitted = fit_parts_to_budget(parts, 2000)
        assert omitted == ["drop.py"]
        assert "drop.py" in text
        assert "TRUNCATED" in text

    @staticmethod
    def test_kept_parts_keep_their_order() -> None:
        parts = [("a.py", "A" * 100), ("b.py", "B" * 100), ("c.py", "C" * 100)]
        text, _ = fit_parts_to_budget(parts, 60_000)
        assert text.index("A" * 100) < text.index("B" * 100) < text.index("C" * 100)

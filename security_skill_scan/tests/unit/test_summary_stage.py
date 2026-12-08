"""Tests for SummaryStage (V14 risk-score algorithm).

Ported from jiuwenswarm audit_skill.py:cmd_aggregate.

Covers:
- SEVERITY_WEIGHT correctness (overridable via YAML)
- _compute_risk_score splits findings into YAML-driven buckets
- _map_severity applies thresholds (0.95 critical, 0.70 high, 0.30 medium)
- Per-bucket risk caps (overridable via YAML)
- Disagree verdicts excluded from score
- SummaryStage.run produces single summary.overall Finding
- YAML-driven summary configuration (buckets, caps, weights, thresholds)
- End-to-end with mock upstream
"""
from __future__ import annotations

from pathlib import Path

import pytest

from security_skill_scan.core.types import Finding, Severity, SkillContext
from security_skill_scan.stages import summary_stage as smod
from security_skill_scan.stages.summary_stage import (
    SEVERITY_WEIGHT,
    SummaryStage,
    _average_confidence,
    _compute_risk_score,
    _is_counted,
    _map_severity,
    configure_summary,
)


def _make_finding(
    severity: str = "critical",
    confidence: float = 0.9,
    stage: str = "code_validate",
    rule_id: str = "test.rule",
    verdict: str | None = "agree",
    file_path: str = "evil.py",
    line_number: int = 1,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,  # type: ignore[arg-type]
        confidence=confidence,
        file_path=file_path,
        line_number=line_number,
        stage=stage,
        risk_point="test risk",
        verdict=verdict,  # type: ignore[arg-type]
    )


class TestSeverityWeight:
    @staticmethod
    def test_weights_match_v14():
        assert SEVERITY_WEIGHT == {"critical": 1.0, "high": 0.8, "medium": 0.5, "low": 0.2}

    @staticmethod
    def test_weight_for_unknown_severity_is_zero():
        from security_skill_scan.stages.summary_stage import _severity_weight

        assert _severity_weight("none") == 0.0
        assert _severity_weight("unknown") == 0.0


class TestIsCounted:
    @staticmethod
    def test_counted_when_severity_not_none():
        assert _is_counted(_make_finding(severity="critical")) is True

    @staticmethod
    def test_not_counted_when_severity_none():
        assert _is_counted(_make_finding(severity="none")) is False


class TestComputeRiskScore:
    @staticmethod
    def test_no_findings_returns_zero():
        score, components = _compute_risk_score([])
        assert score == 0.0
        assert components == {"validate": 0.0, "integrity": 0.0}

    @staticmethod
    def test_single_critical_validate():
        f = _make_finding(severity="critical", confidence=1.0, stage="code_validate")
        score, components = _compute_risk_score([f])
        assert components["validate"] == pytest.approx(1.0)
        assert score == 1.0

    @staticmethod
    def test_disagree_verdict_excluded():
        f_valid = _make_finding(
            severity="critical", confidence=1.0,
            stage="code_validate", verdict="agree",
        )
        f_disagree = _make_finding(
            severity="none", confidence=0.0,
            stage="code_validate", verdict="disagree",
        )
        score, components = _compute_risk_score([f_valid, f_disagree])
        assert components["validate"] == pytest.approx(1.0)

    @staticmethod
    def test_static_detector_does_not_count_without_validator_verdict():
        """Default config has only the ``validate`` bucket; stages that
        aren't mapped (``regex_code``, ``semgrep``, ``llm_discovery_*``,
        ``llm_tp4``) drop out of the score entirely unless re-bucketed
        via YAML.
        """
        f = _make_finding(
            severity="high", confidence=0.9,
            stage="regex_code", verdict=None,
        )
        score, components = _compute_risk_score([f])
        assert components == {"validate": 0.0, "integrity": 0.0}
        assert score == 0.0

    @staticmethod
    def test_llm_validate_is_also_in_validate_bucket():
        """Both ``code_validate`` and ``llm_validate`` map to ``validate``."""
        f_code = _make_finding(
            severity="high", confidence=0.5,
            stage="code_validate", verdict="agree",
        )
        f_llm = _make_finding(
            severity="high", confidence=0.8,
            stage="llm_validate", verdict="agree",
        )
        score, components = _compute_risk_score([f_code, f_llm])
        # max(0.5*0.8, 0.8*0.8) = 0.64
        assert components["validate"] == pytest.approx(0.64)
        assert score == pytest.approx(0.64)


class TestMapSeverity:
    @staticmethod
    @pytest.mark.parametrize("score,expected", [
        (0.95, "critical"),
        (1.00, "critical"),
        (0.96, "critical"),
        (0.94, "high"),
        (0.70, "high"),
        (0.80, "high"),
        (0.69, "medium"),
        (0.35, "medium"),
        (0.30, "low"),
        (0.50, "medium"),
        (0.29, "low"),
        (0.10, "low"),
        (0.0, "none"),
    ])
    def test_thresholds(score: float, expected: Severity):
        assert _map_severity(score) == expected


class TestAverageConfidence:
    @staticmethod
    def test_empty_returns_zero():
        assert _average_confidence([]) == 0.0

    @staticmethod
    def test_single():
        assert _average_confidence([_make_finding(confidence=0.8)]) == 0.8

    @staticmethod
    def test_multiple():
        findings = [
            _make_finding(confidence=0.6),
            _make_finding(confidence=0.9),
            _make_finding(confidence=0.3),
        ]
        assert _average_confidence(findings) == pytest.approx(0.6, rel=1e-3)


class TestSummaryStageRun:
    @staticmethod
    def test_no_upstream_returns_none():
        result = SummaryStage().run(ctx=None, upstream={})  # type: ignore[arg-type]
        assert len(result) == 1
        summary = result[0]
        assert summary.rule_id == "summary.overall"
        assert summary.severity == "none"
        assert summary.confidence == 0.0
        assert summary.stage == "summary"

    @staticmethod
    def test_disagree_only_returns_none():
        findings = [
            _make_finding(severity="critical", stage="code_validate", verdict="disagree"),
        ]
        result = SummaryStage().run(
            ctx=None,  # type: ignore[arg-type]
            upstream={"code_validate": findings},
        )
        summary = result[0]
        assert summary.severity == "none"
        assert "risk_score=0.0000" in (summary.evidence or "")

    @staticmethod
    def test_single_critical_validator_agree_gives_critical():
        f = _make_finding(
            severity="critical", confidence=1.0,
            stage="code_validate", verdict="agree",
        )
        result = SummaryStage().run(
            ctx=None,  # type: ignore[arg-type]
            upstream={"code_validate": [f]},
        )
        summary = result[0]
        assert summary.severity == "critical"
        assert "validate=1.000" in (summary.evidence or "")

    @staticmethod
    def test_both_validators_share_validate_bucket():
        f_code = _make_finding(
            severity="high", confidence=1.0,
            stage="code_validate", verdict="agree",
        )
        f_llm = _make_finding(
            severity="high", confidence=0.5,
            stage="llm_validate", verdict="agree",
        )
        result = SummaryStage().run(
            ctx=None,  # type: ignore[arg-type]
            upstream={"code_validate": [f_code], "llm_validate": [f_llm]},
        )
        summary = result[0]
        # max(1.0*0.8, 0.5*0.8) = 0.8 -> high
        assert summary.severity == "high"
        assert "validate=0.800" in (summary.evidence or "")


class TestCollectUpstream:
    """Tests for SummaryStage._collect_upstream."""

    @staticmethod
    def test_empty_upstream():
        result = getattr(SummaryStage, "_collect_upstream")({})
        assert result == []

    @staticmethod
    def test_multiple_keys_multiple_findings():
        f1 = _make_finding(rule_id="a", stage="alpha")
        f2 = _make_finding(rule_id="b", stage="beta")
        f3 = _make_finding(rule_id="c", stage="gamma")
        upstream = {
            "beta": [f2],
            "alpha": [f1],
            "gamma": [f3],
        }
        result = getattr(SummaryStage, "_collect_upstream")(upstream)
        assert result == [f1, f2, f3]

    @staticmethod
    def test_multiple_findings_per_key():
        f1 = _make_finding(rule_id="a", stage="x")
        f2 = _make_finding(rule_id="b", stage="x")
        f3 = _make_finding(rule_id="c", stage="y")
        upstream = {
            "y": [f3],
            "x": [f1, f2],
        }
        result = getattr(SummaryStage, "_collect_upstream")(upstream)
        assert result == [f1, f2, f3]

    @staticmethod
    def test_no_premature_dedup():
        """Same Finding (rule_id + file_path + line_number) may appear in
        multiple buckets; _collect_upstream must not deduplicate.
        """
        f_a = _make_finding(rule_id="dup.rule", stage="code_validate",
                            file_path="evil.py", line_number=42)
        f_b = _make_finding(rule_id="dup.rule", stage="llm_validate",
                            file_path="evil.py", line_number=42)
        upstream = {
            "code_validate": [f_a],
            "llm_validate": [f_b],
        }
        result = getattr(SummaryStage, "_collect_upstream")(upstream)
        assert len(result) == 2
        # Both findings present despite identical rule_id + file_path + line_number
        assert result[0].stage == "code_validate"
        assert result[1].stage == "llm_validate"


# ─── YAML-driven bucket configuration ──────────────────────────────────────


@pytest.fixture
def restore_summary_state():
    """Snapshot/restore the full module-level summary config around each test.

    Saves buckets, caps, stage→bucket map, fallback, severity weights, and
    risk thresholds (and restores them after the test runs, even on
    failure) so YAML-driven tests cannot leak state into each other or
    into the rest of the suite.
    """
    saved_buckets = dict(getattr(smod, "_ACTIVE_BUCKETS"))
    saved_caps = dict(getattr(smod, "_ACTIVE_CAPS"))
    saved_stage_to_bucket = dict(getattr(smod, "_STAGE_TO_BUCKET"))
    saved_fallback = getattr(smod, "_FALLBACK_BUCKET")
    saved_severity = dict(smod.SEVERITY_WEIGHT)
    saved_thresholds = getattr(smod, "_RISK_THRESHOLDS")
    try:
        yield
    finally:
        getattr(smod, "_ACTIVE_BUCKETS").clear()
        getattr(smod, "_ACTIVE_BUCKETS").update(saved_buckets)
        getattr(smod, "_ACTIVE_CAPS").clear()
        getattr(smod, "_ACTIVE_CAPS").update(saved_caps)
        getattr(smod, "_STAGE_TO_BUCKET").clear()
        getattr(smod, "_STAGE_TO_BUCKET").update(saved_stage_to_bucket)
        setattr(smod, "_FALLBACK_BUCKET", saved_fallback)
        smod.SEVERITY_WEIGHT.clear()
        smod.SEVERITY_WEIGHT.update(saved_severity)
        setattr(smod, "_RISK_THRESHOLDS", saved_thresholds)


class TestYamlDrivenBuckets:
    """Verify that _compute_risk_score adapts to the active bucket config.

    The active config is normally populated by ``configure_summary()`` from
    ``src/configs/summary.yaml``.  These tests swap in a custom config via a
    temporary YAML file to prove the algorithm has no hardcoded bucket
    names.
    """

    @staticmethod
    def test_yaml_rename_bucket_removes_old_key(tmp_path, restore_summary_state):
        yaml_path = tmp_path / "summary.yaml"
        yaml_path.write_text(
            "severity_weights:\n"
            "  critical: 1.0\n"
            "  high: 0.8\n"
            "  medium: 0.5\n"
            "  low: 0.2\n"
            "buckets:\n"
            "  declared_mismatch: [llm_tp4]\n"
            "  discovered: [llm_discovery_code, llm_discovery_text]\n"
            "  validate: [code_validate, llm_validate]\n"
            "fallback: \"\"\n"
        )
        configure_summary(yaml_path)
        f = _make_finding(severity="critical", confidence=1.0, stage="llm_tp4")
        _, components = _compute_risk_score([f])
        assert "tp4" not in components
        assert "declared_mismatch" in components

    @staticmethod
    def test_yaml_missing_fallback_resets_to_empty(
        tmp_path, restore_summary_state
    ):
        setattr(smod, "_FALLBACK_BUCKET", "stale")
        yaml_path = tmp_path / "summary.yaml"
        yaml_path.write_text(
            "buckets:\n"
            "  validate: [code_validate]\n"
        )
        configure_summary(yaml_path)
        assert getattr(smod, "_FALLBACK_BUCKET") == ""

    @staticmethod
    def test_yaml_scalar_stages_is_treated_as_single_stage(
        tmp_path, restore_summary_state
    ):
        yaml_path = tmp_path / "summary.yaml"
        yaml_path.write_text(
            "severity_weights:\n"
            "  critical: 1.0\n"
            "buckets:\n"
            "  validate: code_validate\n"
        )
        configure_summary(yaml_path)
        f = _make_finding(severity="critical", confidence=1.0, stage="code_validate")
        _, components = _compute_risk_score([f])
        assert components["validate"] == pytest.approx(1.0)

    @staticmethod
    def test_yaml_add_new_bucket_appears_in_components(
        tmp_path, restore_summary_state
    ):
        yaml_path = tmp_path / "summary.yaml"
        yaml_path.write_text(
            "severity_weights:\n"
            "  critical: 1.0\n"
            "buckets:\n"
            "  tp4: [llm_tp4]\n"
            "  discovered: [llm_discovery_code, llm_discovery_text]\n"
            "  validate: [code_validate, llm_validate]\n"
            "  custom_block:\n"
            "    stages: [my_custom_stage]\n"
            "    cap: 0.5\n"
            "fallback: \"\"\n"
        )
        configure_summary(yaml_path)
        f = _make_finding(severity="critical", confidence=1.0, stage="my_custom_stage")
        _, components = _compute_risk_score([f])
        assert "custom_block" in components
        assert components["custom_block"] == pytest.approx(0.5)

    @staticmethod
    def test_yaml_cap_overrides_default(tmp_path, restore_summary_state):
        yaml_path = tmp_path / "summary.yaml"
        yaml_path.write_text(
            "severity_weights:\n"
            "  critical: 1.0\n"
            "buckets:\n"
            "  tp4:\n"
            "    stages: [llm_tp4]\n"
            "    cap: 0.10\n"
            "  discovered: [llm_discovery_code, llm_discovery_text]\n"
            "  validate: [code_validate, llm_validate]\n"
            "fallback: \"\"\n"
        )
        configure_summary(yaml_path)
        f = _make_finding(severity="critical", confidence=1.0, stage="llm_tp4")
        score, components = _compute_risk_score([f])
        assert components["tp4"] == pytest.approx(0.10)
        assert score == pytest.approx(0.10)

    @staticmethod
    def test_yaml_list_form_uncapped_when_caps_section_absent(
        tmp_path, restore_summary_state
    ):
        """List-form buckets with no entry in ``caps:`` are uncapped (inf)."""
        yaml_path = tmp_path / "summary.yaml"
        yaml_path.write_text(
            "severity_weights:\n"
            "  critical: 1.0\n"
            "buckets:\n"
            "  tp4: [llm_tp4]\n"
            "  discovered: [llm_discovery_code, llm_discovery_text]\n"
            "  validate: [code_validate, llm_validate]\n"
            "fallback: \"\"\n"
        )
        configure_summary(yaml_path)
        f = _make_finding(severity="critical", confidence=1.0, stage="llm_tp4")
        _, components = _compute_risk_score([f])
        assert components["tp4"] == pytest.approx(1.0)

    @staticmethod
    def test_yaml_caps_section_applies_to_list_buckets(
        tmp_path, restore_summary_state
    ):
        """The top-level ``caps:`` section is the source of truth for caps
        on list-form buckets (replaces the previous Python-side defaults).
        """
        yaml_path = tmp_path / "summary.yaml"
        yaml_path.write_text(
            "severity_weights:\n"
            "  critical: 1.0\n"
            "buckets:\n"
            "  tp4: [llm_tp4]\n"
            "  discovered: [llm_discovery_code, llm_discovery_text]\n"
            "  validate: [code_validate, llm_validate]\n"
            "caps:\n"
            "  tp4: 0.30\n"
            "fallback: \"\"\n"
        )
        configure_summary(yaml_path)
        f = _make_finding(severity="critical", confidence=1.0, stage="llm_tp4")
        _, components = _compute_risk_score([f])
        assert components["tp4"] == pytest.approx(0.30)

    @staticmethod
    def test_evidence_adapts_to_renamed_buckets(tmp_path, restore_summary_state):
        yaml_path = tmp_path / "summary.yaml"
        yaml_path.write_text(
            "severity_weights:\n"
            "  critical: 1.0\n"
            "buckets:\n"
            "  mismatch: [llm_tp4]\n"
            "  validate: [code_validate, llm_validate]\n"
            "fallback: \"\"\n"
        )
        configure_summary(yaml_path)
        f = _make_finding(severity="critical", confidence=1.0, stage="llm_tp4")
        upstream = {"llm_tp4": [f]}
        finding = SummaryStage().run(_dummy_ctx(), upstream)[0]
        evidence = finding.evidence or ""
        assert "mismatch=" in evidence
        assert "tp4=" not in evidence


class TestSummaryConfidenceUsesScoredFindings:
    @staticmethod
    def test_avg_confidence_and_count_only_include_scored(
        tmp_path, restore_summary_state
    ):
        yaml_path = tmp_path / "summary.yaml"
        yaml_path.write_text(
            "severity_weights:\n"
            "  critical: 1.0\n"
            "risk_thresholds:\n"
            "  - [0.0, critical]\n"
            "buckets:\n"
            "  validate: [code_validate]\n"
            "fallback: \"\"\n"
        )
        configure_summary(yaml_path)
        upstream = {
            "code_validate": [
                _make_finding(confidence=0.9, verdict="agree"),
                _make_finding(confidence=0.99, verdict="disagree"),
                _make_finding(confidence=0.99, severity="none"),
            ],
            "unmapped": [_make_finding(confidence=0.99, stage="unmapped")],
        }
        finding = SummaryStage().run(_dummy_ctx(), upstream)[0]
        assert finding.confidence == pytest.approx(0.9)
        assert "1 counted finding(s)" in (finding.evidence or "")


class TestYamlDrivenSeverityWeights:
    """Verify that severity weights are read from the YAML config."""

    @staticmethod
    def test_yaml_weight_override_applies(tmp_path, restore_summary_state):
        yaml_path = tmp_path / "summary.yaml"
        yaml_path.write_text(
            "severity_weights:\n"
            "  critical: 0.5\n"
            "  high: 0.4\n"
            "  medium: 0.3\n"
            "  low: 0.1\n"
            "buckets:\n"
            "  validate: [code_validate, llm_validate]\n"
        )
        configure_summary(yaml_path)
        assert smod.SEVERITY_WEIGHT["critical"] == pytest.approx(0.5)
        assert smod.SEVERITY_WEIGHT["high"] == pytest.approx(0.4)
        # _compute_risk_score now uses the overridden weights.
        f = _make_finding(severity="critical", confidence=1.0, stage="code_validate")
        _, components = _compute_risk_score([f])
        assert components["validate"] == pytest.approx(0.5)

    @staticmethod
    def test_yaml_partial_override_does_not_merge_with_other_yaml(
        tmp_path, restore_summary_state
    ):
        """Without the project-default yaml loaded first, only yaml-stated
        weights are present.  There is no Python-side default to merge in.
        """
        yaml_path = tmp_path / "summary.yaml"
        yaml_path.write_text(
            "severity_weights:\n"
            "  critical: 0.42\n"
        )
        configure_summary(yaml_path)
        assert smod.SEVERITY_WEIGHT["critical"] == pytest.approx(0.42)
        assert "high" not in smod.SEVERITY_WEIGHT
        assert "medium" not in smod.SEVERITY_WEIGHT

    @staticmethod
    def test_yaml_invalid_weight_drops_entry(
        tmp_path, restore_summary_state
    ):
        """Uncoercible weights are silently dropped (entry absent from dict)."""
        yaml_path = tmp_path / "summary.yaml"
        yaml_path.write_text(
            "severity_weights:\n"
            "  critical: not_a_number\n"
        )
        configure_summary(yaml_path)
        assert "critical" not in smod.SEVERITY_WEIGHT


class TestYamlDrivenRiskThresholds:
    """Verify that risk-to-severity thresholds are read from the YAML config."""

    @staticmethod
    def test_yaml_thresholds_override_applies(tmp_path, restore_summary_state):
        yaml_path = tmp_path / "summary.yaml"
        yaml_path.write_text(
            "risk_thresholds:\n"
            "  - [0.80, critical]\n"
            "  - [0.50, high]\n"
            "  - [0.20, medium]\n"
        )
        configure_summary(yaml_path)
        assert getattr(smod, "_RISK_THRESHOLDS") == (
            (0.80, "critical"),
            (0.50, "high"),
            (0.20, "medium"),
        )
        # 0.85 → >= 0.80? yes → "critical"
        assert _map_severity(0.85) == "critical"
        # 0.65 → >= 0.80? no → >= 0.50? yes → "high"
        assert _map_severity(0.65) == "high"
        # 0.45 → >= 0.80? no → >= 0.50? no → >= 0.20? yes → "medium"
        assert _map_severity(0.45) == "medium"
        # 0.15 → < 0.20 → "low"
        assert _map_severity(0.15) == "low"

    @staticmethod
    def test_yaml_thresholds_sorted_descending_by_score(
        tmp_path, restore_summary_state
    ):
        """Order in the YAML doesn't matter; the active list is sorted."""
        yaml_path = tmp_path / "summary.yaml"
        yaml_path.write_text(
            "risk_thresholds:\n"
            "  - [0.30, medium]\n"
            "  - [0.95, critical]\n"
            "  - [0.70, high]\n"
        )
        configure_summary(yaml_path)
        assert getattr(smod, "_RISK_THRESHOLDS") == (
            (0.95, "critical"),
            (0.70, "high"),
            (0.30, "medium"),
        )

    @staticmethod
    def test_yaml_invalid_thresholds_loads_empty(
        tmp_path, restore_summary_state
    ):
        """Bad shape (e.g. non-list entry) → thresholds are empty (no
        Python-side defaults).
        """
        yaml_path = tmp_path / "summary.yaml"
        yaml_path.write_text(
            "risk_thresholds:\n"
            "  - just_a_string\n"
        )
        configure_summary(yaml_path)
        assert getattr(smod, "_RISK_THRESHOLDS") == getattr(
            smod, "_DEFAULT_RISK_THRESHOLDS"
        )

    @staticmethod
    def test_yaml_unknown_severity_in_threshold_loads_empty(
        tmp_path, restore_summary_state
    ):
        """Severity values not in the valid set cause the whole section to
        be dropped (no Python-side defaults to fall back on).
        """
        yaml_path = tmp_path / "summary.yaml"
        yaml_path.write_text(
            "risk_thresholds:\n"
            "  - [0.95, banana]\n"
        )
        configure_summary(yaml_path)
        assert getattr(smod, "_RISK_THRESHOLDS") == getattr(
            smod, "_DEFAULT_RISK_THRESHOLDS"
        )


class TestMissingYamlFallsBackToEmpty:
    """When the yaml config is missing/unreadable/unparseable, the module
    must load with empty state — no buckets, no severity weights, no
    thresholds.  This proves the yaml is the only source of truth.
    """

    @staticmethod
    def test_missing_path_loads_empty(
        tmp_path, restore_summary_state
    ):
        missing = tmp_path / "does_not_exist.yaml"
        configure_summary(missing)
        assert getattr(smod, "_ACTIVE_BUCKETS") == {}
        assert smod.SEVERITY_WEIGHT == {}
        assert getattr(smod, "_RISK_THRESHOLDS") == ()

    @staticmethod
    def test_unparseable_yaml_loads_empty(
        tmp_path, restore_summary_state
    ):
        bad = tmp_path / "summary.yaml"
        bad.write_text(": : :\n  - not: valid: yaml: :")
        configure_summary(bad)
        assert getattr(smod, "_ACTIVE_BUCKETS") == {}
        assert smod.SEVERITY_WEIGHT == {}
        assert getattr(smod, "_RISK_THRESHOLDS") == ()


class TestFullYamlConfig:
    """End-to-end: a complete ``summary.yaml`` overrides every tunable."""

    @staticmethod
    def test_full_config_produces_expected_summary(
        tmp_path, restore_summary_state
    ):
        yaml_path = tmp_path / "summary.yaml"
        yaml_path.write_text(
            "severity_weights:\n"
            "  critical: 0.9\n"
            "  high: 0.5\n"
            "  medium: 0.2\n"
            "  low: 0.1\n"
            "risk_thresholds:\n"
            "  - [0.80, critical]\n"
            "  - [0.40, high]\n"
            "  - [0.10, medium]\n"
            "buckets:\n"
            "  fast_track: [code_validate]\n"
            "  slow_track: [llm_validate]\n"
            "fallback: \"\"\n"
        )
        configure_summary(yaml_path)
        f_fast = _make_finding(
            severity="critical", confidence=1.0,
            stage="code_validate", verdict="agree",
        )
        f_slow = _make_finding(
            severity="high", confidence=1.0,
            stage="llm_validate", verdict="agree",
        )
        # fast: 1.0 * 0.9 = 0.9 → capped at 0.9 (no cap configured)
        # slow: 1.0 * 0.5 = 0.5
        # overall = max(0.9, 0.5) = 0.9 → critical (>= 0.80)
        finding = SummaryStage().run(
            _dummy_ctx(),
            {"code_validate": [f_fast], "llm_validate": [f_slow]},
        )[0]
        assert finding.severity == "critical"
        evidence = finding.evidence or ""
        assert "fast_track=0.900" in evidence
        assert "slow_track=0.500" in evidence


def _dummy_ctx():
    """Minimal SkillContext stub for SummaryStage.run()."""
    return SkillContext(
        skill_path=Path("/tmp/test"),
        files=[],
        raw_files={},
        chunks={},
        chunks_by_ext={},
        dir_hash="test",
        config=None,
    )

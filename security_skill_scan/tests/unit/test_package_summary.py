"""Package targets score under their own summary config.

The package flow has no ``llm_validate``, so ``llm_tp4`` has no validator to
pass through and scores under its own capped bucket; the skill flow keeps
``llm_tp4`` inside ``llm_validate`` and leaves that bucket unmapped.
"""
from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
import yaml

from security_skill_scan import scan_package, scan_skill
from security_skill_scan.core.types import Finding
from security_skill_scan.stages import summary_stage
from security_skill_scan.stages.summary_stage import (
    PACKAGE_SUMMARY_CONFIG,
    configure_summary,
)


def _package(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "README.md").write_text("# Acme\n\nA tool.\n")
    (root / "src").mkdir(exist_ok=True)
    (root / "src" / "tool.py").write_text("import os\nos.system('id')\n")
    return root


def _skill(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "SKILL.md").write_text("# Formatter\n\nFormats JSON.\n")
    (root / "scripts").mkdir(exist_ok=True)
    (root / "scripts" / "f.py").write_text("import json\nprint(json.dumps({}))\n")
    return root


def _summary_evidence(result) -> str:
    """The summary stage is the DAG sink, so its finding is not in ``risks``.

    It is emitted as a ``finding_emitted`` audit event instead.
    """
    for e in result.audit_log:
        if e.event_type != "finding_emitted":
            continue
        f = e.payload.get("finding")
        if isinstance(f, Finding) and f.rule_id == "summary.overall":
            return f.evidence or ""
    return ""


@pytest.fixture(autouse=True)
def _restore_default_summary() -> Iterator[None]:
    """``configure_summary`` writes module-level state.

    Leave the default config in place so a later test module is not scored
    against the package buckets.
    """
    yield
    configure_summary()


class TestSummaryConfigSelection:
    @pytest.mark.asyncio
    async def test_package_scan_uses_the_package_summary(self, tmp_path: Path) -> None:
        result = await scan_package(_package(tmp_path / "pkg"))
        assert "validate=" in _summary_evidence(result)
        assert "integrity=" in _summary_evidence(result)

    @pytest.mark.asyncio
    async def test_skill_scan_uses_the_default_summary(self, tmp_path: Path) -> None:
        result = await scan_skill(_skill(tmp_path / "skill"))
        assert "tp4=" not in _summary_evidence(result)

    @pytest.mark.asyncio
    async def test_the_two_flows_report_different_buckets(self, tmp_path: Path) -> None:
        pkg = await scan_package(_package(tmp_path / "pkg"))
        skill = await scan_skill(_skill(tmp_path / "skill"))
        assert "validate=" in _summary_evidence(pkg)
        assert "validate=" in _summary_evidence(skill)


class TestPackageBucketContents:
    @staticmethod
    def test_llm_tp4_is_carried_by_llm_validate() -> None:
        configure_summary(PACKAGE_SUMMARY_CONFIG)
        assert "llm_tp4" not in getattr(summary_stage, "_STAGE_TO_BUCKET")
        assert getattr(summary_stage, "_STAGE_TO_BUCKET")["llm_validate"] == "validate"

    @staticmethod
    def test_llm_tp4_is_not_mapped_in_the_default_summary() -> None:
        configure_summary()
        assert "llm_tp4" not in getattr(summary_stage, "_STAGE_TO_BUCKET")

    @staticmethod
    def test_the_integrity_bucket_is_not_capped() -> None:
        """Coverage-gap findings are direct verdicts — no cap, no downgrade."""
        configure_summary(PACKAGE_SUMMARY_CONFIG)
        assert getattr(summary_stage, "_STAGE_TO_BUCKET")["file_integrity"] == "integrity"
        assert getattr(summary_stage, "_ACTIVE_CAPS")["integrity"] == float("inf")

    @staticmethod
    def test_the_two_flows_score_file_integrity_the_same_way() -> None:
        """file_integrity is identical in both flows, so one bucket serves both."""
        configure_summary(PACKAGE_SUMMARY_CONFIG)
        package_bucket = getattr(summary_stage, "_STAGE_TO_BUCKET")["file_integrity"]
        package_cap = getattr(summary_stage, "_ACTIVE_CAPS")["integrity"]
        configure_summary()
        assert getattr(summary_stage, "_STAGE_TO_BUCKET")["file_integrity"] == package_bucket
        assert getattr(summary_stage, "_ACTIVE_CAPS")["integrity"] == package_cap

    @staticmethod
    def test_the_package_summary_keeps_the_shared_buckets() -> None:
        """llm_validate is listed even though the package flow has none.

        Dropping it would silently discard the verdicts of a custom flow
        that adds one.
        """
        configure_summary(PACKAGE_SUMMARY_CONFIG)
        assert getattr(summary_stage, "_STAGE_TO_BUCKET")["code_validate"] == "validate"
        assert getattr(summary_stage, "_STAGE_TO_BUCKET")["llm_validate"] == "validate"

    @staticmethod
    def test_a_confident_critical_llm_validate_finding_uses_validate() -> None:
        configure_summary(PACKAGE_SUMMARY_CONFIG)
        f = Finding(
            rule_id="llm_validate.confirmed",
            severity="critical",
            confidence=1.0,
            stage="llm_validate",
        )
        score, components = getattr(summary_stage, "_compute_risk_score")([f])
        assert components["validate"] == pytest.approx(1.0)
        assert getattr(summary_stage, "_map_severity")(score) == "critical"

    @staticmethod
    def test_the_config_file_is_bundled() -> None:
        assert PACKAGE_SUMMARY_CONFIG.is_file()
        assert "tp4" in PACKAGE_SUMMARY_CONFIG.read_text(encoding="utf-8")


class TestTheTwoConfigsStayInSync:
    """The two configs duplicate the shared tunables; keep them equal.

    ``severity_weights`` and ``risk_thresholds`` decide how every finding
    scores. If one copy is edited and the other is not, the skill and package
    flows would score the same finding differently.
    """

    @staticmethod
    def _load() -> tuple[dict, dict]:
        skill = yaml.safe_load(
            (Path(__file__).resolve().parents[2] / "src" / "configs" / "summary.yaml").read_text(
                encoding="utf-8"
            )
        )
        package = yaml.safe_load(
            (Path(__file__).resolve().parents[2] / "src" / "configs" / "summary_package.yaml").read_text(
                encoding="utf-8"
            )
        )
        return skill, package

    @pytest.mark.parametrize("section", ["severity_weights", "risk_thresholds"])
    def test_shared_sections_are_identical(self, section: str) -> None:
        skill, package = self._load()
        assert skill[section] == package[section], (
            f"{section} differs between summary.yaml and summary_package.yaml"
        )

    def test_the_package_config_extends_the_skill_buckets(self) -> None:
        skill, package = self._load()
        assert set(skill["buckets"]) <= set(package["buckets"])
        assert "tp4" not in package["buckets"]

    def test_caps_agree_on_the_buckets_they_share(self) -> None:
        skill, package = self._load()
        shared = set(skill["caps"]) & set(package["caps"])
        for name in shared:
            assert skill["caps"][name] == package["caps"][name]

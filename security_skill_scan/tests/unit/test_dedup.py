"""Tests for finding deduplication category preservation."""

from security_skill_scan.core.types import Finding
from security_skill_scan.stages.helpers.dedup import dedup_findings


class TestDedupCategory:
    @staticmethod
    def test_survivor_category_is_preserved() -> None:
        findings = [
            Finding(
                rule_id="llm-D1",
                severity="high",
                confidence=0.8,
                file_path="mcp.json",
                line_number=3,
                evidence="plaintext token",
                category="mcp-plaintext-credential",
                stage="llm_discovery_text",
            ),
            Finding(
                rule_id="llm-D2",
                severity="high",
                confidence=0.8,
                file_path="mcp.json",
                line_number=3,
                evidence="plaintext token",
                category="mcp-config-risk",
                stage="llm_discovery_text",
            ),
        ]

        result = dedup_findings(findings)

        assert len(result) == 1
        assert result[0].category == "mcp-plaintext-credential"

    @staticmethod
    def test_category_is_taken_from_duplicate_when_survivor_has_none() -> None:
        findings = [
            Finding(
                rule_id="regex.token",
                severity="high",
                confidence=0.8,
                file_path="mcp.json",
                line_number=3,
                evidence="plaintext token",
                stage="regex",
            ),
            Finding(
                rule_id="llm-D1",
                severity="high",
                confidence=0.8,
                file_path="mcp.json",
                line_number=3,
                evidence="plaintext token",
                category="mcp-plaintext-credential",
                stage="llm_discovery_text",
            ),
        ]

        result = dedup_findings(findings)

        assert len(result) == 1
        assert result[0].category == "mcp-plaintext-credential"

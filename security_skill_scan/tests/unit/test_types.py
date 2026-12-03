"""Tests for core/types.py data models.

Covers:
- Finding immutability + JSON round-trip
- FileChunk chunk_id, effective_content (compressed_content is set by builder)
- SkillFile immutability
- SkillContext reader interface methods
- CompressionStatus enum values
- AuditEvent immutability + JSON round-trip
- ScanResult construction
"""

import json
from dataclasses import asdict
from pathlib import Path

import pytest

from security_skill_scan.core.types import (
    AuditEvent,
    CompressionStatus,
    FileChunk,
    Finding,
    ScanResult,
    Severity,
    SkillContext,
    SkillFile,
    Verdict,
)


# ─── Severity / Verdict type aliases ─────────────────────────────────


class TestSeverity:
    """Verify Severity and Verdict type aliases are accessible as values."""

    @staticmethod
    def test_severity_values():
        severities: set[str] = {"critical", "high", "medium", "low", "none"}
        assert set(getattr(Severity, "__args__")) == severities  # type: ignore[attr-defined]

    @staticmethod
    def test_verdict_values():
        verdicts: set[str] = {"agree", "disagree", "uncertain"}
        assert set(getattr(Verdict, "__args__")) == verdicts  # type: ignore[attr-defined]


# ─── §3.1 Finding ─────────────────────────────────────────────────────


class TestFinding:
    """Finding is a frozen dataclass -> immutable value object."""

    @staticmethod
    def test_immutable():
        f = Finding(rule_id="test.1", severity="high", confidence=0.8)
        with pytest.raises(AttributeError, match="cannot assign to field"):
            setattr(f, "rule_id", "changed")

    @staticmethod
    def test_defaults():
        """Verify every optional field has the expected default."""
        f = Finding(rule_id="test.1", severity="high", confidence=0.8)
        assert f.file_path is None
        assert f.line_number is None
        assert f.evidence is None
        assert f.refers_to == ()
        assert f.verdict is None
        assert f.risk_point == ""
        assert f.stage == ""
        assert f.category == ""

    @staticmethod
    def test_constructor_with_all_fields():
        f = Finding(
            rule_id="regex.cmd_injection",
            severity="critical",
            confidence=0.95,
            file_path="scripts/deploy.sh",
            line_number=42,
            evidence="curl ... | bash",
            refers_to=("regex.cmd_injection.v1",),
            verdict="agree",
            risk_point="Shell command injection risk",
            stage="regex",
            category="shell-injection",
        )
        assert f.rule_id == "regex.cmd_injection"
        assert f.severity == "critical"
        assert f.confidence == 0.95
        assert f.file_path == "scripts/deploy.sh"
        assert f.line_number == 42
        assert f.evidence == "curl ... | bash"
        assert f.refers_to == ("regex.cmd_injection.v1",)
        assert f.verdict == "agree"
        assert f.risk_point == "Shell command injection risk"
        assert f.stage == "regex"
        assert f.category == "shell-injection"

    @staticmethod
    def test_json_roundtrip():
        """asdict() + json.dumps/loads preserves all values."""
        f = Finding(
            rule_id="regex.cmd_injection",
            severity="critical",
            confidence=0.95,
            file_path="scripts/deploy.sh",
            line_number=42,
            evidence="curl ... | bash",
            refers_to=("regex.cmd_injection.v1",),
            verdict="agree",
            risk_point="Command injection risk",
            stage="regex",
        )
        d = asdict(f)
        # tuples are preserved as tuples in asdict
        assert d["refers_to"] == ("regex.cmd_injection.v1",)

        # round-trip through JSON
        j = json.dumps(d)
        restored = json.loads(j)
        assert restored["rule_id"] == "regex.cmd_injection"
        assert restored["severity"] == "critical"
        assert restored["confidence"] == 0.95
        assert restored["file_path"] == "scripts/deploy.sh"
        assert restored["line_number"] == 42
        assert restored["evidence"] == "curl ... | bash"
        assert restored["refers_to"] == ["regex.cmd_injection.v1"]
        assert restored["verdict"] == "agree"
        assert restored["risk_point"] == "Command injection risk"
        assert restored["stage"] == "regex"
        assert restored["category"] == ""

    @staticmethod
    def test_json_default_fields():
        """Fields with default values serialize correctly when not set."""
        f = Finding(rule_id="test.1", severity="low", confidence=0.3)
        d = asdict(f)
        assert d["file_path"] is None
        assert d["line_number"] is None
        assert d["evidence"] is None
        assert d["refers_to"] == ()
        assert d["verdict"] is None
        assert d["risk_point"] == ""
        assert d["stage"] == ""
        # None values survive JSON
        j = json.dumps(d)
        restored = json.loads(j)
        assert restored["file_path"] is None
        assert restored["verdict"] is None

    @staticmethod
    def test_confidence_range():
        Finding(rule_id="t", severity="none", confidence=0.0)
        Finding(rule_id="t", severity="none", confidence=1.0)

    @staticmethod
    def test_empty_refers_to():
        f = Finding(rule_id="t", severity="low", confidence=0.5)
        assert f.refers_to == ()


# ─── §3.2 CompressionStatus ──────────────────────────────────────────


class TestCompressionStatus:
    @staticmethod
    def test_enum_values():
        assert CompressionStatus.RAW.value == "raw"
        assert CompressionStatus.AST_COMPRESSED.value == "ast_compressed"
        assert CompressionStatus.LLM_COMPRESSED.value == "llm_compressed"
        assert CompressionStatus.FAILED.value == "failed"

    @staticmethod
    def test_enum_membership():
        assert "raw" in getattr(CompressionStatus, "_value2member_map_")
        assert "ast_compressed" in getattr(CompressionStatus, "_value2member_map_")

    @staticmethod
    def test_str_is_value():
        """CompressionStatus members have their enum value accessible via .value."""
        assert CompressionStatus.RAW.value == "raw"

    @staticmethod
    def test_ordering_tuple():
        """Order by member value for compression status comparison."""
        order = {
            CompressionStatus.RAW: 0,
            CompressionStatus.AST_COMPRESSED: 1,
            CompressionStatus.FAILED: 2,
            CompressionStatus.LLM_COMPRESSED: 3,
        }
        assert order[CompressionStatus.RAW] < order[CompressionStatus.AST_COMPRESSED]
        assert order[CompressionStatus.FAILED] < order[CompressionStatus.LLM_COMPRESSED]


# ─── §3.2 FileChunk ──────────────────────────────────────────────────


class TestFileChunk:
    """FileChunk is mutable to allow stage write-back."""

    @staticmethod
    def test_chunk_id():
        c = FileChunk(
            file_path="scripts/deploy.sh",
            start_line=1,
            end_line=100,
            is_code=True,
            content="echo hello",
        )
        assert c.chunk_id == "scripts/deploy.sh:1-100"

    @staticmethod
    def test_chunk_id_zero_based_edges():
        c = FileChunk(
            file_path="f.py", start_line=0, end_line=0, is_code=True, content="",
        )
        assert c.chunk_id == "f.py:0-0"

    @staticmethod
    def test_defaults():
        c = FileChunk(
            file_path="f.txt",
            start_line=1,
            end_line=10,
            is_code=False,
            content="hello",
        )
        assert c.ast_summary is None
        assert c.is_truncated is False
        assert c.compression_status == CompressionStatus.RAW
        assert c.compressed_content is None

    @staticmethod
    def test_compressed_content_set_during_build():
        """compressed_content is a regular field set by the builder."""
        c = FileChunk(
            file_path="big.txt",
            start_line=1,
            end_line=500,
            is_code=False,
            content="original long text ...",
            is_truncated=True,
        )
        assert c.compression_status == CompressionStatus.RAW
        assert c.compressed_content is None

        # Simulate what SkillContextBuilder does: set fields directly
        c.compressed_content = "LLM compressed summary"
        c.compression_status = CompressionStatus.LLM_COMPRESSED
        assert c.compressed_content == "LLM compressed summary"
        assert c.compression_status == CompressionStatus.LLM_COMPRESSED
        # Original content is preserved
        assert c.content == "original long text ..."

    @staticmethod
    def test_compressed_content_overwrites_directly():
        """compressed_content field can be overwritten directly."""
        c = FileChunk(
            file_path="f.txt",
            start_line=1,
            end_line=5,
            is_code=False,
            content="raw",
        )
        c.compressed_content = "v1"
        c.compression_status = CompressionStatus.LLM_COMPRESSED
        assert c.compressed_content == "v1"
        c.compressed_content = "v2"
        assert c.compressed_content == "v2"

    @staticmethod
    def test_effective_content_raw():
        """Without compressed content, effective_content == content."""
        c = FileChunk(
            file_path="f.txt",
            start_line=1,
            end_line=5,
            is_code=False,
            content="raw text",
        )
        assert c.effective_content == "raw text"

    @staticmethod
    def test_effective_content_compressed():
        """With compressed_content set, effective_content returns compressed."""
        c = FileChunk(
            file_path="f.txt",
            start_line=1,
            end_line=5,
            is_code=False,
            content="raw text",
        )
        c.compressed_content = "LLM compressed"
        c.compression_status = CompressionStatus.LLM_COMPRESSED
        assert c.effective_content == "LLM compressed"

    @staticmethod
    def test_effective_content_ast_summary():
        """AST compressed code chunks: effective_content is the AST summary content."""
        c = FileChunk(
            file_path="code.py",
            start_line=1,
            end_line=50,
            is_code=True,
            content="def foo(): pass",
            ast_summary={"functions": ["foo"]},
            compression_status=CompressionStatus.AST_COMPRESSED,
        )
        # No LLM compressed set, so it falls back to content
        assert c.effective_content == "def foo(): pass"


# ─── §3.2 SkillFile ──────────────────────────────────────────────────


class TestSkillFile:
    """SkillFile is a frozen dataclass -> immutable."""

    @staticmethod
    def test_frozen():
        sf = SkillFile(
            relative_path="test.py",
            absolute_path=Path("/tmp/test.py"),
            extension=".py",
            size_bytes=100,
            is_text=True,
        )
        with pytest.raises(AttributeError, match="cannot assign to field"):
            setattr(sf, "relative_path", "changed")

    @staticmethod
    def test_constructor():
        sf = SkillFile(
            relative_path="scripts/deploy.sh",
            absolute_path=Path("/tmp/skill/scripts/deploy.sh"),
            extension=".sh",
            size_bytes=2048,
            is_text=True,
            content="echo hello",
            is_symlink=False,
            is_external=False,
        )
        assert sf.relative_path == "scripts/deploy.sh"
        assert str(sf.absolute_path) == "/tmp/skill/scripts/deploy.sh"
        assert sf.extension == ".sh"
        assert sf.size_bytes == 2048
        assert sf.is_text is True
        assert sf.content == "echo hello"
        assert sf.is_symlink is False
        assert sf.is_external is False

    @staticmethod
    def test_defaults():
        sf = SkillFile(
            relative_path="test.py",
            absolute_path=Path("/tmp/test.py"),
            extension=".py",
            size_bytes=100,
            is_text=True,
        )
        assert sf.content is None
        assert sf.is_symlink is False
        assert sf.is_external is False


# ─── §3.2 SkillContext ───────────────────────────────────────────────


class TestSkillContext:
    """SkillContext reader interface methods."""

    @staticmethod
    @pytest.fixture
    def sample_files() -> list[SkillFile]:
        return [
            SkillFile(
                relative_path="SKILL.md",
                absolute_path=Path("/tmp/skill/SKILL.md"),
                extension=".md",
                size_bytes=50,
                is_text=True,
            ),
        ]

    @staticmethod
    @pytest.fixture
    def sample_chunks() -> list[FileChunk]:
        return [
            FileChunk(
                file_path="f.txt",
                start_line=1,
                end_line=5,
                is_code=False,
                content="line1\nline2\nline3\nline4\nline5",
            ),
        ]

    @staticmethod
    @pytest.fixture
    def basic_context(sample_files, sample_chunks) -> SkillContext:
        return SkillContext(
            skill_path=Path("/tmp/skill"),
            files=sample_files,
            raw_files={"SKILL.md": "# My Skill"},
            chunks={"f.txt": sample_chunks},
            chunks_by_ext={".txt": sample_chunks},
            dir_hash="abc123def456",
            config=None,
        )

    @staticmethod
    def test_get_raw(basic_context):
        assert basic_context.get_raw("SKILL.md") == "# My Skill"
        assert basic_context.get_raw("nonexistent") is None

    @staticmethod
    def test_get_chunks(basic_context, sample_chunks):
        assert basic_context.get_chunks("f.txt") == sample_chunks
        assert basic_context.get_chunks("missing") == []

    @staticmethod
    def test_get_compressed():
        chunks = [
            FileChunk(file_path="f.txt", start_line=1, end_line=2, is_code=False, content="line1"),
            FileChunk(file_path="f.txt", start_line=3, end_line=4, is_code=False, content="line2"),
        ]
        chunks[1].compressed_content = "COMPRESSED_LINE2"
        chunks[1].compression_status = CompressionStatus.LLM_COMPRESSED
        ctx = SkillContext(
            skill_path=Path("/tmp/skill"),
            files=[],
            raw_files={},
            chunks={"f.txt": chunks},
            chunks_by_ext={".txt": chunks},
            dir_hash="abc",
            config=None,
        )
        result = ctx.get_compressed("f.txt")
        assert result is not None
        assert "line1" in result
        assert "COMPRESSED_LINE2" in result
        # Original content should also be accessible
        assert "line2" not in result  # effective_content should be the compressed version

    @staticmethod
    def test_get_compressed_nonexistent():
        ctx = SkillContext(
            skill_path=Path("/tmp/skill"),
            files=[],
            raw_files={},
            chunks={},
            chunks_by_ext={},
            dir_hash="abc",
            config=None,
        )
        assert ctx.get_compressed("missing") is None

    @staticmethod
    def test_needs_compression_true():
        chunks = [
            FileChunk(
                file_path="big.txt", start_line=1, end_line=2000,
                is_code=False, content="x" * 1000, is_truncated=True,
            ),
        ]
        ctx = SkillContext(
            skill_path=Path("/tmp/skill"),
            files=[],
            raw_files={},
            chunks={"big.txt": chunks},
            chunks_by_ext={".txt": chunks},
            dir_hash="abc",
            config=None,
        )
        assert ctx.needs_compression("big.txt") is True

    @staticmethod
    def test_needs_compression_false_no_chunks():
        ctx = SkillContext(
            skill_path=Path("/tmp/skill"),
            files=[],
            raw_files={},
            chunks={},
            chunks_by_ext={},
            dir_hash="abc",
            config=None,
        )
        assert ctx.needs_compression("missing") is False

    @staticmethod
    def test_needs_compression_false_not_truncated():
        chunks = [
            FileChunk(
                file_path="small.txt", start_line=1, end_line=5,
                is_code=False, content="small", is_truncated=False,
            ),
        ]
        ctx = SkillContext(
            skill_path=Path("/tmp/skill"),
            files=[],
            raw_files={},
            chunks={"small.txt": chunks},
            chunks_by_ext={".txt": chunks},
            dir_hash="abc",
            config=None,
        )
        assert ctx.needs_compression("small.txt") is False

    @staticmethod
    def test_needs_compression_false_for_code():
        chunks = [
            FileChunk(
                file_path="code.py", start_line=1, end_line=2000,
                is_code=True, content="x" * 1000, is_truncated=True,
                compression_status=CompressionStatus.AST_COMPRESSED,
            ),
        ]
        ctx = SkillContext(
            skill_path=Path("/tmp/skill"),
            files=[],
            raw_files={},
            chunks={"code.py": chunks},
            chunks_by_ext={".py": chunks},
            dir_hash="abc",
            config=None,
        )
        assert ctx.needs_compression("code.py") is False

    @staticmethod
    def test_needs_compression_false_already_compressed():
        chunks = [
            FileChunk(
                file_path="big.txt", start_line=1, end_line=2000,
                is_code=False, content="x" * 1000, is_truncated=True,
                compression_status=CompressionStatus.LLM_COMPRESSED,
            ),
        ]
        ctx = SkillContext(
            skill_path=Path("/tmp/skill"),
            files=[],
            raw_files={},
            chunks={"big.txt": chunks},
            chunks_by_ext={".txt": chunks},
            dir_hash="abc",
            config=None,
        )
        assert ctx.needs_compression("big.txt") is False

    @staticmethod
    def test_compression_status_aggregation():
        """compression_status returns the most advanced status."""
        chunks = [
            FileChunk(
                file_path="f.txt", start_line=1, end_line=5,
                is_code=False, content="a",
                compression_status=CompressionStatus.AST_COMPRESSED,
            ),
            FileChunk(
                file_path="f.txt", start_line=6, end_line=10,
                is_code=False, content="b",
                compression_status=CompressionStatus.RAW,
            ),
        ]
        ctx = SkillContext(
            skill_path=Path("/tmp/skill"),
            files=[],
            raw_files={},
            chunks={"f.txt": chunks},
            chunks_by_ext={".txt": chunks},
            dir_hash="abc",
            config=None,
        )
        assert ctx.compression_status("f.txt") == CompressionStatus.AST_COMPRESSED

    @staticmethod
    def test_compression_status_empty():
        ctx = SkillContext(
            skill_path=Path("/tmp/skill"),
            files=[],
            raw_files={},
            chunks={},
            chunks_by_ext={},
            dir_hash="abc",
            config=None,
        )
        assert ctx.compression_status("missing") == CompressionStatus.RAW

    @staticmethod
    def test_compression_status_llm_wins():
        """LLM_COMPRESSED > FAILED > AST_COMPRESSED > RAW."""
        chunks = [
            FileChunk(
                file_path="f.txt", start_line=1, end_line=5,
                is_code=False, content="a",
                compression_status=CompressionStatus.FAILED,
            ),
            FileChunk(
                file_path="f.txt", start_line=6, end_line=10,
                is_code=False, content="b",
                compression_status=CompressionStatus.LLM_COMPRESSED,
            ),
        ]
        ctx = SkillContext(
            skill_path=Path("/tmp/skill"),
            files=[],
            raw_files={},
            chunks={"f.txt": chunks},
            chunks_by_ext={".txt": chunks},
            dir_hash="abc",
            config=None,
        )
        assert ctx.compression_status("f.txt") == CompressionStatus.LLM_COMPRESSED


# ─── §3.3 AuditEvent ─────────────────────────────────────────────────


class TestAuditEvent:
    """AuditEvent is a frozen dataclass -> immutable."""

    @staticmethod
    def test_frozen():
        e = AuditEvent(
            timestamp=1234.0,
            event_type="scan_started",
            scan_id="scan-001",
            skill_dir_hash="abc123",
        )
        with pytest.raises(AttributeError, match="cannot assign to field"):
            setattr(e, "scan_id", "changed")

    @staticmethod
    def test_defaults():
        e = AuditEvent(
            timestamp=1234.0,
            event_type="scan_started",
            scan_id="scan-001",
            skill_dir_hash="abc123",
        )
        assert e.stage_name is None
        assert e.payload == {}

    @staticmethod
    def test_constructor_with_all_fields():
        e = AuditEvent(
            timestamp=5678.9,
            event_type="finding_emitted",
            scan_id="scan-002",
            skill_dir_hash="def456",
            stage_name="regex",
            payload={"finding_count": 3, "rule_id": "regex.test"},
        )
        assert e.timestamp == 5678.9
        assert e.event_type == "finding_emitted"
        assert e.scan_id == "scan-002"
        assert e.skill_dir_hash == "def456"
        assert e.stage_name == "regex"
        assert e.payload == {"finding_count": 3, "rule_id": "regex.test"}

    @staticmethod
    def test_json_roundtrip():
        e = AuditEvent(
            timestamp=1234.567,
            event_type="finding_emitted",
            scan_id="scan-001",
            skill_dir_hash="def",
            stage_name="regex",
            payload={"count": 3},
        )
        d = asdict(e)
        assert d["event_type"] == "finding_emitted"
        assert d["stage_name"] == "regex"
        assert d["payload"] == {"count": 3}
        j = json.dumps(d)
        restored = json.loads(j)
        assert restored["scan_id"] == "scan-001"
        assert restored["payload"]["count"] == 3

    @staticmethod
    def test_event_type_literal_values():
        """All defined AuditEventType values can be used."""
        types = [
            ("scan_started", True),
            ("scan_completed", True),
            ("scan_failed", True),
            ("stage_started", True),
            ("stage_completed", True),
            ("stage_failed", True),
            ("stage_skipped", True),
            ("finding_emitted", True),
            ("audit_subscriber_error", True),
        ]
        for event_type, _ in types:
            e = AuditEvent(
                timestamp=0.0,
                event_type=event_type,  # type: ignore[arg-type]
                scan_id="s1",
                skill_dir_hash="h",
            )
            assert e.event_type == event_type


# ─── §3.3 ScanResult ─────────────────────────────────────────────────


class TestScanResult:
    @staticmethod
    def test_constructor():
        result = ScanResult(
            skill_dir="/tmp/skill",
            dir_hash="abc123",
            risks=[],
            overall_risk_level="none",
            overall_confidence=0.0,
            audit_log=[],
            stage_durations={},
            flow_used="default",
        )
        assert result.skill_dir == "/tmp/skill"
        assert result.dir_hash == "abc123"
        assert result.risks == []
        assert result.overall_risk_level == "none"
        assert result.overall_confidence == 0.0
        assert result.audit_log == []
        assert result.stage_durations == {}
        assert result.flow_used == "default"

    @staticmethod
    def test_with_findings():
        findings = [
            Finding(rule_id="r1", severity="critical", confidence=0.9),
            Finding(rule_id="r2", severity="medium", confidence=0.5),
        ]
        audit_events = [
            AuditEvent(
                timestamp=1.0,
                event_type="scan_started",
                scan_id="s1",
                skill_dir_hash="abc",
            ),
        ]
        result = ScanResult(
            skill_dir="/tmp/skill",
            dir_hash="abc",
            risks=findings,
            overall_risk_level="critical",
            overall_confidence=0.95,
            audit_log=audit_events,
            stage_durations={"regex": 0.5, "semgrep": 1.2},
            flow_used="default",
        )
        assert len(result.risks) == 2
        assert len(result.audit_log) == 1
        assert result.stage_durations["regex"] == 0.5


# ─── Cross-model immutability guarantees ─────────────────────────────


class TestImmutabilityGuarantees:
    """Verify which types are frozen and which are mutable."""

    @staticmethod
    def test_finding_frozen():
        f = Finding(rule_id="t", severity="none", confidence=0.0)
        with pytest.raises(AttributeError):
            setattr(f, "rule_id", "x")

    @staticmethod
    def test_file_chunk_mutable():
        """FileChunk is mutable (fields can be set directly, no set_compressed method)."""
        c = FileChunk(
            file_path="f.txt", start_line=1, end_line=5,
            is_code=False, content="test",
        )
        # Should be able to mutate directly
        c.content = "modified"
        assert c.content == "modified"

    @staticmethod
    def test_skill_file_frozen():
        sf = SkillFile(
            relative_path="t.py",
            absolute_path=Path("/t.py"),
            extension=".py",
            size_bytes=1,
            is_text=True,
        )
        with pytest.raises(AttributeError):
            setattr(sf, "relative_path", "x")

    @staticmethod
    def test_audit_event_frozen():
        e = AuditEvent(
            timestamp=0.0, event_type="scan_started",
            scan_id="s1", skill_dir_hash="h",
        )
        with pytest.raises(AttributeError):
            setattr(e, "scan_id", "x")

    @staticmethod
    def test_skill_context_mutable():
        ctx = SkillContext(
            skill_path=Path("/tmp/skill"),
            files=[],
            raw_files={},
            chunks={},
            chunks_by_ext={},
            dir_hash="abc",
            config=None,
        )
        ctx.raw_files["new.txt"] = "hello"  # should not raise

    @staticmethod
    def test_scan_result_mutable():
        result = ScanResult(
            skill_dir="/tmp/skill",
            dir_hash="abc",
            risks=[],
            overall_risk_level="none",
            overall_confidence=0.0,
            audit_log=[],
            stage_durations={},
            flow_used="default",
        )
        result.risks.append(
            Finding(rule_id="t", severity="high", confidence=0.8)
        )
        assert len(result.risks) == 1


class TestMakeValidatorFinding:
    """Validator severity contract per spec §9.0.1."""

    @staticmethod
    def _critical_finding():
        return Finding(
            rule_id="regex.rce",
            severity="critical",
            confidence=0.9,
            file_path="evil.py",
            line_number=4,
            evidence="subprocess.run(cmd, shell=True)",
            stage="regex",
            risk_point="RCE risk",
            category="shell-injection",
        )

    def test_agree_inherits_severity(self):
        from security_skill_scan.core.types import make_validator_finding
        original = self._critical_finding()
        result = make_validator_finding(
            original, "agree",
            rule_id="code_validate.agree",
            confidence=0.95,
            stage="code_validate",
        )
        assert result.severity == "critical"  # inherited
        assert result.verdict == "agree"
        assert result.refers_to == ("regex.rce",)
        assert result.confidence == 0.95
        assert result.stage == "code_validate"
        assert result.category == "shell-injection"

    def test_disagree_sets_severity_none(self):
        from security_skill_scan.core.types import make_validator_finding
        original = self._critical_finding()
        result = make_validator_finding(
            original, "disagree",
            rule_id="code_validate.disagree",
            confidence=0.9,
            stage="code_validate",
        )
        assert result.severity == "none"
        assert result.verdict == "disagree"
        assert result.refers_to == ("regex.rce",)

    def test_uncertain_inherits_severity(self):
        from security_skill_scan.core.types import make_validator_finding
        original = self._critical_finding()
        result = make_validator_finding(
            original, "uncertain",
            rule_id="llm_validate.uncertain",
            confidence=0.6,
            stage="llm_validate",
        )
        assert result.severity == "critical"
        assert result.verdict == "uncertain"

    @staticmethod
    def test_disagree_low_severity_still_becomes_none():
        from security_skill_scan.core.types import make_validator_finding
        original = Finding(
            rule_id="regex.low", severity="low", confidence=0.5,
            file_path="f.py", stage="regex",
        )
        result = make_validator_finding(
            original, "disagree",
            rule_id="code_validate.disagree", confidence=0.9,
            stage="code_validate",
        )
        assert result.severity == "none"

    def test_evidence_inherited_when_not_provided(self):
        from security_skill_scan.core.types import make_validator_finding
        original = self._critical_finding()
        result = make_validator_finding(
            original, "agree",
            rule_id="v.agree", confidence=0.9, stage="v",
        )
        assert result.evidence == original.evidence

    def test_evidence_overridden_when_provided(self):
        from security_skill_scan.core.types import make_validator_finding
        original = self._critical_finding()
        result = make_validator_finding(
            original, "agree",
            rule_id="v.agree", confidence=0.9,
            evidence="custom validator rationale",
            stage="v",
        )
        assert result.evidence == "custom validator rationale"

    def test_file_path_and_line_inherited(self):
        from security_skill_scan.core.types import make_validator_finding
        original = self._critical_finding()
        result = make_validator_finding(
            original, "agree",
            rule_id="v.agree", confidence=0.9, stage="v",
        )
        assert result.file_path == "evil.py"
        assert result.line_number == 4

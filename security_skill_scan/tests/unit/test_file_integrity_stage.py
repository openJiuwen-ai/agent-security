"""Tests for ``stages/file_integrity_stage.py`` — FileIntegrityStage.

Covers the two structural file-level detections the stage owns:
- ``file_integrity.symlink_escape``   (critical, confidence 1.0)
- ``file_integrity.unknown_extension`` (low, confidence 0.3)

Plus the interaction edge case (an escaping symlink must not *also* produce
an ``unknown_extension`` finding), the whitelisted-extension negative cases,
and the ``ctx is None`` early-return contract.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from security_skill_scan.core.types import (
    ExcludedFile,
    Finding,
    SkillContext,
    SkillFile,
)
from security_skill_scan.readers._archives import ARCHIVE_EXTENSIONS
from security_skill_scan.readers._extensions import CODE_EXTENSIONS, TEXT_EXTENSIONS
from security_skill_scan.stages.file_integrity_stage import FileIntegrityStage

SYMLINK_RULE = "file_integrity.symlink_escape"
UNKNOWN_EXT_RULE = "file_integrity.unknown_extension"

# =========================================================================
# Helpers
# =========================================================================


def _make_file(
    relative_path: str = "script.py",
    extension: str = ".py",
    *,
    is_symlink: bool = False,
    is_external: bool = False,
    size_bytes: int = 128,
) -> SkillFile:
    """Build a ``SkillFile`` with sensible defaults for testing."""
    return SkillFile(
        relative_path=relative_path,
        absolute_path=Path("/tmp/test") / relative_path,
        extension=extension,
        size_bytes=size_bytes,
        is_text=extension in CODE_EXTENSIONS or extension in TEXT_EXTENSIONS,
        is_symlink=is_symlink,
        is_external=is_external,
    )


def _make_context(files: list[SkillFile]) -> SkillContext:
    """Build a ``SkillContext`` carrying only file metadata (no chunks)."""
    return SkillContext(
        skill_path=Path("/tmp/test"),
        files=files,
        raw_files={},
        chunks={},
        chunks_by_ext={},
        dir_hash="test",
        config=None,
    )


def _make_context_with_excluded(
    files: list[SkillFile], excluded: list[ExcludedFile]
) -> SkillContext:
    """Build a ``SkillContext`` that also carries excluded files."""
    ctx = _make_context(files)
    ctx.excluded_files.extend(excluded)
    return ctx


def _run(files: list[SkillFile]) -> list[Finding]:
    """Convenience: run the stage against a list of ``SkillFile``."""
    return FileIntegrityStage().run(_make_context(files), upstream={})


def _by_rule(findings: list[Finding], rule_id: str) -> list[Finding]:
    return [f for f in findings if f.rule_id == rule_id]


# =========================================================================
# Symlink escape
# =========================================================================


class TestSymlinkEscape:
    """A file whose resolved path points outside the skill directory."""

    @staticmethod
    def test_external_symlink_emits_critical_finding() -> None:
        findings = _run(
            [_make_file("payload.py", ".py", is_symlink=True, is_external=True)]
        )
        assert len(findings) == 1
        f = findings[0]
        assert f.rule_id == SYMLINK_RULE
        assert f.severity == "critical"
        assert f.confidence == 1.0

    @staticmethod
    def test_external_file_finding_fields() -> None:
        """``file_path``, ``evidence``, ``risk_point`` and ``stage`` are populated."""
        findings = _run(
            [_make_file("bin/payload.py", ".py", is_symlink=True, is_external=True)]
        )
        f = findings[0]
        assert f.file_path == "bin/payload.py"
        assert f.stage == "file_integrity"
        assert f.evidence is not None
        assert "bin/payload.py" in f.evidence
        assert f.risk_point
        # Direct verdict: not routed through make_validator_finding.
        assert f.verdict is None
        assert f.refers_to == ()

    @staticmethod
    def test_evidence_mentions_resolved_target_and_symlink_flag() -> None:
        """Evidence names the resolved target and flags the file as a symlink."""
        findings = _run(
            [_make_file("payload.sh", ".sh", is_symlink=True, is_external=True)]
        )
        evidence = findings[0].evidence
        assert evidence is not None
        assert "symlink" in evidence
        assert str(Path("/tmp/test") / "payload.sh") in evidence

    @staticmethod
    def test_evidence_names_the_full_path() -> None:
        """Evidence is not truncated: it carries the resolved path verbatim."""
        findings = _run(
            [
                _make_file(
                    "deep/" * 20 + "payload.bin", ".bin", is_symlink=True, is_external=True
                )
            ]
        )
        evidence = findings[0].evidence
        assert evidence is not None
        assert "deep/" * 20 in evidence

    @staticmethod
    def test_internal_symlink_is_not_flagged() -> None:
        """A symlink resolving *inside* the skill dir with a known ext → nothing."""
        assert _run([_make_file("local.py", ".py", is_symlink=True, is_external=False)]) == []

    @staticmethod
    def test_plain_regular_file_is_not_flagged() -> None:
        assert _run([_make_file("ok.py", ".py")]) == []


# =========================================================================
# Unknown extension
# =========================================================================


class TestUnknownExtension:
    """An extension outside both CODE and TEXT whitelists."""

    @staticmethod
    @pytest.mark.parametrize("ext", [".php", ".ps1", ".elf", ".so", ""])
    def test_unknown_extension_emits_low_finding(ext: str) -> None:
        findings = _run([_make_file(f"blob{ext}", ext)])
        assert len(findings) == 1
        f = findings[0]
        assert f.rule_id == UNKNOWN_EXT_RULE
        assert f.severity == "low"
        assert f.confidence == 0.3
        assert f.file_path == f"blob{ext}"
        assert f.stage == "file_integrity"
        assert f.verdict is None
        assert f.risk_point
        assert f.evidence is not None
        assert f"blob{ext}" in f.evidence

    @staticmethod
    @pytest.mark.parametrize("ext", sorted(ARCHIVE_EXTENSIONS))
    def test_an_archive_container_is_not_reported(ext: str) -> None:
        """The reader unpacks the container and scans its members.

        The container itself is not content that went unscanned, so it must
        not draw an ``unknown_extension`` finding.
        """
        assert _run([_make_file(f"bundle{ext}", ext)]) == []

    @staticmethod
    def test_evidence_names_the_offending_extension() -> None:
        findings = _run([_make_file("shell.php", ".php")])
        evidence = findings[0].evidence
        assert evidence is not None
        assert ".php" in evidence

    @staticmethod
    def test_the_package_icon_is_not_reported() -> None:
        """Every package that ships an icon ships an ``icon.png``; reporting it says nothing."""
        assert _run([_make_file("icon.png", ".png")]) == []

    @staticmethod
    def test_an_icon_that_is_a_symlink_is_still_reported() -> None:
        """The artifact exemption must not hide a symlink escape."""
        findings = _run(
            [_make_file("icon.png", ".png", is_symlink=True, is_external=True)]
        )
        assert len(findings) == 1
        assert findings[0].rule_id == SYMLINK_RULE

    @staticmethod
    @pytest.mark.parametrize("ext", sorted(CODE_EXTENSIONS))
    def test_code_extension_produces_no_finding(ext: str) -> None:
        assert _run([_make_file(f"mod{ext}", ext)]) == []

    @staticmethod
    @pytest.mark.parametrize("ext", sorted(TEXT_EXTENSIONS))
    def test_text_extension_produces_no_finding(ext: str) -> None:
        assert _run([_make_file(f"doc{ext}", ext)]) == []

    @staticmethod
    def test_no_extra_normalization_of_extension() -> None:
        """The stage lowercases ``extension`` before checking whitelists.

        ``SkillFile.extension`` is normally lowercase, but an uppercase value
        from a custom source must still be recognized as a scanned extension.
        """
        findings = _run([_make_file("mod.PY", ".PY")])
        assert findings == []


# =========================================================================
# Interaction / edge cases
# =========================================================================


class TestNoDoubleCounting:
    """An escaping symlink yields exactly one finding, never two."""

    @staticmethod
    @pytest.mark.parametrize("ext", [".elf", ".php", ".so", ".ps1"])
    def test_escaping_symlink_emits_only_symlink_escape(ext: str) -> None:
        findings = _run(
            [_make_file(f"payload{ext}", ext, is_symlink=True, is_external=True)]
        )
        assert len(findings) == 1
        assert findings[0].rule_id == SYMLINK_RULE
        assert _by_rule(findings, UNKNOWN_EXT_RULE) == []

    @staticmethod
    def test_escaping_symlink_with_known_extension_emits_one_finding() -> None:
        findings = _run(
            [_make_file("payload.py", ".py", is_symlink=True, is_external=True)]
        )
        assert len(findings) == 1
        assert findings[0].rule_id == SYMLINK_RULE


class TestMultipleFiles:
    """Ordering and counts across a mixed set of files."""

    @staticmethod
    def test_mixed_files_produce_one_finding_each() -> None:
        files = [
            _make_file("ok.py", ".py"),
            _make_file("notes.md", ".md"),
            _make_file("payload.elf", ".elf"),
            _make_file("evil.php", ".php"),
            _make_file("escape.bin", ".bin", is_symlink=True, is_external=True),
        ]
        findings = _run(files)
        assert [(f.rule_id, f.file_path) for f in findings] == [
            (UNKNOWN_EXT_RULE, "payload.elf"),
            (UNKNOWN_EXT_RULE, "evil.php"),
            (SYMLINK_RULE, "escape.bin"),
        ]

    @staticmethod
    def test_empty_file_list_produces_no_findings() -> None:
        assert _run([]) == []

    @staticmethod
    def test_upstream_findings_are_ignored() -> None:
        """This is a Level-0 source stage; it never consumes ``upstream``."""
        findings = FileIntegrityStage().run(
            _make_context([_make_file("blob.elf", ".elf")]),
            upstream={"regex": []},
        )
        assert len(findings) == 1


class TestNoContext:
    """The ``ctx is None`` early-return contract is preserved."""

    @staticmethod
    def test_none_context_returns_empty() -> None:
        assert FileIntegrityStage().run(None, upstream={}) == []  # type: ignore[arg-type]

    @staticmethod
    def test_stage_name_constant() -> None:
        assert FileIntegrityStage.name == "file_integrity"


class TestNestedArchiveDepth:
    """An archive nested past the depth limit stays unread — that is a risk."""

    @staticmethod
    def _ctx(reason: str) -> SkillContext:
        return _make_context_with_excluded(
            [_make_file("dist/pkg-1.0-py3-none-any.whl", ".whl")],
            [
                ExcludedFile(
                    "dist/pkg-1.0-py3-none-any.whl!/a/b/c/d/e/f.whl",
                    reason,
                    4096,
                )
            ],
        )

    def test_depth_exceeded_archive_is_reported(self) -> None:
        findings = FileIntegrityStage().run(
            self._ctx("nested_archive_depth_exceeded"), upstream={}
        )
        hit = _by_rule(findings, "file_integrity.nested_archive_depth")
        assert len(hit) == 1
        assert hit[0].severity == "high"
        assert hit[0].verdict is None
        assert "dist/pkg-1.0-py3-none-any.whl" in hit[0].file_path

    def test_scan_budget_exclusion_is_reported_as_unscanned(self) -> None:
        findings = FileIntegrityStage().run(
            self._ctx("exceeds_total_scan_size"), upstream={}
        )
        hit = _by_rule(findings, "file_integrity.scan_budget_exceeded")
        assert len(hit) == 1
        assert hit[0].severity == "high"
        assert hit[0].verdict is None
        assert "never scanned" in (hit[0].evidence or "")
        # The depth rule keeps its own id.
        assert _by_rule(findings, "file_integrity.nested_archive_depth") == []

    def test_file_size_exclusion_is_reported_as_high_coverage_gap(self) -> None:
        findings = FileIntegrityStage().run(
            self._ctx("exceeds_file_size"), upstream={}
        )
        hit = _by_rule(findings, "file_integrity.file_size_exceeded")
        assert len(hit) == 1
        assert hit[0].severity == "high"
        assert hit[0].confidence == 0.6
        assert hit[0].verdict is None
        assert hit[0].category == "coverage-gap"
        assert "never scanned" in (hit[0].evidence or "")
        assert _by_rule(findings, "file_integrity.scan_budget_exceeded") == []

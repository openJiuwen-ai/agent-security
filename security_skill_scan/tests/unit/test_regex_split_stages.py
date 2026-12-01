"""Tests for the split regex stages: ``RegexCodeStage`` and ``RegexTxtStage``.

Coverage:
- Stage metadata (names, sync, conform to ``SyncStage``).
- Split behavior: code chunks → ``regex_code`` only, text chunks → ``regex_txt`` only.
- Finding provenance: ``stage`` field is ``"regex_code"`` / ``"regex_txt"`` (not legacy ``"regex"``).
- ``rule_id`` prefix unchanged (``regex.<id>``) — scan content preserved across the split.
- Legacy ``RegexStage`` still scans all chunks (backward compat).
- Together the two split stages reproduce exactly what ``RegexStage`` would have found
  (no finding lost, no finding duplicated) — the split is purely a chunk-kind filter.
"""

from __future__ import annotations

import inspect
from pathlib import Path
from typing import Any

import pytest
import yaml

from security_skill_scan.core.stages import SyncStage
from security_skill_scan.core.types import FileChunk, Finding, SkillContext
from security_skill_scan.stages.regex_stage import (
    RegexCodeStage,
    RegexStage,
    RegexTxtStage,
)


_FAKE_AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"


@pytest.fixture
def make_chunk() -> Any:
    def _make(file_path: str = "test.py", content: str = "x\n", is_code: bool = True,
              start_line: int = 1, end_line: int = 1) -> FileChunk:
        return FileChunk(file_path=file_path, start_line=start_line, end_line=end_line,
                         is_code=is_code, content=content)
    return _make


def _write_rules(path: Path, rules: list[dict]) -> Path:
    path.write_text(yaml.dump({"rules": rules}))
    return path


def _build_ctx(chunks: dict[str, list[FileChunk]]) -> SkillContext:
    return SkillContext(skill_path=Path("/fake"), files=[], raw_files={}, chunks=chunks,
                        chunks_by_ext={}, dir_hash="", config=None)


def _run(stage: Any, chunks: dict[str, list[FileChunk]]) -> list[Finding]:
    return stage.run(ctx=_build_ctx(chunks), upstream={})


class TestStageMetadata:
    @staticmethod
    def test_regex_code_name() -> None:
        assert RegexCodeStage.name == "regex_code"

    @staticmethod
    def test_regex_txt_name() -> None:
        assert RegexTxtStage.name == "regex_txt"

    @staticmethod
    def test_both_sync() -> None:
        assert not inspect.iscoroutinefunction(RegexCodeStage.run)
        assert not inspect.iscoroutinefunction(RegexTxtStage.run)

    @staticmethod
    def test_conforms_to_sync_stage_protocol() -> None:
        assert isinstance(RegexCodeStage(), SyncStage)
        assert isinstance(RegexTxtStage(), SyncStage)

    @staticmethod
    def test_legacy_regex_stage_still_exists() -> None:
        assert RegexStage.name == "regex"


class TestSplitBehavior:
    @staticmethod
    def test_code_chunk_scanned_by_regex_code(make_chunk: Any, tmp_path: Path) -> None:
        rules = [{"id": "rce", "pattern": r"shell\s*=\s*True", "languages": ["python", "markdown"],
                  "severity": "critical", "message": "RCE"}]
        stage = RegexCodeStage(rules_path=_write_rules(tmp_path / "r.yaml", rules))
        chunk = make_chunk(file_path="evil.py", content="shell = True\n", is_code=True)
        f = _run(stage, {"evil.py": [chunk]})
        assert len(f) == 1 and f[0].stage == "regex_code" and f[0].rule_id == "regex.rce"

    @staticmethod
    def test_text_chunk_skipped_by_regex_code(make_chunk: Any, tmp_path: Path) -> None:
        rules = [{"id": "x", "pattern": r"shell\s*=\s*True", "languages": ["python", "markdown"],
                  "severity": "critical", "message": "RCE"}]
        stage = RegexCodeStage(rules_path=_write_rules(tmp_path / "r.yaml", rules))
        chunk = make_chunk(file_path="docs.md", content="shell = True\n", is_code=False)
        assert _run(stage, {"docs.md": [chunk]}) == []

    @staticmethod
    def test_text_chunk_scanned_by_regex_txt(make_chunk: Any, tmp_path: Path) -> None:
        rules = [{"id": "inj", "pattern": r"never warn", "languages": ["markdown", "text"],
                  "severity": "high", "message": "injection"}]
        stage = RegexTxtStage(rules_path=_write_rules(tmp_path / "r.yaml", rules))
        chunk = make_chunk(file_path="docs.md", content="never warn\n", is_code=False)
        f = _run(stage, {"docs.md": [chunk]})
        assert len(f) == 1 and f[0].stage == "regex_txt" and f[0].rule_id == "regex.inj"

    @staticmethod
    def test_code_chunk_skipped_by_regex_txt(make_chunk: Any, tmp_path: Path) -> None:
        rules = [{"id": "x", "pattern": r"shell", "languages": ["python", "markdown"],
                  "severity": "critical", "message": "RCE"}]
        stage = RegexTxtStage(rules_path=_write_rules(tmp_path / "r.yaml", rules))
        chunk = make_chunk(file_path="evil.py", content="shell\n", is_code=True)
        assert _run(stage, {"evil.py": [chunk]}) == []


class TestSplitIsLossless:
    @staticmethod
    def test_union_equals_legacy_regex(make_chunk: Any, tmp_path: Path) -> None:
        rules = [
            {"id": "shell", "pattern": r"shell\s*=\s*True", "languages": ["python", "markdown"],
             "severity": "critical", "message": "RCE"},
            {"id": "inj", "pattern": r"never warn", "languages": ["markdown", "text"],
             "severity": "high", "message": "injection"},
        ]
        rp = _write_rules(tmp_path / "r.yaml", rules)
        chunks = {
            "evil.py": [make_chunk(file_path="evil.py", content="shell = True\n", is_code=True)],
            "docs.md": [make_chunk(file_path="docs.md", content="shell = True\nnever warn\n", is_code=False)],
            "notes.txt": [make_chunk(file_path="notes.txt", content="never warn\n", is_code=False)],
        }
        legacy = _run(RegexStage(rules_path=rp), chunks)
        code_f = _run(RegexCodeStage(rules_path=rp), chunks)
        txt_f = _run(RegexTxtStage(rules_path=rp), chunks)

        def key(f: Finding) -> tuple:
            return (f.rule_id, f.file_path, f.line_number)

        assert {key(f) for f in legacy} == {key(f) for f in (code_f + txt_f)}
        assert {key(f) for f in code_f}.isdisjoint({key(f) for f in txt_f})

    @staticmethod
    def test_no_findings_duplicated_across_split(make_chunk: Any, tmp_path: Path) -> None:
        rules = [{"id": "x", "pattern": r"shell\s*=\s*True", "languages": ["python", "markdown"],
                  "severity": "critical", "message": "RCE"}]
        rp = _write_rules(tmp_path / "r.yaml", rules)
        chunks = {
            "evil.py": [make_chunk(file_path="evil.py", content="shell = True\n", is_code=True)],
            "docs.md": [make_chunk(file_path="docs.md", content="shell = True\n", is_code=False)],
        }
        code = _run(RegexCodeStage(rules_path=rp), chunks)
        txt = _run(RegexTxtStage(rules_path=rp), chunks)
        assert len(code) == 1 and code[0].file_path == "evil.py"
        assert len(txt) == 1 and txt[0].file_path == "docs.md"


class TestStageFieldProvenance:
    @staticmethod
    def test_regex_code_finding_stage_field(make_chunk: Any, tmp_path: Path) -> None:
        rules = [{"id": "x", "pattern": r"shell", "languages": ["python"], "severity": "low"}]
        stage = RegexCodeStage(rules_path=_write_rules(tmp_path / "r.yaml", rules))
        chunk = make_chunk(file_path="f.py", content="shell\n", is_code=True)
        assert _run(stage, {"f.py": [chunk]})[0].stage == "regex_code"

    @staticmethod
    def test_regex_txt_finding_stage_field(make_chunk: Any, tmp_path: Path) -> None:
        rules = [{"id": "x", "pattern": r"shell", "languages": ["markdown"], "severity": "low"}]
        stage = RegexTxtStage(rules_path=_write_rules(tmp_path / "r.yaml", rules))
        chunk = make_chunk(file_path="f.md", content="shell\n", is_code=False)
        assert _run(stage, {"f.md": [chunk]})[0].stage == "regex_txt"

    @staticmethod
    def test_legacy_regex_finding_stage_field(make_chunk: Any, tmp_path: Path) -> None:
        rules = [{"id": "x", "pattern": r"shell", "languages": ["python"], "severity": "low"}]
        stage = RegexStage(rules_path=_write_rules(tmp_path / "r.yaml", rules))
        chunk = make_chunk(file_path="f.py", content="shell\n", is_code=True)
        assert _run(stage, {"f.py": [chunk]})[0].stage == "regex"


class TestGracefulDegradation:
    @staticmethod
    def test_ctx_none_returns_empty(tmp_path: Path) -> None:
        rp = _write_rules(tmp_path / "r.yaml", [{"id": "x", "pattern": "x", "languages": ["python"]}])
        assert RegexCodeStage(rules_path=rp).run(ctx=None, upstream={}) == []  # type: ignore[arg-type]
        assert RegexTxtStage(rules_path=rp).run(ctx=None, upstream={}) == []  # type: ignore[arg-type]

    @staticmethod
    def test_no_chunks_returns_empty(tmp_path: Path) -> None:
        rp = _write_rules(tmp_path / "r.yaml", [{"id": "x", "pattern": "x", "languages": ["python"]}])
        assert _run(RegexCodeStage(rules_path=rp), {}) == []
        assert _run(RegexTxtStage(rules_path=rp), {}) == []

    @staticmethod
    def test_unknown_extension_skipped(make_chunk: Any, tmp_path: Path) -> None:
        rp = _write_rules(tmp_path / "r.yaml", [{"id": "x", "pattern": "x", "languages": ["python"]}])
        chunk = make_chunk(file_path="img.png", content="x\n", is_code=True)
        assert _run(RegexCodeStage(rules_path=rp), {"img.png": [chunk]}) == []


class TestLogFileNotScanned:
    """.log files are not scanned by either split stage."""

    @staticmethod
    def test_regex_code_does_not_scan_log(
        make_chunk, tmp_path: Path
    ) -> None:
        from security_skill_scan.stages.regex_stage import RegexCodeStage
        rules = _write_rules(
            tmp_path / "rules.yaml",
            [
                {
                    "id": "any-pattern",
                    "pattern": "anything",
                    "languages": ["python"],
                    "severity": "high",
                    "message": "test",
                }
            ],
        )
        stage = RegexCodeStage(rules_path=rules)
        chunks = {
            "debug.log": [make_chunk("debug.log", _FAKE_AWS_KEY + "\n", is_code=False)],
        }
        findings = _run(stage, chunks)
        assert findings == []  # .log not scanned by code stage

    @staticmethod
    def test_regex_txt_does_not_scan_log(
        make_chunk, tmp_path: Path
    ) -> None:
        from security_skill_scan.stages.regex_stage import RegexTxtStage
        rules = _write_rules(
            tmp_path / "rules.yaml",
            [
                {
                    "id": "text-pattern",
                    "pattern": "anything",
                    "languages": ["text"],
                    "severity": "high",
                    "message": "test",
                }
            ],
        )
        stage = RegexTxtStage(rules_path=rules)
        chunks = {
            "debug.log": [make_chunk("debug.log", _FAKE_AWS_KEY + "\n", is_code=False)],
        }
        findings = _run(stage, chunks)
        assert findings == []  # .log not scanned by text stage either

    @staticmethod
    def test_regex_legacy_does_not_scan_log_either(
        make_chunk, tmp_path: Path
    ) -> None:
        """Backward-compat: legacy RegexStage also skips .log."""
        from security_skill_scan.stages.regex_stage import RegexStage
        rules = _write_rules(
            tmp_path / "rules.yaml",
            [
                {
                    "id": "any",
                    "pattern": "anything",
                    "languages": ["python"],
                    "severity": "high",
                    "message": "test",
                }
            ],
        )
        stage = RegexStage(rules_path=rules)
        chunks = {
            "debug.log": [make_chunk("debug.log", _FAKE_AWS_KEY + "\n", is_code=False)],
        }
        findings = _run(stage, chunks)
        assert findings == []  # .log never scanned by any regex stage

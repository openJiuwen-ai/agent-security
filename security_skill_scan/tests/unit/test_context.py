"""Tests for core/context.py — SkillContextBuilder.

Covers (§12.1):
- Successful build returns a fully populated SkillContext
- SKILL.md stored in raw_files (not in chunks)
- Code/text files are chunked correctly
- Symlink escape detection (is_external=True)
- Size limits: per-file 100 KB, total 5 MB
- UNKNOWN_SKIP extensions → metadata only
- ``chunks_by_ext`` populated correctly
- ``dir_hash`` computed
- Target kind + declaration document supplied by the caller
"""

from __future__ import annotations

import asyncio
import os
import stat
import threading
from pathlib import Path

import pytest

from security_skill_scan.core.context import SkillContextBuilder
from security_skill_scan.core.errors import SkillNotFoundError
from security_skill_scan.core.types import (
    AuditEventType,
    CompressionStatus,
    ExcludedFile,
    FileChunk,
    SkillContext,
    SkillFile,
)


# ═══════════════════════════════════════════════════════════════════════════════
# Fixtures
# ═══════════════════════════════════════════════════════════════════════════════


@pytest.fixture
def builder() -> SkillContextBuilder:
    return SkillContextBuilder()


@pytest.fixture
def mini_skill(tmp_path: Path) -> Path:
    """Create a minimal skill directory with one of each file type."""
    skill = tmp_path / "mini_skill"
    skill.mkdir()
    # SKILL.md
    (skill / "SKILL.md").write_text("# Mini Skill\n\nA test skill.\n")
    # Code file
    (skill / "main.py").write_text("import os\n\ndef hello():\n    print('hi')\n")
    # Text file
    (skill / "README.md").write_text("## Readme\n\nContent here.\n")
    # Config
    (skill / "config.json").write_text('{"version": 1}\n')
    # Binary (should be skipped for content)
    (skill / "icon.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    return skill


# ═══════════════════════════════════════════════════════════════════════════════
# Basic build
# ═══════════════════════════════════════════════════════════════════════════════


class TestBuildBasic:
    """Fundamental SkillContextBuilder.build() behaviour."""

    async def test_cancelling_build_waits_for_worker_thread(
        self,
        builder: SkillContextBuilder,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        started = threading.Event()
        release = threading.Event()
        original_build = getattr(builder, "_build_sync")

        def slow_build(*args: object, **kwargs: object) -> SkillContext:
            started.set()
            release.wait(5)
            return original_build(*args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(builder, "_build_sync", slow_build)
        task = asyncio.create_task(builder.build(tmp_path))
        try:
            assert await asyncio.to_thread(started.wait, 2)
            task.cancel()
            await asyncio.sleep(0.1)
            assert not task.done()
        finally:
            release.set()
        with pytest.raises(asyncio.CancelledError):
            await task

    async def test_returns_skill_context(self, builder: SkillContextBuilder, mini_skill: Path):
        ctx = await builder.build(mini_skill)
        assert isinstance(ctx, SkillContext)
        assert ctx.skill_path == mini_skill.resolve()

    async def test_dir_hash_is_set(self, builder: SkillContextBuilder, mini_skill: Path):
        ctx = await builder.build(mini_skill)
        assert isinstance(ctx.dir_hash, str)
        assert len(ctx.dir_hash) == 64  # SHA-256 hex

    async def test_dir_hash_is_deterministic(self, builder: SkillContextBuilder, mini_skill: Path):
        h1 = (await builder.build(mini_skill)).dir_hash
        h2 = (await builder.build(mini_skill)).dir_hash
        assert h1 == h2

    async def test_files_metadata_includes_all_files(self, builder: SkillContextBuilder, mini_skill: Path):
        ctx = await builder.build(mini_skill)
        rel_paths = {f.relative_path for f in ctx.files}
        # All 5 files should be in metadata
        assert "SKILL.md" in rel_paths
        assert "main.py" in rel_paths
        assert "README.md" in rel_paths
        assert "config.json" in rel_paths
        assert "icon.png" in rel_paths

    async def test_chunks_contains_code_and_text(self, builder: SkillContextBuilder, mini_skill: Path):
        ctx = await builder.build(mini_skill)
        assert "main.py" in ctx.chunks
        assert "README.md" in ctx.chunks
        assert "config.json" in ctx.chunks

    async def test_chunks_excludes_unknown(self, builder: SkillContextBuilder, mini_skill: Path):
        ctx = await builder.build(mini_skill)
        assert "icon.png" not in ctx.chunks


# ═══════════════════════════════════════════════════════════════════════════════
# SKILL.md handling
# ═══════════════════════════════════════════════════════════════════════════════


class TestSkillMdHandling:
    async def test_skill_md_in_raw_files(self, builder: SkillContextBuilder, mini_skill: Path):
        ctx = await builder.build(mini_skill)
        assert "SKILL.md" in ctx.raw_files
        assert "# Mini Skill" in ctx.raw_files["SKILL.md"]

    async def test_skill_md_in_chunks(self, builder: SkillContextBuilder, mini_skill: Path):
        """SKILL.md is now included as a synthetic text chunk (Q1)."""
        ctx = await builder.build(mini_skill)
        assert "SKILL.md" in ctx.chunks
        chunk = ctx.chunks["SKILL.md"][0]
        assert chunk.file_path == "SKILL.md"
        assert chunk.is_code is False

    async def test_skill_md_in_files_metadata(self, builder: SkillContextBuilder, mini_skill: Path):
        ctx = await builder.build(mini_skill)
        skill_md_files = [f for f in ctx.files if f.relative_path == "SKILL.md"]
        assert len(skill_md_files) == 1
        assert skill_md_files[0].is_text is True
        assert skill_md_files[0].content is not None

    async def test_no_skill_md_does_not_crash(self, builder: SkillContextBuilder, tmp_path: Path):
        empty = tmp_path / "empty"
        empty.mkdir()
        (empty / "f.py").write_text("x = 1")
        ctx = await builder.build(empty)
        assert "SKILL.md" not in ctx.raw_files


# ═══════════════════════════════════════════════════════════════════════════════
# Declaration document (supplied by the caller)
# ═══════════════════════════════════════════════════════════════════════════════


@pytest.fixture
def tool_package(tmp_path: Path) -> Path:
    """A tool package: README.md + src code, no SKILL.md."""
    pkg = tmp_path / "tool_pkg"
    (pkg / "src").mkdir(parents=True)
    (pkg / "README.md").write_text("# demo-mcp\n\nRuns a local MCP stdio server.\n")
    (pkg / "src" / "server.py").write_text("def main() -> None:\n    print('up')\n")
    return pkg


@pytest.fixture
def bare_package(tmp_path: Path) -> Path:
    """A package with neither SKILL.md nor README.md."""
    pkg = tmp_path / "bare_pkg"
    (pkg / "src").mkdir(parents=True)
    (pkg / "src" / "server.py").write_text("def main() -> None:\n    print('up')\n")
    return pkg


class TestDeclarationDocResolution:
    """The declaration document is supplied by the caller, never detected."""

    async def test_the_default_declaration_doc_is_skill_md(
        self, builder: SkillContextBuilder, mini_skill: Path
    ):
        ctx = await builder.build(mini_skill)
        assert ctx.declaration_doc == "SKILL.md"
        assert ctx.warnings == []

    async def test_the_caller_supplies_the_declaration_doc(
        self, builder: SkillContextBuilder, tool_package: Path
    ):
        ctx = await builder.build(
            tool_package,
            declaration_doc="README.md",
        )
        assert ctx.declaration_doc == "README.md"

    async def test_a_missing_declaration_file_is_handled(
        self, builder: SkillContextBuilder, bare_package: Path
    ):
        """A declared document that is not there — not a crash, not a guess."""
        ctx = await builder.build(
            bare_package,
            declaration_doc="README.md",
        )
        assert ctx.declaration_doc == "README.md"
        assert "README.md" not in ctx.raw_files
        assert "README.md" not in ctx.chunks

    async def test_the_declaration_doc_is_not_detected_from_content(
        self, builder: SkillContextBuilder, tmp_path: Path
    ):
        """A root holding SKILL.md is still whatever the caller said it is."""
        pkg = tmp_path / "both"
        pkg.mkdir()
        (pkg / "SKILL.md").write_text("# doc\n")
        (pkg / "README.md").write_text("# readme\n")
        ctx = await builder.build(
            pkg,
            declaration_doc="README.md",
        )
        assert ctx.declaration_doc == "README.md"

    async def test_declaration_doc_in_raw_files(
        self, builder: SkillContextBuilder, tool_package: Path
    ):
        ctx = await builder.build(tool_package, declaration_doc="README.md")
        assert "README.md" in ctx.raw_files
        assert "demo-mcp" in ctx.raw_files["README.md"]

    async def test_declaration_doc_in_chunks_is_text(
        self, builder: SkillContextBuilder, tool_package: Path
    ):
        """Synthetic chunk so text-oriented stages (regex_txt, llm_discovery_text) see it."""
        ctx = await builder.build(tool_package, declaration_doc="README.md")
        assert "README.md" in ctx.chunks
        chunk = ctx.chunks["README.md"][0]
        assert chunk.file_path == "README.md"
        assert chunk.is_code is False
        assert chunk.is_truncated is False

    async def test_a_skill_md_next_to_the_declaration_doc_is_ordinary_text(
        self, builder: SkillContextBuilder, tool_package: Path
    ):
        ctx = await builder.build(tool_package, declaration_doc="README.md")
        assert "SKILL.md" not in ctx.chunks
        assert "SKILL.md" not in ctx.raw_files

    async def test_declaration_doc_in_files_metadata(
        self, builder: SkillContextBuilder, tool_package: Path
    ):
        ctx = await builder.build(tool_package, declaration_doc="README.md")
        readme = [f for f in ctx.files if f.relative_path == "README.md"]
        assert len(readme) == 1
        assert readme[0].is_text is True
        assert readme[0].content is not None
        assert readme[0].extension == ".md"

    async def test_package_code_still_chunked(
        self, builder: SkillContextBuilder, tool_package: Path
    ):
        ctx = await builder.build(tool_package, declaration_doc="README.md")
        assert "src/server.py" in ctx.chunks

    async def test_a_manifest_file_is_just_another_text_file(
        self, builder: SkillContextBuilder, tool_package: Path
    ):
        """No manifest format is special-cased any more."""
        (tool_package / "manifest.yaml").write_text("runtime:\n  type: tools\n")
        ctx = await builder.build(
            tool_package,
            declaration_doc="README.md",
        )
        assert ctx.declaration_doc == "README.md"
        assert "manifest.yaml" in ctx.chunks
        assert ctx.warnings == []


# ═══════════════════════════════════════════════════════════════════════════════
# Symlink escape detection
# ═══════════════════════════════════════════════════════════════════════════════


class TestSymlinkEscape:
    """Symlink pointing outside the skill directory → is_external=True."""

    async def test_symlink_escape_detected(self, builder: SkillContextBuilder, tmp_path: Path):
        skill = tmp_path / "skill"
        skill.mkdir()
        outside = tmp_path / "outside.txt"
        outside.write_text("sensitive data")
        # Symlink inside skill → outside
        link = skill / "escape_link.txt"
        link.symlink_to(outside)
        ctx = await builder.build(skill)
        escape_files = [f for f in ctx.files if f.is_external]
        assert len(escape_files) >= 1
        ef = escape_files[0]
        assert ef.relative_path == "escape_link.txt"
        assert ef.is_symlink is True
        assert ef.is_external is True
        # The escaped file should NOT have chunks
        assert "escape_link.txt" not in ctx.chunks

    async def test_symlink_inside_is_allowed(self, builder: SkillContextBuilder, tmp_path: Path):
        skill = tmp_path / "skill"
        skill.mkdir()
        inside = skill / "real.txt"
        inside.write_text("hello")
        link = skill / "link_to_inside.txt"
        link.symlink_to(inside)
        ctx = await builder.build(skill)
        inside_files = [f for f in ctx.files if f.relative_path == "link_to_inside.txt"]
        assert len(inside_files) == 1
        assert inside_files[0].is_external is False
        # Should have chunks (it's a text file)
        assert "link_to_inside.txt" in ctx.chunks

    async def test_symlink_inside_directory(self, builder: SkillContextBuilder, tmp_path: Path):
        """Symlink to a directory inside the skill → real contents are reachable
        under their original path (``rglob`` does not follow directory symlinks).
        """
        skill = tmp_path / "skill"
        skill.mkdir()
        sub = skill / "sub"
        sub.mkdir()
        (sub / "inner.py").write_text("x = 1")
        link = skill / "linked"
        link.symlink_to(sub, target_is_directory=True)
        ctx = await builder.build(skill)
        rel_paths = {f.relative_path for f in ctx.files}
        # Real directory contents appear under their real path
        assert "sub/inner.py" in rel_paths
        # The symlink to directory is not a regular file → not in files list
        # (directory symlinks are not traversed by rglob by default)
        assert "linked" not in rel_paths

    async def test_symlink_broken_skipped(self, builder: SkillContextBuilder, tmp_path: Path):
        """Broken symlink → skipped (OSError on stat)."""
        skill = tmp_path / "skill"
        skill.mkdir()
        link = skill / "broken_link"
        link.symlink_to(tmp_path / "nonexistent")
        # Should not crash
        ctx = await builder.build(skill)
        # Broken symlinks might or might not appear in files depending on stat behavior
        # The key thing is no exception is raised


# ═══════════════════════════════════════════════════════════════════════════════
# Size limits
# ═══════════════════════════════════════════════════════════════════════════════


class TestSizeLimits:
    """Total scan size limits and excluded-file tracking."""

    async def test_total_exceeds_max_scan_size_populates_excluded_files(
        self, builder: SkillContextBuilder, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Once total scanned bytes exceeds MAX_TOTAL_SCAN_SIZE, remaining
        code/text files are recorded in excluded_files and skipped for content.
        """
        monkeypatch.setattr(SkillContextBuilder, "MAX_TOTAL_SCAN_SIZE", 100_000)  # 100 KB
        skill = tmp_path / "skill"
        skill.mkdir()
        # File A — 60 KB (under limit)
        (skill / "a.txt").write_text("a" * 60_000)
        # File B — 60 KB (total would be 120 KB > 100 KB → excluded)
        (skill / "b.txt").write_text("b" * 60_000)
        # File C — 60 KB (also excluded)
        (skill / "c.txt").write_text("c" * 60_000)

        ctx = await builder.build(skill)

        # "a.txt" should be in chunks (under limit)
        assert "a.txt" in ctx.chunks

        # "b.txt" and "c.txt" should be in excluded_files
        excluded_rel = {ef.relative_path for ef in ctx.excluded_files}
        assert "b.txt" in excluded_rel
        assert "c.txt" in excluded_rel
        # They should also be in files metadata
        assert "b.txt" in {f.relative_path for f in ctx.files}
        assert "c.txt" in {f.relative_path for f in ctx.files}
        # But NOT in chunks
        assert "b.txt" not in ctx.chunks
        assert "c.txt" not in ctx.chunks

        # Verify ExcludedFile fields
        b_excluded = next(ef for ef in ctx.excluded_files if ef.relative_path == "b.txt")
        assert b_excluded.reason == "exceeds_total_scan_size"
        assert b_excluded.size_bytes == 60_000

    async def test_total_limit_respected_with_mixed_types(
        self, builder: SkillContextBuilder, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Both code and text files are tracked when the total limit is reached."""
        monkeypatch.setattr(SkillContextBuilder, "MAX_TOTAL_SCAN_SIZE", 30_000)  # 30 KB
        skill = tmp_path / "skill"
        skill.mkdir()
        (skill / "a.py").write_text("x = 1\n" * 2000)  # ~12 KB — fits
        (skill / "b.md").write_text("y\n" * 2000)       # ~4 KB — total ~16 KB, fits
        # c.py alone is ~48 KB > remaining ~14 KB of budget → excluded.
        # total_bytes stays ~16 KB (not updated for excluded files).
        (skill / "c.py").write_text("z = 1\n" * 8000)   # excluded (total would be ~64 KB)
        # d.txt would make total ~20 KB which is under 30 KB limit,
        # so it gets added (total_bytes wasn't updated for c.py skip).
        (skill / "d.txt").write_text("w\n" * 2000)

        ctx = await builder.build(skill)

        assert "a.py" in ctx.chunks
        assert "b.md" in ctx.chunks
        assert "d.txt" in ctx.chunks  # fits because total_bytes unchanged after c.py skip
        excluded_rel = {ef.relative_path for ef in ctx.excluded_files}
        # Only c.py exceeds the remaining budget
        assert "c.py" in excluded_rel
        assert len(excluded_rel) == 1
        assert all(ef.reason == "exceeds_total_scan_size" for ef in ctx.excluded_files)

    async def test_oversized_declaration_is_rejected_before_read(
        self, builder: SkillContextBuilder, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(SkillContextBuilder, "MAX_TEXT_FILE_SIZE", 32)
        skill = tmp_path / "skill"
        skill.mkdir()
        (skill / "SKILL.md").write_text("x" * 100)

        ctx = await builder.build(skill)

        assert "SKILL.md" not in ctx.raw_files
        assert "SKILL.md" not in ctx.chunks
        assert "SKILL.md" in {f.relative_path for f in ctx.files}
        excluded = next(ef for ef in ctx.excluded_files if ef.relative_path == "SKILL.md")
        assert excluded.reason == "exceeds_file_size"
        assert excluded.size_bytes == 100

    async def test_oversized_readme_is_excluded_but_other_files_continue(
        self, builder: SkillContextBuilder, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """README.md is an ordinary text file for size-limit purposes."""
        monkeypatch.setattr(SkillContextBuilder, "MAX_TEXT_FILE_SIZE", 32)
        pkg = tmp_path / "pkg"
        pkg.mkdir()
        (pkg / "README.md").write_text("x" * 100)
        (pkg / "tool.py").write_text("x = 1\n")

        ctx = await builder.build(pkg, declaration_doc="README.md")

        assert "README.md" not in ctx.raw_files
        assert "README.md" not in ctx.chunks
        excluded = next(ef for ef in ctx.excluded_files if ef.relative_path == "README.md")
        assert excluded.reason == "exceeds_file_size"
        assert excluded.size_bytes == 100
        assert "tool.py" in ctx.chunks

    @pytest.mark.parametrize("name", ["big.py", "big.md"])
    async def test_oversized_ordinary_file_is_excluded_and_others_continue(
        self,
        builder: SkillContextBuilder,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        name: str,
    ):
        monkeypatch.setattr(SkillContextBuilder, "MAX_TEXT_FILE_SIZE", 32)
        skill = tmp_path / "skill"
        skill.mkdir()
        (skill / "SKILL.md").write_text("# x\n")
        (skill / name).write_text("x" * 100)
        (skill / "small.py").write_text("x = 1\n")

        ctx = await builder.build(skill)

        assert name not in ctx.chunks
        assert name not in ctx.raw_files
        excluded = next(ef for ef in ctx.excluded_files if ef.relative_path == name)
        assert excluded.reason == "exceeds_file_size"
        assert excluded.size_bytes == 100
        assert "small.py" in ctx.chunks
        assert "SKILL.md" in ctx.chunks

    @pytest.mark.parametrize("name", ["limit.py", "limit.md"])
    @pytest.mark.parametrize(("size", "kept"), [(64, True), (65, False)])
    async def test_ordinary_file_size_limit_boundary(
        self,
        builder: SkillContextBuilder,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        name: str,
        size: int,
        kept: bool,
    ):
        monkeypatch.setattr(SkillContextBuilder, "MAX_TEXT_FILE_SIZE", 64)
        skill = tmp_path / "skill"
        skill.mkdir()
        (skill / "SKILL.md").write_text("# demo\n")
        (skill / name).write_bytes(b"x" * size)

        ctx = await builder.build(skill)

        assert (name in ctx.chunks) is kept
        assert (name in ctx.raw_files) is kept
        excluded = [
            ef for ef in ctx.excluded_files if ef.relative_path == name
        ]
        if kept:
            assert excluded == []
        else:
            assert len(excluded) == 1
            assert excluded[0].reason == "exceeds_file_size"
            assert excluded[0].size_bytes == size

    @pytest.mark.parametrize(("size", "kept"), [(64, True), (65, False)])
    async def test_declaration_size_limit_boundary(
        self,
        builder: SkillContextBuilder,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        size: int,
        kept: bool,
    ):
        monkeypatch.setattr(SkillContextBuilder, "MAX_TEXT_FILE_SIZE", 64)
        skill = tmp_path / "skill"
        skill.mkdir()
        (skill / "SKILL.md").write_bytes(b"x" * size)

        ctx = await builder.build(skill)

        assert ("SKILL.md" in ctx.chunks) is kept
        assert ("SKILL.md" in ctx.raw_files) is kept
        excluded = [
            ef for ef in ctx.excluded_files if ef.relative_path == "SKILL.md"
        ]
        if kept:
            assert excluded == []
        else:
            assert len(excluded) == 1
            assert excluded[0].reason == "exceeds_file_size"
            assert excluded[0].size_bytes == size

    async def test_file_size_limit_takes_precedence_over_total_budget(
        self,
        builder: SkillContextBuilder,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ):
        monkeypatch.setattr(SkillContextBuilder, "MAX_TEXT_FILE_SIZE", 64)
        monkeypatch.setattr(SkillContextBuilder, "MAX_TOTAL_SCAN_SIZE", 10)
        skill = tmp_path / "skill"
        skill.mkdir()
        (skill / "a.py").write_bytes(b"x" * 65)

        ctx = await builder.build(skill)

        excluded = next(ef for ef in ctx.excluded_files if ef.relative_path == "a.py")
        assert excluded.reason == "exceeds_file_size"

    async def test_declaration_bytes_count_toward_total_budget(
        self, builder: SkillContextBuilder, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(SkillContextBuilder, "MAX_TOTAL_SCAN_SIZE", 50)
        skill = tmp_path / "skill"
        skill.mkdir()
        (skill / "SKILL.md").write_text("x" * 40)
        (skill / "a.txt").write_text("y" * 20)

        ctx = await builder.build(skill)

        assert "SKILL.md" in ctx.raw_files
        assert "a.txt" not in ctx.chunks
        excluded = next(ef for ef in ctx.excluded_files if ef.relative_path == "a.txt")
        assert excluded.reason == "exceeds_total_scan_size"

    @staticmethod
    def test_builder_constants():
        assert SkillContextBuilder.MAX_TEXT_FILE_SIZE == 10_000_000
        assert SkillContextBuilder.MAX_TOTAL_SCAN_SIZE == 100_000_000


class TestExcludedFiles:
    """ExcludedFile dataclass and excluded_files population."""

    @staticmethod
    def test_excluded_file_dataclass():
        ef = ExcludedFile(relative_path="foo.txt", reason="exceeds_total_scan_size", size_bytes=999)
        assert ef.relative_path == "foo.txt"
        assert ef.reason == "exceeds_total_scan_size"
        assert ef.size_bytes == 999

    async def test_skill_context_has_excluded_files_default(self, builder: SkillContextBuilder, mini_skill: Path):
        ctx = await builder.build(mini_skill)
        # mini_skill is tiny — no files should be excluded
        assert ctx.excluded_files == []

    @staticmethod
    def test_excluded_file_emits_audit_event_type():
        """``file_excluded`` is a valid AuditEventType."""
        from typing import get_args
        valid_types = get_args(AuditEventType)
        assert "file_excluded" in valid_types


# ═══════════════════════════════════════════════════════════════════════════════
# Chunks_by_ext
# ═══════════════════════════════════════════════════════════════════════════════


class TestChunksByExt:
    """``chunks_by_ext`` groups chunks by file extension."""

    async def test_has_expected_extensions(self, builder: SkillContextBuilder, mini_skill: Path):
        ctx = await builder.build(mini_skill)
        assert ".py" in ctx.chunks_by_ext
        assert ".md" in ctx.chunks_by_ext
        assert ".json" in ctx.chunks_by_ext

    async def test_py_chunks_have_ast(self, builder: SkillContextBuilder, mini_skill: Path):
        ctx = await builder.build(mini_skill)
        for chunk in ctx.chunks_by_ext.get(".py", []):
            assert chunk.compression_status == CompressionStatus.AST_COMPRESSED
            assert chunk.ast_summary is not None

    async def test_text_chunks_have_no_ast(self, builder: SkillContextBuilder, mini_skill: Path):
        ctx = await builder.build(mini_skill)
        for chunk in ctx.chunks_by_ext.get(".md", []):
            assert chunk.compression_status == CompressionStatus.RAW
            assert chunk.ast_summary is None

    async def test_chunks_by_ext_empty_for_unknown(self, builder: SkillContextBuilder, mini_skill: Path):
        ctx = await builder.build(mini_skill)
        # .png extension should not appear in chunks_by_ext
        assert ".png" not in ctx.chunks_by_ext


# ═══════════════════════════════════════════════════════════════════════════════
# File content verification
# ═══════════════════════════════════════════════════════════════════════════════


class TestFileContent:
    """Verify files are properly read and chunk content is correct."""

    async def test_raw_files_has_small_files(self, builder: SkillContextBuilder, mini_skill: Path):
        ctx = await builder.build(mini_skill)
        assert "main.py" in ctx.raw_files
        assert "import os" in ctx.raw_files["main.py"]

    async def test_chunk_content_matches(self, builder: SkillContextBuilder, mini_skill: Path):
        ctx = await builder.build(mini_skill)
        chunks = ctx.chunks.get("main.py", [])
        assert len(chunks) == 1
        assert "import os" in chunks[0].content
        assert chunks[0].start_line == 1

    async def test_non_existent_directory(self, builder: SkillContextBuilder, tmp_path: Path):
        missing = tmp_path / "nope"
        with pytest.raises(SkillNotFoundError):
            await builder.build(missing)


# ═══════════════════════════════════════════════════════════════════════════════
# Regression: encoding errors
# ═══════════════════════════════════════════════════════════════════════════════


class TestEncodingErrors:
    """Files with encoding issues should be handled gracefully."""

    async def test_binary_like_text_suffix_does_not_crash(self, builder: SkillContextBuilder, tmp_path: Path):
        """A .py file with binary content (not valid UTF-8) read with errors='ignore'."""
        skill = tmp_path / "skill"
        skill.mkdir()
        f = skill / "corrupted.py"
        f.write_bytes(b"import os\n# \xff\xfe\x00\x01\nx = 1\n")
        # Should not crash
        ctx = await builder.build(skill)
        assert "corrupted.py" in ctx.chunks

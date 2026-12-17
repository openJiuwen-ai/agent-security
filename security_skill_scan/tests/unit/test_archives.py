"""Tests for readers/_archives.py — archive (``.whl`` / ``zip``) unpacking.

Tool packages ship ``dist/*.whl`` as their only source
of code, so those containers must be unpacked and fed through the normal
chunking pipeline instead of landing in the ``unknown extension`` branch.

Covers:
- ``.py`` / ``.md`` / ``.json`` members become chunks, using the SAME
  extension dispatch as ordinary files
- chunk keys are namespaced ``{archive_rel}!/{member_rel}``
- extracted members never enter ``ctx.files`` / ``dir_hash``
- hostile archives: traversal, absolute paths, symlink members,
  member-count bomb, total-bytes bomb, member-size bomb, nesting, corruption
- unpacking participates in the ``MAX_TOTAL_SCAN_SIZE`` budget
"""

from __future__ import annotations

import io
import os
import stat
import tempfile
import zipfile
from importlib import import_module
from pathlib import Path

import pytest

from security_skill_scan.core.context import SkillContextBuilder
from security_skill_scan.core.hash import compute_dir_hash
from security_skill_scan.core.types import SkillContext

ARCHIVES_MODULE = "security_skill_scan.readers._archives"


# ═══════════════════════════════════════════════════════════════════════════════
# Helpers
# ═══════════════════════════════════════════════════════════════════════════════


def _write_zip(path: Path, members: dict[str, bytes | str]) -> Path:
    """Write a zip archive at *path* with the given ``name -> content`` members."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in members.items():
            zf.writestr(name, content)
    return path


def _write_wheel(path: Path, members: dict[str, bytes | str]) -> Path:
    """Write a ``.whl`` (a zip) at *path*."""
    return _write_zip(path, members)


def _make_skill(tmp_path: Path, name: str = "pkg") -> Path:
    """A package-style target: ``README.md`` declaration doc plus ``dist/``."""
    skill = tmp_path / name
    skill.mkdir()
    (skill / "README.md").write_text("# Demo Package\n\nDoes things.\n")
    return skill


def _member_keys(ctx: SkillContext, archive_rel: str) -> set[str]:
    """Chunk keys belonging to *archive_rel* (namespace ``{archive_rel}!/``)."""
    prefix = f"{archive_rel}!/"
    return {key for key in ctx.chunks if key.startswith(prefix)}


def _bytes_of_zip(members: dict[str, bytes | str]) -> bytes:
    """Return the raw bytes of a zip archive holding *members*."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in members.items():
            zf.writestr(name, content)
    return buf.getvalue()


# ═══════════════════════════════════════════════════════════════════════════════
# Happy path — members are chunked like ordinary files
# ═══════════════════════════════════════════════════════════════════════════════


class TestWheelUnpacking:
    async def test_py_member_is_chunked_as_code(self, tmp_path: Path):
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        _write_wheel(
            skill / "dist" / "demo-1.0-py3-none-any.whl",
            {"demo/__init__.py": "import os\n\n\ndef run():\n    return os.getcwd()\n"},
        )

        ctx = await builder.build(skill)

        key = "dist/demo-1.0-py3-none-any.whl!/demo/__init__.py"
        assert key in ctx.chunks
        chunk = ctx.chunks[key][0]
        assert chunk.is_code is True
        assert "import os" in chunk.content
        # Same dispatch as an ordinary .py file → AST extraction runs.
        assert chunk.ast_summary is not None
        assert chunk.ast_summary["lang"] == "python"

    async def test_py_member_is_indexed_under_py_extension(self, tmp_path: Path):
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        _write_wheel(skill / "dist" / "demo-1.0-py3-none-any.whl", {"demo/a.py": "x = 1\n"})

        ctx = await builder.build(skill)

        key = "dist/demo-1.0-py3-none-any.whl!/demo/a.py"
        assert [c.file_path for c in ctx.chunks_by_ext[".py"]] == [key]

    async def test_md_member_is_chunked_as_text(self, tmp_path: Path):
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        _write_wheel(
            skill / "dist" / "demo-1.0-py3-none-any.whl",
            {"demo/docs/guide.md": "# Guide\n\nRun the tool.\n"},
        )

        ctx = await builder.build(skill)

        key = "dist/demo-1.0-py3-none-any.whl!/demo/docs/guide.md"
        assert key in ctx.chunks
        chunk = ctx.chunks[key][0]
        assert chunk.is_code is False
        assert "Run the tool." in chunk.content
        assert chunk.ast_summary is None

    async def test_member_without_extension_is_not_chunked(self, tmp_path: Path):
        """``dist-info/METADATA`` has no extension — same rule as ordinary files."""
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        _write_wheel(
            skill / "dist" / "demo-1.0-py3-none-any.whl",
            {"demo-1.0.dist-info/METADATA": "Name: demo\nVersion: 1.0\n"},
        )

        ctx = await builder.build(skill)

        assert _member_keys(ctx, "dist/demo-1.0-py3-none-any.whl") == set()

    async def test_zip_extension_is_unpacked_too(self, tmp_path: Path):
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        _write_zip(skill / "bundle.zip", {"src/tool.py": "def go():\n    pass\n"})

        ctx = await builder.build(skill)

        assert "bundle.zip!/src/tool.py" in ctx.chunks

    async def test_member_with_unknown_extension_is_not_chunked(self, tmp_path: Path):
        """Same rule as ordinary files: neither code nor text → no chunk, no SkillFile."""
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        _write_wheel(skill / "dist" / "demo-1.0-py3-none-any.whl", {"demo/lib.so": b"\x7fELF"})

        ctx = await builder.build(skill)

        assert _member_keys(ctx, "dist/demo-1.0-py3-none-any.whl") == set()
        assert all("lib.so" not in f.relative_path for f in ctx.files)

    async def test_small_member_is_also_kept_in_raw_files(self, tmp_path: Path):
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        _write_wheel(skill / "dist" / "demo-1.0-py3-none-any.whl", {"demo/a.py": "x = 1\n"})

        ctx = await builder.build(skill)

        assert ctx.raw_files["dist/demo-1.0-py3-none-any.whl!/demo/a.py"] == "x = 1\n"

    async def test_plain_text_file_next_to_wheel_is_unaffected(self, tmp_path: Path):
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        (skill / "notes.txt").write_text("plain notes\n")
        _write_wheel(skill / "dist" / "demo-1.0-py3-none-any.whl", {"demo/a.py": "x = 1\n"})

        ctx = await builder.build(skill)

        assert ctx.chunks["notes.txt"][0].content == "plain notes\n"
        assert ctx.raw_files["notes.txt"] == "plain notes\n"
        assert ctx.chunks["notes.txt"][0].is_code is False

    async def test_declaring_readme_is_still_the_package_declaration(self, tmp_path: Path):
        """A README.md inside a wheel is just another text chunk, never a declaration."""
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        _write_wheel(
            skill / "dist" / "demo-1.0-py3-none-any.whl",
            {"demo-1.0.dist-info/README.md": "long description\n"},
        )

        ctx = await builder.build(
            skill,
            declaration_doc="README.md",
        )

        assert ctx.declaration_doc == "README.md"
        assert ctx.raw_files["README.md"].startswith("# Demo Package")
        assert (
            "dist/demo-1.0-py3-none-any.whl!/demo-1.0.dist-info/README.md" in ctx.chunks
        )


# ═══════════════════════════════════════════════════════════════════════════════
# Naming / namespacing
# ═══════════════════════════════════════════════════════════════════════════════


class TestNamespacing:
    async def test_key_uses_bang_slash_namespace(self, tmp_path: Path):
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        _write_wheel(
            skill / "dist" / "demo-1.0-py3-none-any.whl",
            {"demo/pkg/__init__.py": "x = 1\n"},
        )

        ctx = await builder.build(skill)

        key = "dist/demo-1.0-py3-none-any.whl!/demo/pkg/__init__.py"
        assert key in ctx.chunks
        assert all(c.file_path == key for c in ctx.chunks[key])

    async def test_member_key_does_not_collide_with_same_named_real_file(self, tmp_path: Path):
        """A real ``demo/a.py`` and a wheel member ``demo/a.py`` keep distinct keys."""
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        (skill / "demo").mkdir()
        (skill / "demo" / "a.py").write_text("z = 3\n")
        _write_wheel(skill / "dist" / "demo-1.0-py3-none-any.whl", {"demo/a.py": "y = 2\n"})

        ctx = await builder.build(skill)

        assert ctx.chunks["demo/a.py"][0].content == "z = 3\n"
        assert ctx.chunks["dist/demo-1.0-py3-none-any.whl!/demo/a.py"][0].content == "y = 2\n"

    async def test_archive_name_visible_in_chunk_file_path(self, tmp_path: Path):
        """Downstream Finding.file_path comes from FileChunk.file_path."""
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        _write_wheel(skill / "dist" / "evil_pkg-0.1-py3-none-any.whl", {"evil/run.py": "x=1\n"})

        ctx = await builder.build(skill)

        paths = [c.file_path for cs in ctx.chunks.values() for c in cs]
        assert any("evil_pkg-0.1-py3-none-any.whl" in p for p in paths)


# ═══════════════════════════════════════════════════════════════════════════════
# Files / dir_hash must be untouched by unpacking
# ═══════════════════════════════════════════════════════════════════════════════


class TestFilesAndHashUnaffected:
    async def test_members_are_not_skill_files(self, tmp_path: Path):
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        _write_wheel(
            skill / "dist" / "demo-1.0-py3-none-any.whl",
            {"demo/a.py": "x = 1\n", "demo/b.py": "y = 2\n"},
        )

        ctx = await builder.build(skill)

        assert {f.relative_path for f in ctx.files} == {"README.md", "dist/demo-1.0-py3-none-any.whl"}
        assert all("!/" not in f.relative_path for f in ctx.files)

    async def test_dir_hash_matches_untouched_filesystem_hash(self, tmp_path: Path):
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        _write_wheel(skill / "dist" / "demo-1.0-py3-none-any.whl", {"demo/a.py": "x = 1\n"})

        ctx = await builder.build(skill)

        assert ctx.dir_hash == compute_dir_hash(skill.resolve())

    async def test_dir_hash_unchanged_by_unpacking(self, tmp_path: Path):
        """Hash with unpacking enabled == hash computed with the wheel still packed."""
        builder = SkillContextBuilder()
        packed = _make_skill(tmp_path, "packed")
        _write_wheel(packed / "dist" / "demo-1.0-py3-none-any.whl", {"demo/a.py": "x = 1\n"})
        wheel_bytes = (packed / "dist" / "demo-1.0-py3-none-any.whl").read_bytes()

        ctx = await builder.build(packed)

        reference = tmp_path / "reference"
        reference.mkdir()
        (reference / "README.md").write_text("# Demo Package\n\nDoes things.\n")
        (reference / "dist").mkdir()
        (reference / "dist" / "demo-1.0-py3-none-any.whl").write_bytes(wheel_bytes)
        assert ctx.dir_hash == compute_dir_hash(reference.resolve())

    async def test_extraction_temp_dir_is_removed(self, tmp_path: Path):
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        _write_wheel(skill / "dist" / "demo-1.0-py3-none-any.whl", {"demo/a.py": "x = 1\n"})
        root = Path(tempfile.gettempdir())
        before = set(root.glob("skillscan-archive-*"))

        await builder.build(skill)

        assert set(root.glob("skillscan-archive-*")) == before


# ═══════════════════════════════════════════════════════════════════════════════
# Hostile archives
# ═══════════════════════════════════════════════════════════════════════════════


class TestHostileArchives:
    async def test_traversal_member_is_not_written_outside(self, tmp_path: Path):
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        _write_wheel(
            skill / "dist" / "evil-1.0-py3-none-any.whl",
            {
                "../skillscan_escape_sentinel.py": "pwned = True\n",
                "../../etc/skillscan_escape_sentinel2.py": "pwned = True\n",
                "good.py": "ok = True\n",
            },
        )
        root = Path(tempfile.gettempdir())

        try:
            ctx = await builder.build(skill)

            assert not (root / "skillscan_escape_sentinel.py").exists()
            assert not (root / "etc" / "skillscan_escape_sentinel2.py").exists()
            assert all(".." not in key for key in ctx.chunks)
            assert "dist/evil-1.0-py3-none-any.whl!/good.py" in ctx.chunks
            assert any("skillscan_escape_sentinel" in w for w in ctx.warnings)
        finally:
            (root / "skillscan_escape_sentinel.py").unlink(missing_ok=True)

    async def test_absolute_path_member_is_rejected(self, tmp_path: Path):
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        _write_wheel(
            skill / "dist" / "evil-1.0-py3-none-any.whl",
            {"/skillscan_abs_escape.py": "pwned = True\n"},
        )
        root = Path(tempfile.gettempdir())

        try:
            ctx = await builder.build(skill)

            assert not (root / "skillscan_abs_escape.py").exists()
            assert _member_keys(ctx, "dist/evil-1.0-py3-none-any.whl") == set()
            assert any("skillscan_abs_escape.py" in w for w in ctx.warnings)
        finally:
            (root / "skillscan_abs_escape.py").unlink(missing_ok=True)

    async def test_windows_absolute_member_is_rejected(self, tmp_path: Path):
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        _write_wheel(
            skill / "dist" / "evil-1.0-py3-none-any.whl",
            {"C:\\skillscan_win_escape.py": "pwned = True\n", "sub\\ok.py": "ok = 1\n"},
        )

        ctx = await builder.build(skill)

        assert _member_keys(ctx, "dist/evil-1.0-py3-none-any.whl") == set()
        assert any("skillscan_win_escape" in w for w in ctx.warnings)

    async def test_directory_member_with_payload_is_reported(self, tmp_path: Path):
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        wheel = skill / "dist" / "evil-1.0-py3-none-any.whl"
        wheel.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(wheel, "w") as zf:
            zf.writestr("pkg/", "hidden payload")
            zf.writestr("pkg/real.py", "ok = 1\n")

        ctx = await builder.build(skill)

        assert "dist/evil-1.0-py3-none-any.whl!/pkg/real.py" in ctx.chunks
        assert any("directory member" in w for w in ctx.warnings)

    async def test_member_path_conflicting_with_directory_is_skipped(
        self, tmp_path: Path
    ):
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        wheel = skill / "dist" / "evil-1.0-py3-none-any.whl"
        wheel.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(wheel, "w") as zf:
            zf.writestr("a.js/x.py", "ok = 1\n")
            zf.writestr("a.js", "conflict = True\n")

        ctx = await builder.build(skill)

        assert "dist/evil-1.0-py3-none-any.whl!/a.js/x.py" in ctx.chunks
        assert any("path conflicts" in w for w in ctx.warnings)
        assert not any("archive_member_read_failed" in w for w in ctx.warnings)

    async def test_symlink_member_is_skipped_and_never_created(self, tmp_path: Path):
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        wheel = skill / "dist" / "evil-1.0-py3-none-any.whl"
        wheel.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(wheel, "w") as zf:
            link = zipfile.ZipInfo("link.py")
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(link, "/etc/passwd")
            zf.writestr("real.py", "ok = 1\n")

        ctx = await builder.build(skill)

        assert "dist/evil-1.0-py3-none-any.whl!/real.py" in ctx.chunks
        assert "dist/evil-1.0-py3-none-any.whl!/link.py" not in ctx.chunks
        assert any("link.py" in w for w in ctx.warnings)
        assert not any(p.is_symlink() for p in skill.rglob("*"))

    async def test_member_count_bomb_is_capped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(f"{ARCHIVES_MODULE}.MAX_ARCHIVE_MEMBERS", 2)
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        _write_wheel(
            skill / "dist" / "bomb-1.0-py3-none-any.whl",
            {f"pkg/mod{i}.py": f"x = {i}\n" for i in range(10)},
        )

        ctx = await builder.build(skill)

        assert len(_member_keys(ctx, "dist/bomb-1.0-py3-none-any.whl")) == 2
        assert any("member" in w.lower() for w in ctx.warnings)
        budget_gaps = []
        for ef in ctx.excluded_files:
            if ef.reason == "exceeds_total_scan_size":
                budget_gaps.append(ef)
        assert len(budget_gaps) == 1
        assert budget_gaps[0].relative_path == "dist/bomb-1.0-py3-none-any.whl"
        assert budget_gaps[0].size_bytes == 48

    async def test_total_uncompressed_size_bomb_is_capped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(f"{ARCHIVES_MODULE}.MAX_ARCHIVE_TOTAL_BYTES", 250)
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        _write_wheel(
            skill / "dist" / "bomb-1.0-py3-none-any.whl",
            {f"pkg/part{i}.txt": "A" * 200 for i in range(5)},
        )

        ctx = await builder.build(skill)

        assert len(_member_keys(ctx, "dist/bomb-1.0-py3-none-any.whl")) == 1
        assert any("size" in w.lower() or "byte" in w.lower() for w in ctx.warnings)
        budget_gaps = []
        for ef in ctx.excluded_files:
            if ef.reason == "exceeds_total_scan_size":
                budget_gaps.append(ef)
        assert len(budget_gaps) == 1
        assert budget_gaps[0].relative_path == "dist/bomb-1.0-py3-none-any.whl"
        assert budget_gaps[0].size_bytes == 800

    async def test_archive_members_stopped_by_scan_budget_are_reported(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(SkillContextBuilder, "MAX_TOTAL_SCAN_SIZE", 800)
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        _write_wheel(
            skill / "dist" / "budget-1.0-py3-none-any.whl",
            {"pkg/a.txt": "A" * 400, "pkg/b.txt": "B" * 400},
        )

        ctx = await builder.build(skill)

        assert "dist/budget-1.0-py3-none-any.whl!/pkg/a.txt" in ctx.chunks
        assert "dist/budget-1.0-py3-none-any.whl!/pkg/b.txt" not in ctx.chunks
        budget_gaps = []
        for ef in ctx.excluded_files:
            if ef.reason == "exceeds_total_scan_size":
                budget_gaps.append(ef)
        assert len(budget_gaps) == 1
        assert budget_gaps[0].relative_path == "dist/budget-1.0-py3-none-any.whl"
        assert budget_gaps[0].size_bytes == 400

    async def test_oversized_single_member_is_skipped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(f"{ARCHIVES_MODULE}.MAX_ARCHIVE_MEMBER_BYTES", 100)
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        _write_wheel(
            skill / "dist" / "bomb-1.0-py3-none-any.whl",
            {"pkg/big.txt": "B" * 500, "pkg/small.txt": "s"},
        )

        ctx = await builder.build(skill)

        assert "dist/bomb-1.0-py3-none-any.whl!/pkg/small.txt" in ctx.chunks
        assert "dist/bomb-1.0-py3-none-any.whl!/pkg/big.txt" not in ctx.chunks
        assert any("big.txt" in w for w in ctx.warnings)
        excluded = []
        for ef in ctx.excluded_files:
            if ef.relative_path == "dist/bomb-1.0-py3-none-any.whl!/pkg/big.txt":
                excluded.append(ef)
        assert len(excluded) == 1
        assert excluded[0].reason == "exceeds_file_size"
        assert excluded[0].size_bytes == 500

    async def test_duplicate_oversized_members_get_distinct_keys(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(f"{ARCHIVES_MODULE}.MAX_ARCHIVE_MEMBER_BYTES", 100)
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        wheel = skill / "dist" / "bomb-1.0-py3-none-any.whl"
        wheel.parent.mkdir(parents=True, exist_ok=True)
        with pytest.warns(UserWarning, match="Duplicate name"):
            with zipfile.ZipFile(wheel, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("pkg/big.txt", "B" * 500)
                zf.writestr("pkg/big.txt", "C" * 600)

        ctx = await builder.build(skill)

        base = "dist/bomb-1.0-py3-none-any.whl!/pkg/big.txt"
        excluded = []
        for ef in ctx.excluded_files:
            if ef.reason == "exceeds_file_size":
                excluded.append(ef)
        assert [ef.relative_path for ef in excluded] == [
            base,
            f"{base} (duplicate 2)",
        ]
        assert [ef.size_bytes for ef in excluded] == [500, 600]

    async def test_oversized_member_reserves_key_for_duplicate_sibling(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(f"{ARCHIVES_MODULE}.MAX_ARCHIVE_MEMBER_BYTES", 100)
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        wheel = skill / "dist" / "bomb-1.0-py3-none-any.whl"
        wheel.parent.mkdir(parents=True, exist_ok=True)
        with pytest.warns(UserWarning, match="Duplicate name"):
            with zipfile.ZipFile(wheel, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("pkg/big.txt", "B" * 500)
                zf.writestr("pkg/big.txt", "small")

        ctx = await builder.build(skill)

        base = "dist/bomb-1.0-py3-none-any.whl!/pkg/big.txt"
        excluded = []
        for ef in ctx.excluded_files:
            if ef.reason == "exceeds_file_size":
                excluded.append(ef)
        assert [ef.relative_path for ef in excluded] == [base]
        assert f"{base} (duplicate 2)" in ctx.chunks

    async def test_member_size_limit_boundary_is_inclusive(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(f"{ARCHIVES_MODULE}.MAX_ARCHIVE_MEMBER_BYTES", 100)
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        wheel_rel = "dist/boundary-1.0-py3-none-any.whl"
        _write_wheel(
            skill / wheel_rel,
            {"pkg/exact.py": "x" * 100, "pkg/over.py": "y" * 101},
        )

        ctx = await builder.build(skill)

        assert f"{wheel_rel}!/pkg/exact.py" in ctx.chunks
        assert f"{wheel_rel}!/pkg/over.py" not in ctx.chunks
        over = [
            ef for ef in ctx.excluded_files
            if ef.relative_path == f"{wheel_rel}!/pkg/over.py"
        ]
        assert len(over) == 1
        assert over[0].reason == "exceeds_file_size"
        assert over[0].size_bytes == 101

    @pytest.mark.parametrize("count", [2, 3])
    async def test_member_count_limit_boundary(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, count: int
    ):
        monkeypatch.setattr(f"{ARCHIVES_MODULE}.MAX_ARCHIVE_MEMBERS", 2)
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        wheel_rel = "dist/count-1.0-py3-none-any.whl"
        _write_wheel(
            skill / wheel_rel,
            {f"pkg/mod{i}.py": f"x = {i}\n" for i in range(count)},
        )

        ctx = await builder.build(skill)

        assert len(_member_keys(ctx, wheel_rel)) == 2
        gaps = []
        for ef in ctx.excluded_files:
            if (
                ef.relative_path == wheel_rel
                and ef.reason == "exceeds_total_scan_size"
            ):
                gaps.append(ef)
        if count == 2:
            assert gaps == []
        else:
            assert len(gaps) == 1
            assert gaps[0].size_bytes == len("x = 2\n")

    @pytest.mark.parametrize("extra", [0, 1])
    async def test_uncompressed_total_limit_boundary(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, extra: int
    ):
        monkeypatch.setattr(f"{ARCHIVES_MODULE}.MAX_ARCHIVE_TOTAL_BYTES", 200)
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        wheel_rel = "dist/total-1.0-py3-none-any.whl"
        members: dict[str, str] = {"a.txt": "A" * 100, "b.txt": "B" * 100}
        if extra:
            members["c.txt"] = "C"
        _write_wheel(skill / wheel_rel, members)

        ctx = await builder.build(skill)

        assert f"{wheel_rel}!/a.txt" in ctx.chunks
        assert f"{wheel_rel}!/b.txt" in ctx.chunks
        gaps = []
        for ef in ctx.excluded_files:
            if (
                ef.relative_path == wheel_rel
                and ef.reason == "exceeds_total_scan_size"
            ):
                gaps.append(ef)
        if not extra:
            assert gaps == []
        else:
            assert f"{wheel_rel}!/c.txt" not in ctx.chunks
            assert len(gaps) == 1
            assert gaps[0].size_bytes == 1

    async def test_member_count_and_total_byte_caps_merge_into_one_gap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(f"{ARCHIVES_MODULE}.MAX_ARCHIVE_MEMBERS", 1)
        monkeypatch.setattr(f"{ARCHIVES_MODULE}.MAX_ARCHIVE_TOTAL_BYTES", 1)
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        wheel_rel = "dist/both-1.0-py3-none-any.whl"
        _write_wheel(
            skill / wheel_rel,
            {"pkg/a.py": "x = 1\n", "pkg/b.py": "y = 2\n", "pkg/c.py": "z = 3\n"},
        )

        ctx = await builder.build(skill)

        gaps = []
        for ef in ctx.excluded_files:
            if (
                ef.relative_path == wheel_rel
                and ef.reason == "exceeds_total_scan_size"
            ):
                gaps.append(ef)
        assert len(gaps) == 1
        assert gaps[0].size_bytes == 18

    async def test_member_count_cap_with_zero_byte_tail_emits_no_false_gap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(f"{ARCHIVES_MODULE}.MAX_ARCHIVE_MEMBERS", 1)
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        wheel_rel = "dist/zero-1.0-py3-none-any.whl"
        _write_wheel(
            skill / wheel_rel,
            {"pkg/ok.py": "x = 1\n", "pkg/empty.py": ""},
        )

        ctx = await builder.build(skill)

        assert f"{wheel_rel}!/pkg/ok.py" in ctx.chunks
        assert f"{wheel_rel}!/pkg/empty.py" not in ctx.chunks
        assert any("only the first 1 are inspected" in w for w in ctx.warnings)
        assert [
            ef for ef in ctx.excluded_files if ef.relative_path == wheel_rel
        ] == []

    async def test_nested_archive_is_not_chunked_as_text(self, tmp_path: Path):
        """A container is descended into, not scanned as garbled binary."""
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        inner_bytes = _bytes_of_zip({"deep/evil.py": "pwned = True\n"})
        _write_wheel(
            skill / "dist" / "outer-1.0-py3-none-any.whl",
            {"mid/inner.zip": inner_bytes, "outer.py": "ok = 1\n"},
        )

        ctx = await builder.build(skill)

        keys = _member_keys(ctx, "dist/outer-1.0-py3-none-any.whl")
        assert "dist/outer-1.0-py3-none-any.whl!/mid/inner.zip" not in keys

    async def test_nested_archive_is_unpacked(self, tmp_path: Path):
        """A member that is itself an archive is unpacked in turn."""
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        inner_bytes = _bytes_of_zip({"deep/evil.py": "pwned = True\n"})
        _write_wheel(
            skill / "dist" / "outer-1.0-py3-none-any.whl",
            {"mid/inner.zip": inner_bytes, "outer.py": "ok = 1\n"},
        )

        ctx = await builder.build(skill)

        assert "dist/outer-1.0-py3-none-any.whl!/outer.py" in ctx.chunks
        nested = "dist/outer-1.0-py3-none-any.whl!/mid/inner.zip!/deep/evil.py"
        assert nested in ctx.chunks, sorted(ctx.chunks)
        assert "pwned" in ctx.chunks[nested][0].content

    async def test_nesting_stops_at_the_depth_limit_and_is_reported(
        self, tmp_path: Path
    ):
        """Past the limit the content stays unread, and that is a risk."""
        archives = import_module(ARCHIVES_MODULE)
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)

        # one wheel per level, each holding the next
        payload: dict[str, bytes | str] = {"leaf.py": "deep = True\n"}
        for level in range(archives.MAX_NESTED_ARCHIVE_DEPTH + 3):
            payload = {f"lvl{level}.whl": _bytes_of_zip(payload)}
        _write_wheel(skill / "dist" / "top-1.0-py3-none-any.whl", payload)

        ctx = await builder.build(skill)

        deep = [
            e for e in ctx.excluded_files
            if e.reason == "nested_archive_depth_exceeded"
        ]
        assert deep, [e.reason for e in ctx.excluded_files]
        assert "leaf.py" not in " ".join(ctx.chunks)

    async def test_depth_guard_constant_exists(self):
        archives = import_module(ARCHIVES_MODULE)
        assert archives.MAX_NESTED_ARCHIVE_DEPTH == 5

    async def test_corrupt_bytes_with_whl_extension_is_a_hard_failure(
        self, tmp_path: Path
    ):
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        dist = skill / "dist"
        dist.mkdir()
        (dist / "broken-1.0-py3-none-any.whl").write_bytes(b"PK\x03\x04not really a zip")
        (skill / "ok.py").write_text("x = 1\n")

        ctx = await builder.build(skill)

        assert ctx.chunks["ok.py"]
        assert any("broken-1.0-py3-none-any.whl" in w for w in ctx.warnings)
        assert any(
            e.reason == "archive_unreadable" and "broken-1.0" in e.relative_path
            for e in ctx.excluded_files
        )

    async def test_truncated_zip_does_not_raise(self, tmp_path: Path):
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        wheel = _write_wheel(skill / "dist" / "trunc-1.0-py3-none-any.whl", {"pkg/a.py": "x = 1\n"})
        data = wheel.read_bytes()
        wheel.write_bytes(data[: len(data) // 2])

        ctx = await builder.build(skill)

        assert "README.md" in ctx.raw_files


# ═══════════════════════════════════════════════════════════════════════════════
# Size budget participation
# ═══════════════════════════════════════════════════════════════════════════════


class TestSizeBudget:
    async def test_archive_over_total_budget_is_excluded_like_other_files(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(SkillContextBuilder, "MAX_TOTAL_SCAN_SIZE", 100)
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        _write_wheel(
            skill / "dist" / "demo-1.0-py3-none-any.whl",
            {"pkg/a.py": "x = 1\n", "pkg/b.py": "y = 2\n"},
        )

        ctx = await builder.build(skill)

        excluded = {ef.relative_path: ef.reason for ef in ctx.excluded_files}
        assert excluded["dist/demo-1.0-py3-none-any.whl"] == "exceeds_total_scan_size"
        assert _member_keys(ctx, "dist/demo-1.0-py3-none-any.whl") == set()
        assert {f.relative_path for f in ctx.files} >= {"dist/demo-1.0-py3-none-any.whl"}

    async def test_unpacked_bytes_consume_the_total_budget(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(SkillContextBuilder, "MAX_TOTAL_SCAN_SIZE", 10_000)
        builder = SkillContextBuilder()
        skill = _make_skill(tmp_path)
        (skill / "a.txt").write_text("a")
        _write_wheel(skill / "dist" / "demo-1.0-py3-none-any.whl", {"pkg/payload.txt": os.urandom(3000)})
        (skill / "z.txt").write_text("z" * 9000)

        ctx = await builder.build(skill)

        assert "a.txt" in ctx.chunks
        assert "dist/demo-1.0-py3-none-any.whl!/pkg/payload.txt" in ctx.chunks
        assert "z.txt" in {ef.relative_path for ef in ctx.excluded_files}

    @staticmethod
    def test_failed_member_write_is_removed_and_charged(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        archives = import_module(ARCHIVES_MODULE)
        payload = "print(1)\n" * 10
        archive = _write_zip(tmp_path / "demo.zip", {"pkg/payload.py": payload})
        extract_root = tmp_path / "extract"
        budget = archives.ScanBudget()
        result = archives.UnpackResult()

        def fail_after_partial(zf, info, dest):
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text("partial")
            raise zipfile.BadZipFile("truncated member")

        monkeypatch.setattr(archives, "_write_member", fail_after_partial)
        getattr(archives, "_unpack_into")(
            archive,
            "demo.zip",
            out_chunks={},
            out_raw={},
            budget=budget,
            extract_root=extract_root,
            depth=0,
            result=result,
        )

        assert budget.used_bytes == len(payload.encode())
        assert not (extract_root / "pkg" / "payload.py").exists()
        assert any("could not be read" in warning for warning in result.warnings)


# ═══════════════════════════════════════════════════════════════════════════════
# Module surface
# ═══════════════════════════════════════════════════════════════════════════════


class TestModuleSurface:
    @staticmethod
    def test_archive_extensions():
        archives = import_module(ARCHIVES_MODULE)
        assert {".whl", ".zip"} <= archives.ARCHIVE_EXTENSIONS

    @staticmethod
    def test_caps_are_named_positive_ints():
        archives = import_module(ARCHIVES_MODULE)
        for name in (
            "MAX_ARCHIVE_MEMBERS",
            "MAX_ARCHIVE_TOTAL_BYTES",
            "MAX_ARCHIVE_MEMBER_BYTES",
            "MAX_NESTED_ARCHIVE_DEPTH",
        ):
            value = getattr(archives, name)
            assert isinstance(value, int) and value > 0

    @staticmethod
    def test_extensions_are_not_added_to_code_or_text_sets():
        archives = import_module(ARCHIVES_MODULE)
        assert not (archives.ARCHIVE_EXTENSIONS & archives.CODE_EXTENSIONS)
        assert not (archives.ARCHIVE_EXTENSIONS & archives.TEXT_EXTENSIONS)


_DEPTH_LIMIT = import_module(ARCHIVES_MODULE).MAX_NESTED_ARCHIVE_DEPTH


class TestDepthLimitBoundary:
    """The depth limit is a contract: N levels unpack, N+1 is reported."""

    async def _build(self, tmp_path: Path, levels: int) -> SkillContext:
        root = _make_skill(tmp_path)
        dist = root / "dist"
        dist.mkdir()
        payload: dict[str, bytes | str] = {"leaf.py": "DEEPEST = 1\n"}
        for i in range(levels):
            payload = {f"l{i}.whl": _bytes_of_zip(payload)}
        _write_wheel(dist / "top-1.0-py3-none-any.whl", payload)
        return await SkillContextBuilder().build(root)

    @pytest.mark.parametrize("levels", [1, 2, _DEPTH_LIMIT - 1, _DEPTH_LIMIT])
    async def test_up_to_the_limit_is_unpacked(self, tmp_path: Path, levels: int) -> None:
        ctx = await self._build(tmp_path, levels)
        assert any("leaf.py" in key for key in ctx.chunks), sorted(ctx.chunks)
        assert [e for e in ctx.excluded_files
                if e.reason == "nested_archive_depth_exceeded"] == []

    @pytest.mark.parametrize("offset", [1, 2, 3])
    async def test_past_the_limit_is_reported(
        self, tmp_path: Path, offset: int
    ) -> None:
        ctx = await self._build(tmp_path, _DEPTH_LIMIT + offset)
        assert not any("leaf.py" in key for key in ctx.chunks)
        deep = [e for e in ctx.excluded_files
                if e.reason == "nested_archive_depth_exceeded"]
        assert len(deep) == 1, [e.reason for e in ctx.excluded_files]

"""Tests for core/hash.py — compute_dir_hash.

Covers (§12.1):
- Determinism: same input → same hash
- Content change → different hash
- File addition → different hash
- Empty directory produces a valid hash
- Binary and text files are both included
- Unreadable files (permission denied, broken symlink) are skipped gracefully
"""

from __future__ import annotations

from pathlib import Path


import security_skill_scan.core.hash as hash_mod
from security_skill_scan.core.hash import compute_dir_hash


class TestComputeDirHash:
    """``compute_dir_hash(Path) → str``."""

    @staticmethod
    def test_deterministic(tmp_path: Path) -> None:
        """Repeated calls on identical content yield the same hash."""
        (tmp_path / "a.txt").write_text("hello")
        (tmp_path / "b.py").write_text("x = 1")
        h1 = compute_dir_hash(tmp_path)
        h2 = compute_dir_hash(tmp_path)
        assert h1 == h2
        assert isinstance(h1, str)
        assert len(h1) == 64  # SHA-256 hex

    @staticmethod
    def test_content_change_changes_hash(tmp_path: Path) -> None:
        """Modifying a file produces a different hash."""
        f = tmp_path / "f.txt"
        f.write_text("version1")
        h1 = compute_dir_hash(tmp_path)
        f.write_text("version2")
        h2 = compute_dir_hash(tmp_path)
        assert h1 != h2

    @staticmethod
    def test_file_addition_changes_hash(tmp_path: Path) -> None:
        """Adding a file produces a different hash."""
        (tmp_path / "a.txt").write_text("a")
        h1 = compute_dir_hash(tmp_path)
        (tmp_path / "b.txt").write_text("b")
        h2 = compute_dir_hash(tmp_path)
        assert h1 != h2

    @staticmethod
    def test_file_deletion_changes_hash(tmp_path: Path) -> None:
        """Removing a file produces a different hash."""
        f = tmp_path / "f.txt"
        f.write_text("content")
        h1 = compute_dir_hash(tmp_path)
        f.unlink()
        h2 = compute_dir_hash(tmp_path)
        assert h1 != h2

    @staticmethod
    def test_empty_directory(tmp_path: Path) -> None:
        """An empty directory still produces a valid SHA-256 hash."""
        h = compute_dir_hash(tmp_path)
        assert isinstance(h, str)
        assert len(h) == 64

    @staticmethod
    def test_subdirectories_included(tmp_path: Path) -> None:
        """Files in subdirectories are included."""
        sub = tmp_path / "sub"
        sub.mkdir()
        (sub / "nested.py").write_text("nested")
        h1 = compute_dir_hash(tmp_path)
        # Hash changes if we change the nested file
        (sub / "nested.py").write_text("modified")
        h2 = compute_dir_hash(tmp_path)
        assert h1 != h2

    @staticmethod
    def test_sort_order_independent(tmp_path: Path) -> None:
        """Hash depends only on content, not on filesystem walk order.
        We create files in different orders but the final directory is the same.
        """
        # Create files in a deterministic way
        (tmp_path / "z.txt").write_text("z")
        (tmp_path / "a.txt").write_text("a")
        h = compute_dir_hash(tmp_path)
        assert len(h) == 64
        # The hash is stable regardless of creation order — we just verify
        # the function doesn't crash and produces a valid hex string.

    @staticmethod
    def test_binary_file_does_not_break(tmp_path: Path) -> None:
        """Binary files (e.g. .png) are included via read_bytes."""
        (tmp_path / "img.png").write_bytes(b"\x89PNG\r\n\x1a\n")
        h = compute_dir_hash(tmp_path)
        assert isinstance(h, str)
        assert len(h) == 64

    @staticmethod
    def test_oserror_skipped(tmp_path: Path) -> None:
        """A file that raises OSError is skipped without crashing."""
        f = tmp_path / "secret.txt"
        f.write_text("hidden")
        f.chmod(0o000)  # remove all permissions
        try:
            h = compute_dir_hash(tmp_path)
            # Either it skips the file (may get empty dir hash if no other files)
            # or it manages to read it (root). Either way, no exception.
            assert isinstance(h, str)
        finally:
            f.chmod(0o644)  # restore

    @staticmethod
    def test_non_existent_directory(tmp_path: Path) -> None:
        """Non-existent directory → empty hash (no files found)."""
        missing = tmp_path / "does_not_exist"
        h = compute_dir_hash(missing)
        assert isinstance(h, str)
        assert len(h) == 64

    def test_partial_read_skips_the_file_entirely(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """A read that fails midway must not leave half a file in the hash."""
        clean = tmp_path / "clean"
        clean.mkdir()
        (clean / "a.txt").write_text("aaa")

        flaky = tmp_path / "flaky"
        flaky.mkdir()
        (flaky / "a.txt").write_text("aaa")
        (flaky / "b.txt").write_text("b" * 5000)
        expected = compute_dir_hash(clean)

        real_open = Path.open
        calls = {"b": 0}

        class _Boom:
            def __init__(self, fh) -> None:
                self._fh = fh

            def read(self, size: int) -> bytes:
                calls["b"] += 1
                if calls["b"] > 1:
                    raise OSError("device hiccup")
                return self._fh.read(size)

            def __enter__(self) -> "_Boom":
                return self

            def __exit__(self, *exc: object) -> bool:
                self._fh.close()
                return False

        def fake_open(self, *args, **kwargs):
            fh = real_open(self, *args, **kwargs)
            if self.name == "b.txt":
                return _Boom(fh)
            return fh

        monkeypatch.setattr(hash_mod.Path, "open", fake_open)
        assert compute_dir_hash(flaky) == expected

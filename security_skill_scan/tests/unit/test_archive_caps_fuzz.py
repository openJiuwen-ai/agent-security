"""Deterministic fuzz checks for archive/context caps and key uniqueness.

The cases are seeded and tiny so they run in CI as ordinary unit tests.  They
complement the hand-written boundary tests by mixing duplicate members, nested
archives, unsafe names, symlink members, corrupt zips, and cap interactions.
"""

from __future__ import annotations

import io
import random
import stat
import warnings
import zipfile
from pathlib import Path

import pytest
import security_skill_scan.readers._archives as archives
from security_skill_scan.core.context import SkillContextBuilder

MEMBER_NAMES = [
    "a.py",
    "b.txt",
    "c.md",
    "dup.py",
    "zero.py",
    "big.py",
    "nested.zip",
    "../escape.py",
    "/abs.py",
    "win\\path.py",
    "unknown.bin",
]


def _make_zip_bytes(rng: random.Random, depth: int = 0) -> bytes:
    buf = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for i in range(rng.randint(0, 10)):
                pick = rng.choice(
                    ["member", "member", "member", "dup", "dir", "symlink", "nested"]
                )
                if pick == "dir":
                    zf.writestr(f"d{i}/", "")
                    continue
                if pick == "symlink":
                    info = zipfile.ZipInfo(f"link{i}.py")
                    info.external_attr = (stat.S_IFLNK | 0o777) << 16
                    zf.writestr(info, "/etc/passwd")
                    continue
                if pick == "nested" and depth < 2:
                    zf.writestr(f"inner{i}.zip", _make_zip_bytes(rng, depth + 1))
                    continue
                name = "dup.py" if pick == "dup" else rng.choice(MEMBER_NAMES)
                if rng.random() < 0.2:
                    content: bytes | str = b""
                else:
                    size = rng.choice([4, 20, 100, 101, 160])
                    content = bytes([65 + (i % 26)]) * size
                zf.writestr(name, content)
    return buf.getvalue()


async def test_deterministic_archive_cap_fuzz(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(archives, "MAX_ARCHIVE_MEMBERS", 5)
    monkeypatch.setattr(archives, "MAX_ARCHIVE_TOTAL_BYTES", 300)
    monkeypatch.setattr(archives, "MAX_ARCHIVE_MEMBER_BYTES", 100)
    monkeypatch.setattr(SkillContextBuilder, "MAX_TOTAL_SCAN_SIZE", 1500)
    monkeypatch.setattr(SkillContextBuilder, "MAX_TEXT_FILE_SIZE", 100)
    rng = random.Random(20261216)
    builder = SkillContextBuilder()

    for case in range(60):
        case_dir = tmp_path / f"case{case}"
        skill = case_dir / "skill"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text("# demo\n", encoding="utf-8")
        for i in range(rng.randint(0, 4)):
            size = rng.choice([0, 64, 100, 101, 250])
            (skill / f"file{i}.py").write_bytes(b"x" * size)
        for i in range(rng.randint(0, 3)):
            (skill / f"arc{i}.zip").write_bytes(_make_zip_bytes(rng))
        if case % 11 == 0:
            (skill / "broken.zip").write_bytes(
                b"PK\x03\x04" + bytes(rng.randrange(256) for _ in range(32))
            )

        ctx = await builder.build(skill)

        chunk_keys = set(ctx.chunks)
        raw_keys = set(ctx.raw_files)
        assert raw_keys <= chunk_keys
        member_excluded = [
            ef for ef in ctx.excluded_files if "!/" in ef.relative_path
        ]
        member_excluded_keys = [ef.relative_path for ef in member_excluded]
        assert len(member_excluded_keys) == len(set(member_excluded_keys))
        assert not (set(member_excluded_keys) & (chunk_keys | raw_keys))
        seen_entries: set[tuple[str, str]] = set()
        for ef in ctx.excluded_files:
            key = (ef.relative_path, ef.reason)
            assert key not in seen_entries
            seen_entries.add(key)
            assert ef.size_bytes >= 0
        for key in chunk_keys:
            assert not key.startswith("/")
            assert "../" not in key
        assert not (case_dir / "escape.py").exists()
        assert all(
            not p.is_symlink()
            for p in skill.rglob("*")
            if p.name != "SKILL.md"
        )


def test_deterministic_unpack_budget_fuzz(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(archives, "MAX_ARCHIVE_MEMBERS", 4)
    monkeypatch.setattr(archives, "MAX_ARCHIVE_TOTAL_BYTES", 250)
    monkeypatch.setattr(archives, "MAX_ARCHIVE_MEMBER_BYTES", 80)
    monkeypatch.setattr(archives, "MAX_NESTED_ARCHIVE_DEPTH", 2)
    rng = random.Random(20261217)

    for case in range(60):
        archive = tmp_path / f"{case}.zip"
        archive.write_bytes(_make_zip_bytes(rng))
        budget = archives.ScanBudget(max_bytes=rng.choice([0, 1, 20, 100, 300, 1000]))

        result = archives.unpack_archive(
            archive,
            archive.name,
            out_chunks={},
            out_raw={},
            budget=budget,
        )

        assert budget.used_bytes <= budget.max_bytes
        excluded_keys = [ef.relative_path for ef in result.excluded_members]
        assert len(excluded_keys) == len(set(excluded_keys))


def test_dedupe_member_key_fuzz(tmp_path: Path) -> None:
    rng = random.Random(20261216)
    for case in range(80):
        archive = tmp_path / f"dedupe{case}.zip"
        with zipfile.ZipFile(archive, "w") as zf:
            for _ in range(rng.randint(1, 6)):
                zf.writestr(rng.choice(["dup.py", "f.py", "x.py"]), "x = 1\n")
        out_chunks: dict[str, list] = {}
        if rng.random() < 0.5:
            out_chunks["a.zip!/dup.py!/inner.py"] = []
        out_raw: dict[str, str] = {}
        budget = archives.ScanBudget(max_bytes=10_000)
        result = archives.unpack_archive(
            archive,
            "a.zip",
            out_chunks=out_chunks,
            out_raw=out_raw,
            budget=budget,
        )
        assert set(out_raw) <= set(out_chunks)
        keys = list(out_chunks) + [
            ef.relative_path for ef in result.excluded_members
        ]
        assert len(keys) == len(set(keys))

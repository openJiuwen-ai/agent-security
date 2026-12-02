"""Unit tests for upload validation and extraction."""

from __future__ import annotations

import io
import stat
import struct
import zipfile
from pathlib import Path

import pytest
from fastapi import UploadFile
from security_skill_scan.api.uploads import (
    ArchiveError,
    _declared_member_count,
    extract_archive,
    resolve_scan_root,
    save_upload,
)


def _zip_bytes(entries: dict[str, bytes]) -> io.BytesIO:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    buffer.seek(0)
    return buffer


def _write_zip(path: Path, entries: dict[str, bytes]) -> Path:
    path.write_bytes(_zip_bytes(entries).read())
    return path


@pytest.mark.asyncio
async def test_save_upload_streams_to_disk(tmp_path: Path) -> None:
    upload = UploadFile(filename="skill.zip", file=_zip_bytes({"SKILL.md": b"# hi"}))
    destination = tmp_path / "input.zip"

    await save_upload(upload, destination)

    assert destination.read_bytes() == _zip_bytes({"SKILL.md": b"# hi"}).read()


@pytest.mark.asyncio
async def test_save_upload_rejects_empty_file(tmp_path: Path) -> None:
    upload = UploadFile(filename="empty.zip", file=io.BytesIO())

    with pytest.raises(ArchiveError):
        await save_upload(upload, tmp_path / "input.zip")


@pytest.mark.asyncio
async def test_save_upload_rejects_oversized_file(tmp_path: Path) -> None:
    upload = UploadFile(filename="big.zip", file=io.BytesIO(b"x" * 10))

    with pytest.raises(ArchiveError):
        await save_upload(upload, tmp_path / "input.zip", max_bytes=5)


def test_extract_archive_and_resolve_wrapped_skill_root(tmp_path: Path) -> None:
    archive = _write_zip(
        tmp_path / "skill.zip",
        {
            "demo-skill/SKILL.md": b"# demo",
            "demo-skill/scripts/run.py": b"print('x')",
        },
    )

    extracted = tmp_path / "target"
    extract_archive(archive, extracted)

    assert (extracted / "demo-skill" / "SKILL.md").is_file()
    assert resolve_scan_root(extracted, "skill") == extracted / "demo-skill"


def test_resolve_scan_root_package_uses_readme(tmp_path: Path) -> None:
    root = tmp_path / "target"
    (root / "mcp-server").mkdir(parents=True)
    (root / "mcp-server" / "README.md").write_text("docs")

    assert resolve_scan_root(root, "package") == root / "mcp-server"


def test_extract_archive_rejects_traversal(tmp_path: Path) -> None:
    archive = _write_zip(tmp_path / "bad.zip", {"../escape.txt": b"x"})

    with pytest.raises(ArchiveError):
        extract_archive(archive, tmp_path / "target")


def test_extract_archive_rejects_absolute_path(tmp_path: Path) -> None:
    archive = _write_zip(tmp_path / "bad.zip", {"/tmp/escape.txt": b"x"})

    with pytest.raises(ArchiveError):
        extract_archive(archive, tmp_path / "target")


def test_extract_archive_rejects_symlink(tmp_path: Path) -> None:
    archive_path = tmp_path / "link.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        info = zipfile.ZipInfo("link")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, "target")

    with pytest.raises(ArchiveError):
        extract_archive(archive_path, tmp_path / "target")


def _patch_eocd(data: bytes, *, count: int, insert_locator: bytes | None = None) -> bytes:
    patched = bytearray(data)
    eocd = patched.rfind(b"PK\x05\x06")
    struct.pack_into("<H", patched, eocd + 10, count)
    if insert_locator is not None:
        patched[eocd:eocd] = insert_locator
    return bytes(patched)


class TestMemberCountPrecheck:
    @staticmethod
    def test_spoofed_zero_count_cannot_hide_directory_entries(
        tmp_path: Path
    ) -> None:
        path = tmp_path / "spoofed.zip"
        path.write_bytes(
            _patch_eocd(_zip_bytes({f"f{i}.txt": b"" for i in range(5)}).read(), count=0)
        )

        assert _declared_member_count(path) == 5

    @staticmethod
    def test_forged_zip64_locator_offset_is_not_trusted(tmp_path: Path) -> None:
        path = tmp_path / "forged.zip"
        locator = struct.pack("<4sIQI", b"PK\x06\x07", 0, 2**64 - 1, 1)
        path.write_bytes(
            _patch_eocd(
                _zip_bytes({"SKILL.md": b"# hi"}).read(),
                count=0xFFFF,
                insert_locator=locator,
            )
        )

        assert _declared_member_count(path) is None

    @staticmethod
    def test_locator_only_counts_next_to_the_eocd(tmp_path: Path) -> None:
        path = tmp_path / "comment.zip"
        data = bytearray(_zip_bytes({"SKILL.md": b"# hi"}).read())
        eocd = data.rfind(b"PK\x05\x06")
        struct.pack_into("<H", data, eocd + 10, 0xFFFF)
        comment = struct.pack("<4sIQI", b"PK\x06\x07", 0, 0, 1)
        struct.pack_into("<H", data, eocd + 20, len(comment))
        path.write_bytes(bytes(data) + comment)

        assert _declared_member_count(path) is None


def test_zip64_cd_size_sentinel_is_not_a_member_count(tmp_path: Path) -> None:
    """``cd_size == 0xFFFFFFFF`` must not be mistaken for a huge count.

    Only a ZIP64 record may resolve it; without one the precheck declines to
    guess instead of rejecting a readable archive.
    """
    archive = tmp_path / "a.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("SKILL.md", "# x\n")
    data = bytearray(archive.read_bytes())
    # EOCD layout: signature(4) disk(2) cd_disk(2) disk_entries(2)
    # entries(2) cd_size(4) cd_offset(4) comment_len(2)
    eocd = data.rfind(b"PK\x05\x06")
    data[eocd + 12 : eocd + 16] = b"\xff\xff\xff\xff"
    archive.write_bytes(bytes(data))

    # The real count is still 1: the marker is not read as a count.
    assert _declared_member_count(archive) == 1

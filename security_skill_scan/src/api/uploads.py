"""ZIP upload handling for the scan REST API.

The API receives an archive, not a server-side path: the service owns the
temporary directory, so the caller never needs to share a filesystem with the
scanner.  The archive is validated and extracted with the same safety rules
the reader applies to archives found inside a target -- no traversal, no
absolute paths, no symlinks, bounded member count / expanded size -- with
the same budget as the reader's total scan cap, because this is the top-level upload rather than a nested
archive inside an already-trusted tree.
"""

from __future__ import annotations

import stat
import zipfile
import zlib
from pathlib import Path, PurePosixPath

from fastapi import UploadFile

MAX_ARCHIVE_BYTES = 100_000_000
"""Largest accepted upload (compressed bytes).

Matches ``SkillContextBuilder.MAX_TOTAL_SCAN_SIZE`` so an upload cannot be
larger than a whole scan budget.  (Nested archives still expand against that
budget at scan time, so this is a size bound, not a promise that every byte
inside the archive will be read.)
"""

MAX_EXTRACTED_BYTES = 100_000_000
"""Decompression-bomb guard for the whole archive.

Deliberately equal to ``MAX_ARCHIVE_BYTES``: the extractor never writes more
bytes than a scan is allowed to look at.  Content nested inside an archive
still competes for the scan budget, so this bounds disk use rather than
guaranteeing coverage."""

MAX_ARCHIVE_MEMBERS = 20_000
# The EOCD member count is attacker-controlled, so a low count cannot be
# trusted to keep ``infolist()`` cheap.  A central-directory record is at
# least 46 bytes; when the directory size implies more records than this
# ceiling the archive is rejected before it is parsed into memory.
_MAX_CD_ENTRY_HINT = 100_000
_MIN_CD_RECORD_BYTES = 46
"""Member-count bomb guard."""

MAX_MEMBER_BYTES = 100_000_000
"""Guard for a single oversized member (never larger than the total cap)."""

_COPY_CHUNK_BYTES = 64 * 1024

_SKILL_DECLARATIONS = ("SKILL.md",)
_PACKAGE_DECLARATIONS = ("README.md", "manifest.json", "mcp.json")


class ArchiveError(ValueError):
    """The uploaded file is not a safe, readable ZIP archive."""


async def save_upload(
    upload: UploadFile,
    destination: Path,
    *,
    max_bytes: int = MAX_ARCHIVE_BYTES,
) -> None:
    """Stream *upload* to *destination*, rejecting oversized or empty input.

    Args:
        upload: The multipart file part.
        destination: File to write; its parent must already exist.
        max_bytes: Maximum compressed archive size.

    Raises:
        ArchiveError: If the upload is empty or exceeds *max_bytes*.
    """
    written = 0
    with destination.open("wb") as out:
        while True:
            chunk = await upload.read(_COPY_CHUNK_BYTES)
            if not chunk:
                break
            written += len(chunk)
            if written > max_bytes:
                raise ArchiveError(f"archive exceeds {max_bytes} bytes")
            out.write(chunk)
    if written == 0:
        raise ArchiveError("archive is empty")


_EOCD_SIGNATURE = b"PK\x05\x06"
_ZIP64_COUNT_MARKER = 0xFFFF
"""EOCD member-count value meaning "look at the ZIP64 record instead"."""
_ZIP64_CD_SIZE_MARKER = 0xFFFFFFFF
"""EOCD central-directory size meaning "look at the ZIP64 record instead"."""
_MEMBER_NAME_LIMIT = 255
"""Longest single path component most filesystems accept."""
_PATH_LIMIT = 4096
"""Longest path most filesystems accept."""
_DRIVE_PREFIX_LENGTH = 2
"""Length of a Windows drive prefix (``C:``)."""
_EOCD_SIZE = 22
_MAX_ZIP_COMMENT = 65_535
_ZIP64_LOCATOR_SIGNATURE = b"PK\x06\x07"
_ZIP64_LOCATOR_SIZE = 20
_ZIP64_EOCD_SIGNATURE = b"PK\x06\x06"
_ZIP64_EOCD_SIZE = 56


def _declared_member_count(archive_path: Path) -> int | None:
    """Read the member count from the ZIP end-of-central-directory record.

    Reading it up front lets an archive with a huge central directory be
    rejected before ``ZipFile.infolist()`` parses every entry into memory.
    Returns ``None`` when no plausible record is found; the caller then falls
    back to the authoritative count after parsing.
    """
    try:
        with archive_path.open("rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(max(0, size - (_EOCD_SIZE + _MAX_ZIP_COMMENT)))
            tail = fh.read()
            return _count_from_tail(fh, tail)
    except (OSError, ValueError, OverflowError):
        return None


def _count_from_tail(fh, tail: bytes) -> int | None:
    # An archive comment may itself contain the signature, so only accept a
    # record whose declared comment length lands exactly on end-of-file.
    search_end = len(tail)
    while True:
        index = tail.rfind(_EOCD_SIGNATURE, 0, search_end)
        if index < 0:
            return None
        if index + _EOCD_SIZE <= len(tail):
            comment_len = int.from_bytes(tail[index + 20:index + 22], "little")
            if index + _EOCD_SIZE + comment_len == len(tail):
                break
        search_end = index
    count = int.from_bytes(tail[index + 10 : index + 12], "little")
    cd_size = int.from_bytes(tail[index + 12 : index + 16], "little")
    if count == _ZIP64_COUNT_MARKER:
        zip64_count = _zip64_member_count(fh, tail, index)
        if zip64_count is None:
            return None
        count = zip64_count
    if cd_size == _ZIP64_CD_SIZE_MARKER:
        return count
    return max(count, cd_size // _MIN_CD_RECORD_BYTES)


def _zip64_member_count(fh, tail: bytes, eocd_index: int) -> int | None:
    """Read the real member count from the ZIP64 EOCD a locator points at.

    The locator must sit directly in front of the EOCD record; accepting one
    found anywhere in the comment would let an archive spoof its own count.
    """
    index = eocd_index - _ZIP64_LOCATOR_SIZE
    if index < 0 or not tail.startswith(_ZIP64_LOCATOR_SIGNATURE, index):
        return None
    offset = int.from_bytes(tail[index + 8:index + 16], "little")
    try:
        fh.seek(0, 2)
        archive_size = fh.tell()
        if offset >= archive_size:
            return None
        fh.seek(offset)
        record = fh.read(_ZIP64_EOCD_SIZE)
    except (OSError, ValueError, OverflowError):
        return None
    if len(record) < _ZIP64_EOCD_SIZE or not record.startswith(_ZIP64_EOCD_SIGNATURE):
        return None
    return int.from_bytes(record[32:40], "little")


def extract_archive(  # noqa: PLR0912 - one linear pass over the members
    archive_path: Path,
    destination: Path,
    *,
    max_bytes: int = MAX_EXTRACTED_BYTES,
) -> None:
    """Extract a ZIP to *destination* after validating every member.

    Args:
        archive_path: ZIP file to read.
        destination: Empty directory to extract into.
        max_bytes: Maximum total uncompressed size.

    Raises:
        ArchiveError: If the archive is invalid, unsafe, or too large.
    """
    if not zipfile.is_zipfile(archive_path):
        raise ArchiveError("uploaded file is not a ZIP archive")
    declared = _declared_member_count(archive_path)
    if declared is not None and declared > _MAX_CD_ENTRY_HINT:
        raise ArchiveError(
            f"archive declares {declared} members; refusing to parse"
        )

    destination.mkdir(parents=True, exist_ok=True)
    root = destination.resolve()

    try:
        with zipfile.ZipFile(archive_path) as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ARCHIVE_MEMBERS:
                raise ArchiveError(
                    f"archive has {len(infos)} members; limit is {MAX_ARCHIVE_MEMBERS}"
                )

            total = 0
            written = 0
            seen: set[str] = set()
            for info in infos:
                if info.is_dir():
                    continue
                rel = _safe_member_rel(info.filename)
                if rel is None:
                    raise ArchiveError(f"unsafe archive member: {info.filename!r}")
                if rel in seen:
                    raise ArchiveError(f"duplicate archive member: {info.filename!r}")
                if _is_symlink_member(info):
                    raise ArchiveError(f"symlink archive member: {info.filename!r}")
                if info.file_size > MAX_MEMBER_BYTES:
                    raise ArchiveError(
                        f"archive member {info.filename!r} exceeds {MAX_MEMBER_BYTES} bytes"
                    )
                dest = (root / rel).resolve()
                if not dest.is_relative_to(root):
                    raise ArchiveError(f"archive member escapes target: {info.filename!r}")
                dest.parent.mkdir(parents=True, exist_ok=True)
                total += _copy_member(archive, info, dest, max_bytes - total)
                if total > max_bytes:
                    raise ArchiveError(f"archive expands beyond {max_bytes} bytes")
                seen.add(rel)
                written += 1
            if written == 0:
                raise ArchiveError("archive contains no files")
    except (
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
        RuntimeError,
        OSError,
        zlib.error,
        EOFError,
    ) as exc:
        raise ArchiveError(f"invalid ZIP archive: {exc}") from exc


def resolve_scan_target(
    extracted_dir: Path, target_kind: str
) -> tuple[Path, str | None]:
    """Return the scan root and its declaration document, relative to the root.

    Published archives may wrap the payload in an outer directory.  Match the
    shallowest declaration document, exactly like skillhub does before upload.

    A declaration found in a *subdirectory* is only trusted when every other
    extracted file lives under it.  Otherwise the archive could ship a decoy
    ``SKILL.md`` next to an unscanned payload and dodge review entirely, so the
    whole extraction root is scanned instead (a strict superset) and the
    declaration's path within it is returned so declaration-aware stages keep
    working.
    """
    root = Path(extracted_dir)
    declarations = (
        _SKILL_DECLARATIONS if target_kind == "skill" else _PACKAGE_DECLARATIONS
    )
    order = {declaration.lower(): index for index, declaration in enumerate(declarations)}
    files: list[Path] = []
    best: tuple[tuple[int, int, str], Path] | None = None
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        files.append(path)
        name = path.name.lower()
        if name in order:
            key = (len(path.parts), order[name], str(path))
            if best is None or key < best[0]:
                best = (key, path)
    if best is None:
        return root, None
    declaration = best[1]
    chosen = declaration.parent.resolve()
    if any(not path.resolve().is_relative_to(chosen) for path in files):
        resolved_root = root.resolve()
        return resolved_root, declaration.resolve().relative_to(resolved_root).as_posix()
    return chosen, declaration.name


def resolve_scan_root(extracted_dir: Path, target_kind: str) -> Path:
    """Return only the scan root (see :func:`resolve_scan_target`)."""
    return resolve_scan_target(extracted_dir, target_kind)[0]


def _safe_member_rel(name: str) -> str | None:
    """Return a traversal-free relative path, or ``None`` to reject it."""
    if not name or "\\" in name:
        return None
    pure = PurePosixPath(name)
    if pure.is_absolute() or (
        len(name) >= _DRIVE_PREFIX_LENGTH and name[1] == ":"
    ):
        return None
    parts = [part for part in pure.parts if part != "."]
    if not parts or any(part == ".." for part in parts):
        return None
    if len(name) > _PATH_LIMIT or any(len(part) > _MEMBER_NAME_LIMIT for part in parts):
        return None
    return "/".join(parts)


def _is_symlink_member(info: zipfile.ZipInfo) -> bool:
    return stat.S_ISLNK(info.external_attr >> 16)


def _copy_member(
    archive: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    destination: Path,
    remaining_bytes: int,
) -> int:
    written = 0
    with archive.open(info, "r") as source, destination.open("wb") as out:
        while True:
            block = source.read(_COPY_CHUNK_BYTES)
            if not block:
                break
            written += len(block)
            if written > remaining_bytes:
                raise ArchiveError(
                    f"archive member {info.filename!r} expands beyond the size cap"
                )
            out.write(block)
    return written

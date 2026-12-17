"""Archive unpacking — zip-family containers found inside a scan target.

A wheel-distributed package ships ``dist/*.whl`` as its only source of
code, so containers must be unpacked and their members fed through the normal
chunking pipeline instead of falling into the ``unknown extension`` branch of
``SkillContextBuilder.build``.

Members are keyed ``{archive_rel}!/{member_rel}`` — collision-free against real
package files and enough to make the archive obvious in every downstream
``Finding.file_path``.  Extracted members are deliberately *not* added to
``ctx.files``: they are not files of the package, so ``dir_hash`` and
``file_integrity`` must not see them.

Everything a zip can carry to hurt us is refused here rather than in the
builder: traversal and absolute member names, symlink members, member-count
bombs, decompression bombs, nesting, and corrupt or non-zip data.  Nothing in
this module raises: a hostile archive degrades into warnings.  The one
exception is unreadable content (``UnpackResult.hard_failure``), which the
caller turns into a failed scan.
"""

from __future__ import annotations

import contextlib
import re
import stat
import tempfile
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from security_skill_scan.core.types import ExcludedFile, FileChunk
from security_skill_scan.readers._chunking import _add_chunks_for_file
from security_skill_scan.readers._extensions import (
    CODE_EXTENSIONS,
    DEFAULT_CODE_CAP_LINES,
    DEFAULT_TEXT_CAP_LINES,
    TEXT_EXTENSIONS,
    extension_of,
)

ARCHIVE_EXTENSIONS: frozenset[str] = frozenset({
    ".whl",
    ".zip",
    ".egg",
    ".jar",
    ".war",
})
"""Containers unpacked for scanning. Deliberately NOT part of
``CODE_EXTENSIONS`` / ``TEXT_EXTENSIONS``: they carry source, they are not
source, and their members are dispatched on their *own* extension."""

ARCHIVE_MEMBER_SEPARATOR: str = "!/"
"""Namespace between an archive path and a member path inside it."""

MAX_ARCHIVE_MEMBERS: int = 2_000
"""Member-count bomb guard — a zip claiming millions of entries."""

MAX_ARCHIVE_TOTAL_BYTES: int = 50_000_000
"""Decompression bomb guard — summed *uncompressed* size of one archive."""

MAX_ARCHIVE_MEMBER_BYTES: int = 10_000_000
"""Guard for a single oversized member (e.g. a 4 GB ``model.bin``)."""

MAX_NESTED_ARCHIVE_DEPTH: int = 5
"""How many levels of nested archives are unpacked.

A member that is itself an archive is unpacked in turn, up to this depth.
Beyond it the content stays unread, so the archive is reported as a risk
rather than silently skipped — the same treatment a symlink escape gets.
"""

EXTRACTION_DIR_PREFIX: str = "skillscan-archive-"
"""Prefix of the throwaway extraction directory, so a leaked one is greppable."""

_ZIP_ERRORS: tuple[type[Exception], ...] = (
    OSError,
    ValueError,
    EOFError,
    RuntimeError,
    NotImplementedError,
    zipfile.BadZipFile,
    zipfile.LargeZipFile,
    zlib.error,
)
"""Every way ``zipfile`` can complain — all of them degrade to a warning."""

_WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:")

_SCANNABLE_EXTENSIONS: frozenset[str] = CODE_EXTENSIONS | TEXT_EXTENSIONS
"""Members outside this set are never written to disk — nothing would read them."""

_COPY_CHUNK_BYTES: int = 65_536


@dataclass
class ScanBudget:
    """Byte budget shared with the builder's ``total_bytes`` accumulator.

    Unpacking must not be a way around ``MAX_TOTAL_SCAN_SIZE``, so extracted
    member bytes are charged to the very same accumulator ordinary files use.
    """

    used_bytes: int = 0
    """Bytes already charged to the scan."""

    max_bytes: int = 100_000_000
    """Ceiling — mirrors ``SkillContextBuilder.MAX_TOTAL_SCAN_SIZE``."""

    def can_admit(self, num_bytes: int) -> bool:
        """Whether *num_bytes* more still fit under :attr:`max_bytes`."""
        return self.used_bytes + num_bytes <= self.max_bytes

    def admit(self, num_bytes: int) -> None:
        """Charge *num_bytes* against the budget."""
        self.used_bytes += num_bytes


@dataclass
class UnpackResult:
    """Outcome of unpacking one archive, and recursively its members."""

    warnings: list[str] = field(default_factory=list)
    """Human-readable notes; unpacking never raises."""

    depth_exceeded: list[tuple[str, int]] = field(default_factory=list)
    """``(archive_rel, size)`` of archives too deeply nested to unpack."""

    excluded_members: list[ExcludedFile] = field(default_factory=list)
    """Members left unscanned by a size, budget or member-count cap."""

    hard_failure: str | None = None
    """Set when members could not be read, so the scan must be reported failed."""


_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")


def _looks_like_zip(path: Path) -> bool | None:
    """Return whether *path* starts with a ZIP signature.

    ``None`` means the signature could not be read at all (permission or I/O
    error), which is an unreadable archive rather than a non-ZIP file.
    """
    try:
        with path.open("rb") as fh:
            return fh.read(4) in _ZIP_MAGICS
    except OSError:
        return None


def unpack_archive(
    archive_path: Path,
    archive_rel: str,
    *,
    out_chunks: dict[str, list[FileChunk]],
    out_raw: dict[str, str],
    budget: ScanBudget,
    depth: int = 0,
) -> UnpackResult:
    """Unpack *archive_path* and chunk its members through the normal pipeline.

    Each extracted member is dispatched on its own extension exactly like an
    ordinary file (``.py`` → code + AST summary, ``.md`` → text); a member
    outside both sets is not chunked at all.  A member that is itself an
    archive is unpacked in turn, up to :data:`MAX_NESTED_ARCHIVE_DEPTH`.  The
    extraction directory is temporary and removed before returning —
    ``FileChunk`` holds its text.

    Args:
        archive_path: Archive to read (never modified).
        archive_rel: Package-relative path, used as the key namespace.
        out_chunks: Receives ``{archive_rel}!/{member_rel}`` chunk lists.
        out_raw: Receives the content of small, untruncated members.
        budget: Shared scan-size budget, charged with extracted bytes.
        depth: Current nesting depth, compared against
            :data:`MAX_NESTED_ARCHIVE_DEPTH`.

    Returns:
        The :class:`UnpackResult`; never raises.
    """
    result = UnpackResult()
    if depth > MAX_NESTED_ARCHIVE_DEPTH:
        try:
            size = archive_path.stat().st_size
        except OSError:
            size = 0
        result.depth_exceeded.append((archive_rel, size))
        result.warnings.append(
            f"{archive_rel}: nested archive not unpacked (depth limit "
            f"{MAX_NESTED_ARCHIVE_DEPTH})"
        )
        return result

    try:
        with tempfile.TemporaryDirectory(prefix=EXTRACTION_DIR_PREFIX) as tmpdir:
            _unpack_into(
                archive_path,
                archive_rel,
                out_chunks=out_chunks,
                out_raw=out_raw,
                budget=budget,
                extract_root=Path(tmpdir),
                depth=depth,
                result=result,
            )
    except _ZIP_ERRORS as exc:
        if _looks_like_zip(archive_path) is not False:
            result.hard_failure = "archive_unreadable"
        result.warnings.append(
            f"{archive_rel}: could not be unpacked ({exc.__class__.__name__}: {exc})"
        )
    return result


def _unpack_into(
    archive_path: Path,
    archive_rel: str,
    *,
    out_chunks: dict[str, list[FileChunk]],
    out_raw: dict[str, str],
    budget: ScanBudget,
    extract_root: Path,
    depth: int,
    result: UnpackResult,
) -> None:
    """Extract *archive_path* under *extract_root* and chunk what is scannable."""
    try:
        zf = zipfile.ZipFile(archive_path)
    except _ZIP_ERRORS as exc:
        if _looks_like_zip(archive_path) is not False:
            result.hard_failure = "archive_unreadable"
        result.warnings.append(
            f"{archive_rel}: not a readable archive ({exc.__class__.__name__})"
        )
        return

    root = extract_root.resolve()
    with zf:
        infos = zf.infolist()
        inspected = infos[:MAX_ARCHIVE_MEMBERS]
        if len(infos) > MAX_ARCHIVE_MEMBERS:
            result.warnings.append(
                f"{archive_rel}: holds {len(infos)} members; only the first "
                f"{MAX_ARCHIVE_MEMBERS} are inspected"
            )
            _record_unscanned_archive_members(
                infos[MAX_ARCHIVE_MEMBERS:], archive_rel, result
            )

        declared_total = 0
        for idx, info in enumerate(inspected):
            target = _member_target(info, archive_rel, root, result.warnings)
            if target is None:
                continue
            member_rel, dest = target

            size = info.file_size
            if size > MAX_ARCHIVE_MEMBER_BYTES:
                member_key = f"{archive_rel}{ARCHIVE_MEMBER_SEPARATOR}{member_rel}"
                unique_key = _dedupe_member_key(
                    member_key, out_chunks, out_raw, result.excluded_members
                )
                if unique_key != member_key:
                    result.warnings.append(
                        f"{archive_rel}: duplicate member {member_rel!r} kept as "
                        f"{unique_key!r}"
                    )
                result.excluded_members.append(
                    ExcludedFile(unique_key, "exceeds_file_size", size)
                )
                result.warnings.append(
                    f"{archive_rel}: skipped member {info.filename!r} "
                    f"({size} bytes > {MAX_ARCHIVE_MEMBER_BYTES})"
                )
                continue

            if declared_total + size > MAX_ARCHIVE_TOTAL_BYTES:
                result.warnings.append(
                    f"{archive_rel}: stopped unpacking — {declared_total} uncompressed bytes "
                    f"reached the {MAX_ARCHIVE_TOTAL_BYTES} byte cap"
                )
                _record_unscanned_archive_members(
                    inspected[idx:], archive_rel, result
                )
                break

            if not budget.can_admit(size):
                result.warnings.append(
                    f"{archive_rel}: stopped unpacking — remaining members exceed the "
                    "total scan size budget"
                )
                _record_unscanned_archive_members(
                    inspected[idx:], archive_rel, result
                )
                break

            # Charge the declared size before writing: a member whose stream
            # fails still leaves a partial file that must not escape the caps.
            budget.admit(size)
            declared_total += size
            try:
                _write_member(zf, info, dest)
            except (IsADirectoryError, FileExistsError) as exc:
                # A member path can collide with a directory created by an
                # earlier member.  That is a member-level conflict, not a
                # corrupt archive: keep scanning the remaining members.
                result.warnings.append(
                    f"{archive_rel}: skipped member {info.filename!r} "
                    f"(path conflicts with an extracted directory: "
                    f"{exc.__class__.__name__})"
                )
                continue
            except _ZIP_ERRORS as exc:
                with contextlib.suppress(OSError):
                    dest.unlink(missing_ok=True)
                result.hard_failure = "archive_member_read_failed"
                result.warnings.append(
                    f"{archive_rel}: member {info.filename!r} could not be read "
                    f"({exc.__class__.__name__})"
                )
                continue
            nested_key = f"{archive_rel}{ARCHIVE_MEMBER_SEPARATOR}{member_rel}"
            # A zip may legally contain the same name twice.  Overwriting the
            # earlier chunks would let an attacker hide malicious content in
            # the first copy while the report shows the benign second one, so
            # keep every copy under a distinct key.
            unique_key = _dedupe_member_key(
                nested_key, out_chunks, out_raw, result.excluded_members
            )
            if unique_key != nested_key:
                result.warnings.append(
                    f"{archive_rel}: duplicate member {member_rel!r} kept as "
                    f"{unique_key!r}"
                )
                nested_key = unique_key

            if _member_extension(member_rel) in ARCHIVE_EXTENSIONS:
                # A container carries source, it is not source: descend into it
                # instead of chunking its own bytes.
                nested = unpack_archive(
                    dest,
                    nested_key,
                    out_chunks=out_chunks,
                    out_raw=out_raw,
                    budget=budget,
                    depth=depth + 1,
                )
                result.warnings.extend(nested.warnings)
                result.depth_exceeded.extend(nested.depth_exceeded)
                result.excluded_members.extend(nested.excluded_members)
                if nested.hard_failure is not None:
                    result.hard_failure = nested.hard_failure
            else:
                if not _chunk_member(
                    dest,
                    nested_key,
                    extract_root=root,
                    out_chunks=out_chunks,
                    out_raw=out_raw,
                ):
                    result.hard_failure = "archive_member_read_failed"


def _record_unscanned_archive_members(
    infos: list[zipfile.ZipInfo],
    archive_rel: str,
    result: UnpackResult,
) -> None:
    """Record one coverage-gap entry for members a cap left unread.

    Calls for the same archive cover disjoint ranges (the tail past the
    member cap and the inspected remainder stopped by a byte cap), so their
    byte counts are merged instead of emitting duplicate entries/findings.
    """
    remaining_bytes = 0
    for info in infos:
        remaining_bytes += info.file_size
    if remaining_bytes <= 0:
        return
    for index, existing in enumerate(result.excluded_members):
        if (
            existing.relative_path == archive_rel
            and existing.reason == "exceeds_total_scan_size"
        ):
            result.excluded_members[index] = ExcludedFile(
                archive_rel,
                "exceeds_total_scan_size",
                existing.size_bytes + remaining_bytes,
            )
            return
    result.excluded_members.append(
        ExcludedFile(archive_rel, "exceeds_total_scan_size", remaining_bytes)
    )


def _member_target(
    info: zipfile.ZipInfo,
    archive_rel: str,
    root: Path,
    warnings: list[str],
) -> tuple[str, Path] | None:
    """Return ``(member_rel, destination)`` for a member worth extracting.

    ``None`` means the member is refused (unsafe name, symlink, nested archive,
    unscannable extension, or a zip-slip destination); the reason is appended
    to *warnings* so nothing is dropped silently.
    """
    # Directory entries carry no bytes of their own.  If a directory name
    # happens to end in a scannable extension (``vendor/example.js/``),
    # treating it as a file creates an empty chunk and makes the later
    # member's parent mkdir fail.
    if info.is_dir():
        if info.file_size:
            warnings.append(
                f"{archive_rel}: refused directory member {info.filename!r} "
                f"with {info.file_size} data bytes"
            )
        return None

    member_rel = _safe_member_rel(info.filename)
    if member_rel is None:
        if not info.is_dir():
            warnings.append(f"{archive_rel}: refused member {info.filename!r} (unsafe path)")
        return None

    if _is_symlink_member(info):
        warnings.append(f"{archive_rel}: skipped symlink member {info.filename!r}")
        return None

    member_ext = _member_extension(member_rel)
    if member_ext not in _SCANNABLE_EXTENSIONS and member_ext not in ARCHIVE_EXTENSIONS:
        # Not source, and not a container to descend into — nothing to scan.
        return None

    # Zip-slip defence: the resolved destination must stay inside the extraction
    # directory, mirroring the symlink-escape check in SkillContextBuilder.
    dest = (root / member_rel).resolve()
    if not dest.is_relative_to(root):
        warnings.append(f"{archive_rel}: refused member {info.filename!r} (escapes extraction dir)")
        return None

    return member_rel, dest


def _safe_member_rel(name: str) -> str | None:
    """Return a traversal-free relative path for *name*, or ``None`` to refuse it."""
    if not name or "\\" in name or _WINDOWS_DRIVE.match(name):
        return None
    pure = PurePosixPath(name)
    if pure.is_absolute():
        return None
    parts = [part for part in pure.parts if part != "."]
    if not parts or any(part == ".." for part in parts):
        return None
    return "/".join(parts)


def _is_symlink_member(info: zipfile.ZipInfo) -> bool:
    """Whether the zip entry encodes a symlink in ``external_attr``."""
    return stat.S_ISLNK(info.external_attr >> 16)


def _member_extension(member_rel: str) -> str:
    return extension_of(member_rel)


def _dedupe_member_key(
    key: str,
    out_chunks: dict[str, list[FileChunk]],
    out_raw: dict[str, str],
    excluded_members: list[ExcludedFile],
) -> str:
    """Return *key*, or ``key (duplicate N)`` if it is already in use."""
    excluded_keys = {excluded.relative_path for excluded in excluded_members}

    def taken(candidate: str) -> bool:
        # A candidate is busy when the key itself exists (or an archive was
        # already unpacked under it).  The prefix must be built from the
        # *candidate*: using the original key here makes every suffixed
        # candidate look busy forever (infinite loop) once the first copy was
        # unpacked into ``key!/...`` members.
        child_prefix = candidate + ARCHIVE_MEMBER_SEPARATOR
        return (
            candidate in out_chunks
            or candidate in out_raw
            or candidate in excluded_keys
            or any(existing.startswith(child_prefix) for existing in out_chunks)
            or any(existing.startswith(child_prefix) for existing in excluded_keys)
        )

    if not taken(key):
        return key
    n = 2
    while taken(f"{key} (duplicate {n})"):
        n += 1
    return f"{key} (duplicate {n})"


def _write_member(zf: zipfile.ZipFile, info: zipfile.ZipInfo, dest: Path) -> int:
    """Copy one member to *dest*; returns bytes written.

    ``zipfile`` never yields more bytes than the member's declared uncompressed
    size, which is what the caps above are charged against.
    """
    dest.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with zf.open(info, "r") as src, dest.open("wb") as out:
        while True:
            block = src.read(_COPY_CHUNK_BYTES)
            if not block:
                break
            written += len(block)
            out.write(block)
    return written


def _chunk_member(
    member_path: Path,
    key: str,
    *,
    extract_root: Path,
    out_chunks: dict[str, list[FileChunk]],
    out_raw: dict[str, str],
) -> bool:
    """Chunk one extracted member under *key*, reusing the normal dispatch."""
    member_rel = str(member_path.relative_to(extract_root))
    ext = _member_extension(member_rel)
    is_code = ext in CODE_EXTENSIONS
    cap_lines = DEFAULT_CODE_CAP_LINES if is_code else DEFAULT_TEXT_CAP_LINES

    member_chunks: list[FileChunk] = []
    read_ok = _add_chunks_for_file(
        member_path,
        extract_root,
        member_chunks,
        cap_lines=cap_lines,
        is_code=is_code,
    )
    if not member_chunks:
        return read_ok

    # ``_add_chunks_for_file`` labels chunks with the path relative to
    # ``extract_root``; the namespace is what downstream stages must see.
    for chunk in member_chunks:
        chunk.file_path = key
    out_chunks[key] = member_chunks
    if len(member_chunks) == 1 and not member_chunks[0].is_truncated:
        out_raw[key] = member_chunks[0].content
    return True

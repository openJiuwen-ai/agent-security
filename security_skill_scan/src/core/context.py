# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""SkillContextBuilder — async builder that scans a skill directory
and produces a fully populated ``SkillContext`` (§10.4).

Responsibilities:
  1. Walk the directory tree, classify files by extension.
  2. Detect symlink escape attempts (defense).
  3. Enforce per-file (10 MB) and total (100 MB) scan size limits; track
     excluded files.
  4. Special-case the declaration document (``SKILL.md`` for a skill target,
     ``README.md`` for a package target) as raw content plus a synthetic text
     chunk.
  5. Chunk oversized files and extract AST summaries for code files.
  6. Unpack archive containers (``.whl`` / ``.zip``) and chunk their members.
  7. Compute the directory SHA-256 hash.
  8. Optionally compress large text chunks via LLM during build.

The builder resolves nothing: the declaration document and the target kind
are supplied by the caller.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
from pathlib import Path
from typing import TYPE_CHECKING

from security_skill_scan.core.errors import SkillNotFoundError
from security_skill_scan.core.hash import compute_dir_hash
from security_skill_scan.core.types import (
    CompressionStatus,
    ExcludedFile,
    FileChunk,
    SkillContext,
    SkillFile,
)
from security_skill_scan.readers._archives import (
    ARCHIVE_EXTENSIONS,
    ScanBudget,
    unpack_archive,
)
from security_skill_scan.readers._chunking import _add_chunks_for_file
from security_skill_scan.readers._extensions import (
    CODE_EXTENSIONS,
    DEFAULT_CODE_CAP_LINES,
    DEFAULT_TEXT_CAP_LINES,
    TEXT_EXTENSIONS,
    extension_of,
)

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from security_skill_scan.stages.llm_client import LLMClient


class SkillContextBuilder:
    """Async builder that produces a ``SkillContext`` from a skill directory.

    Accepts an optional ``LLMClient`` for compressing large text chunks
    during the build phase.  If no client is provided, compression is
    skipped (chunks remain in their raw / AST-compressed state).
    """

    MAX_TEXT_FILE_SIZE: int = 10_000_000
    """Maximum per-file size (10 MB) — a safety net for declaration
    documents and ordinary code/text files.  Larger files stay metadata-only
    and are recorded in ``excluded_files`` as ``exceeds_file_size``."""

    MAX_TOTAL_SCAN_SIZE: int = 100_000_000
    """Cumulative limit (100 MB) — once total scanned bytes exceeds this,
    remaining files are recorded as metadata only (in ``excluded_files``)."""

    async def build(
        self,
        skill_path: Path,
        config: object = None,
        llm_client: LLMClient | None = None,
        declaration_doc: str = "SKILL.md",
    ) -> SkillContext:
        """Build a context off the event loop, then optionally compress it."""
        worker = asyncio.ensure_future(
            asyncio.to_thread(
                self._build_sync,
                skill_path,
                config,
                declaration_doc,
            )
        )
        try:
            context = await asyncio.shield(worker)
        except asyncio.CancelledError:
            # ``to_thread`` cannot stop the worker.  Wait for it to exit before
            # propagating cancellation so the caller keeps the work directory
            # and scan quota until the build is really finished.
            with contextlib.suppress(BaseException):
                await worker
            raise
        if llm_client is not None:
            for _rel_path, chunks in context.chunks.items():
                for chunk in chunks:
                    if (
                        chunk.is_truncated
                        and not chunk.is_code
                        and chunk.compression_status == CompressionStatus.RAW
                    ):
                        try:
                            compressed = await llm_client.compress(chunk.content)
                        except Exception as exc:  # noqa: BLE001
                            logger.warning(
                                "chunk compression failed for %s: %s",
                                _rel_path,
                                exc,
                            )
                            continue
                        if compressed is not None:
                            chunk.compressed_content = compressed
                            chunk.compression_status = CompressionStatus.LLM_COMPRESSED
        return context

    def _build_sync(
        self,
        skill_path: Path,
        config: object = None,
        declaration_doc: str = "SKILL.md",
    ) -> SkillContext:
        """Scan *skill_path* and return a fully populated ``SkillContext``.

        When an ``llm_client`` is provided, large text chunks (truncated,
        non-code, still raw) are compressed via LLM during the build phase.
        This makes compression transparent to downstream stages — they
        only see ``effective_content`` (which prefers the compressed version).

        Args:
            skill_path: Path to the skill directory to scan.
            config: ``FlowConfig`` instance (or ``None`` during early development).
            llm_client: Optional ``LLMClient`` instance for compressing
                large text chunks.  If ``None``, compression is skipped.
            declaration_doc: Filename of the target's declaration document
                relative to *skill_path* (``"SKILL.md"`` for a skill,
                ``"README.md"`` for a package).  The file may be absent — the
                declaration block is then skipped entirely.

        Returns:
            A ``SkillContext`` containing file metadata, chunks, raw files,
            extension index, and the directory hash.
        """
        resolved_root = skill_path.resolve()
        if not resolved_root.is_dir():
            raise SkillNotFoundError(f"Skill directory not found: {skill_path}")

        files: list[SkillFile] = []
        raw_files: dict[str, str] = {}
        chunks: dict[str, list[FileChunk]] = {}
        chunks_by_ext: dict[str, list[FileChunk]] = {}
        excluded_files: list[ExcludedFile] = []
        total_bytes = 0
        warnings: list[str] = []
        if not os.access(resolved_root, os.R_OK | os.X_OK):
            excluded_files.append(ExcludedFile(".", "root_unreadable", 0))

        # ── 1. Handle the declaration document (raw + synthetic text chunk) ──
        # The declaration document is stored as raw content AND added as a
        # synthetic chunk with is_code=False so it participates in
        # text-oriented DAG stages (e.g. llm_discovery_text, regex_txt)
        # naturally — without special-casing each stage.  The llm_tp4 stage
        # also reads it from raw_files for its declared-vs-code consistency
        # check.
        # A target with no declaration document (a package without README.md)
        # skips this block entirely: no synthetic chunk, no raw entry.
        declaration_path: Path | None = None
        if declaration_doc:
            # A declaration that is itself an escaping symlink is left to the
            # walk below, which records it as an external file.
            candidate = resolved_root / declaration_doc
            try:
                candidate_is_file = candidate.is_file()
            except OSError:
                # An unreadable root makes ``is_file`` raise; the root is
                # already recorded as ``root_unreadable``.
                candidate_is_file = False
            if candidate_is_file and candidate.resolve().is_relative_to(resolved_root):
                declaration_path = candidate

                def _record_declaration(content: str | None, size: int) -> None:
                    files.append(
                        SkillFile(
                            relative_path=declaration_doc,
                            absolute_path=declaration_path.resolve(),
                            extension=extension_of(declaration_doc),
                            size_bytes=size,
                            is_text=True,
                            content=content,
                            is_symlink=declaration_path.is_symlink(),
                            is_external=False,
                        )
                    )

                try:
                    doc_stat = declaration_path.stat()
                except OSError:
                    excluded_files.append(
                        ExcludedFile(declaration_doc, "stat_failed", 0)
                    )
                else:
                    if doc_stat.st_size > self.MAX_TEXT_FILE_SIZE:
                        _record_declaration(None, doc_stat.st_size)
                        excluded_files.append(
                            ExcludedFile(
                                declaration_doc,
                                "exceeds_file_size",
                                doc_stat.st_size,
                            )
                        )
                    elif total_bytes + doc_stat.st_size > self.MAX_TOTAL_SCAN_SIZE:
                        _record_declaration(None, doc_stat.st_size)
                        excluded_files.append(
                            ExcludedFile(
                                declaration_doc,
                                "exceeds_total_scan_size",
                                doc_stat.st_size,
                            )
                        )
                    else:
                        try:
                            doc_content = declaration_path.read_text(
                                encoding="utf-8", errors="ignore"
                            )
                            raw_files[declaration_doc] = doc_content
                            doc_lines = doc_content.count("\n") + 1
                            _record_declaration(doc_content, doc_stat.st_size)
                            # Synthetic chunk so text-oriented stages pick it up.
                            chunks.setdefault(declaration_doc, []).append(
                                FileChunk(
                                    file_path=declaration_doc,
                                    start_line=1,
                                    end_line=doc_lines,
                                    is_code=False,
                                    content=doc_content,
                                    is_truncated=False,
                                )
                            )
                            total_bytes += doc_stat.st_size
                        except OSError:
                            excluded_files.append(
                                ExcludedFile(declaration_doc, "read_failed", 0)
                            )

        # ── 2. Walk remaining files ──
        # ``rglob`` silently swallows an unreadable directory, which would let
        # a whole subtree disappear from the scan.  A cheap pre-pass records
        # those directories so the scan is reported as failed.
        unreadable_dirs: list[str] = []
        for dirpath, dirnames, _filenames in os.walk(resolved_root):
            for dirname in list(dirnames):
                child = Path(dirpath) / dirname
                if child.is_symlink():
                    # ``rglob`` never descends into directory symlinks; a
                    # dangling one must not be reported as an unreadable dir.
                    dirnames.remove(dirname)
                    continue
                if os.access(child, os.R_OK | os.X_OK):
                    continue
                try:
                    rel = str(child.relative_to(resolved_root))
                except ValueError:
                    continue
                unreadable_dirs.append(rel)
                dirnames.remove(dirname)
        for dir_rel in unreadable_dirs:
            excluded_files.append(ExcludedFile(dir_rel, "dir_unreadable", 0))

        for fpath in sorted(resolved_root.rglob("*"), key=lambda p: str(p.relative_to(resolved_root))):
            if not fpath.is_file():
                # A dangling symlink has no content to scan; record it rather
                # than letting it disappear from the result.
                if fpath.is_symlink() and not fpath.exists():
                    rel = str(fpath.relative_to(resolved_root))
                    excluded_files.append(ExcludedFile(rel, "stat_failed", 0))
                    continue
                # rglob never descends into a directory symlink; one that
                # escapes is recorded instead of vanishing from the scan.
                if fpath.is_symlink() and not fpath.resolve().is_relative_to(resolved_root):
                    dir_rel = str(fpath.relative_to(resolved_root))
                    files.append(
                        SkillFile(
                            relative_path=dir_rel,
                            absolute_path=fpath.resolve(),
                            extension=_suffix(fpath),
                            size_bytes=0,
                            is_text=False,
                            content=None,
                            is_symlink=True,
                            is_external=True,
                        )
                    )
                    excluded_files.append(ExcludedFile(dir_rel, "symlink_escape", 0))
                continue
            # Skip the declaration document — already handled above
            if declaration_path is not None and fpath.resolve() == declaration_path.resolve():
                continue

            # Symlink escape defence
            original_is_symlink = fpath.is_symlink()
            resolved = fpath.resolve()
            if not resolved.is_relative_to(resolved_root):
                # Symlink points outside the skill directory → metadata only.
                # §coverage: record in excluded_files so the orchestrator emits
                # a file_excluded audit event (no silent metadata-only skip).
                try:
                    escaped_stat = resolved.stat()
                except OSError:
                    rel = str(fpath.relative_to(resolved_root))
                    excluded_files.append(ExcludedFile(rel, "stat_failed", 0))
                    continue
                ext = _suffix(fpath)
                rel = str(fpath.relative_to(resolved_root))
                files.append(
                    SkillFile(
                        relative_path=rel,
                        absolute_path=resolved,
                        extension=ext,
                        size_bytes=escaped_stat.st_size,
                        is_text=False,
                        content=None,
                        is_symlink=original_is_symlink,
                        is_external=True,
                    )
                )
                excluded_files.append(
                    ExcludedFile(rel, "symlink_escape", escaped_stat.st_size)
                )
                continue

            # File size check
            try:
                rel = str(fpath.relative_to(resolved_root))
            except ValueError:
                continue
            try:
                size = resolved.stat().st_size
            except OSError:
                excluded_files.append(ExcludedFile(rel, "stat_failed", 0))
                continue

            ext = _suffix(fpath)

            # Add to file metadata
            files.append(
                SkillFile(
                    relative_path=rel,
                    absolute_path=resolved,
                    extension=ext,
                    size_bytes=size,
                    is_text=(ext in CODE_EXTENSIONS or ext in TEXT_EXTENSIONS),
                    content=None,
                    is_symlink=original_is_symlink,
                    is_external=False,
                )
            )

            # ── 3. Extension-based content processing ──
            if ext in CODE_EXTENSIONS:
                if size > self.MAX_TEXT_FILE_SIZE:
                    excluded_files.append(ExcludedFile(rel, "exceeds_file_size", size))
                    continue
                if total_bytes + size > self.MAX_TOTAL_SCAN_SIZE:
                    excluded_files.append(ExcludedFile(rel, "exceeds_total_scan_size", size))
                    continue
                if not _add_chunks_for_file(
                    resolved,
                    resolved_root,
                    chunks.setdefault(rel, []),
                    cap_lines=DEFAULT_CODE_CAP_LINES,
                    is_code=True,
                ):
                    excluded_files.append(ExcludedFile(rel, "read_failed", size))
                # Small file (1 chunk, not truncated) → also keep as raw
                if len(chunks[rel]) == 1 and not chunks[rel][0].is_truncated:
                    raw_files[rel] = chunks[rel][0].content
                total_bytes += size

            elif ext in TEXT_EXTENSIONS:
                if size > self.MAX_TEXT_FILE_SIZE:
                    excluded_files.append(ExcludedFile(rel, "exceeds_file_size", size))
                    continue
                if total_bytes + size > self.MAX_TOTAL_SCAN_SIZE:
                    excluded_files.append(ExcludedFile(rel, "exceeds_total_scan_size", size))
                    continue
                if not _add_chunks_for_file(
                    resolved,
                    resolved_root,
                    chunks.setdefault(rel, []),
                    cap_lines=DEFAULT_TEXT_CAP_LINES,
                    is_code=False,
                ):
                    excluded_files.append(ExcludedFile(rel, "read_failed", size))
                if len(chunks[rel]) == 1 and not chunks[rel][0].is_truncated:
                    raw_files[rel] = chunks[rel][0].content
                total_bytes += size

            elif ext in ARCHIVE_EXTENSIONS:
                # Members are keyed ``{rel}!/{member}`` and deliberately NOT added
                # to ``files``: they are not package files, so adding them would
                # change ``dir_hash`` and make ``file_integrity`` report phantoms.
                if total_bytes + size > self.MAX_TOTAL_SCAN_SIZE:
                    excluded_files.append(ExcludedFile(rel, "exceeds_total_scan_size", size))
                    continue
                budget = ScanBudget(used_bytes=total_bytes, max_bytes=self.MAX_TOTAL_SCAN_SIZE)
                unpacked = unpack_archive(
                    resolved,
                    rel,
                    out_chunks=chunks,
                    out_raw=raw_files,
                    budget=budget,
                )
                if unpacked.hard_failure is not None:
                    excluded_files.append(
                        ExcludedFile(rel, unpacked.hard_failure, 0)
                    )
                warnings.extend(unpacked.warnings)
                excluded_files.extend(unpacked.excluded_members)
                for deep_rel, deep_size in unpacked.depth_exceeded:
                    excluded_files.append(
                        ExcludedFile(deep_rel, "nested_archive_depth_exceeded", deep_size)
                    )
                total_bytes = budget.used_bytes

            else:
                # §coverage: unknown extension (not CODE/TEXT) — metadata only.
                # The file is recorded in ``files`` (for dir_hash) but NOT
                # scanned by content stages. ``FileIntegrityStage`` (planned)
                # will emit a low-severity finding for these so they appear in
                # the risk report instead of being silently dropped. Until that
                # detection lands, this branch is a documented gap — do NOT
                # silently skip without leaving the file visible in ``files``.
                pass

        # ── 4. Build extension index ──
        for rel_path, cs in chunks.items():
            e = extension_of(rel_path)
            chunks_by_ext.setdefault(e, []).extend(cs)

        return SkillContext(
            skill_path=resolved_root,
            files=files,
            raw_files=raw_files,
            chunks=chunks,
            chunks_by_ext=chunks_by_ext,
            dir_hash=compute_dir_hash(resolved_root),
            config=config,
            excluded_files=excluded_files,
            warnings=warnings,
            declaration_doc=declaration_doc,
        )


def _suffix(path: Path) -> str:
    """Return the lowercase suffix of *path*, handling dotted extensions.

    ``.tar.gz`` and similar double-dotted extensions are returned as-is
    (the last component, e.g. ``.gz``) — consistent with ``Path.suffix``.

    Dotfiles are a special case: ``Path(".env").suffix`` is ``""``, which
    would classify a ``.env`` credential file as an unknown extension and
    keep its content away from the scanners.  ``.env`` and ``.env.*`` are
    therefore returned as ``.env`` (they are listed in ``TEXT_EXTENSIONS``).
    """
    return extension_of(path)

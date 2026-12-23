# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""File chunking logic (§10.2).

Handles splitting oversized files into multiple ``FileChunk`` objects and
extracting per-chunk AST summaries for code files.
"""

from __future__ import annotations

from pathlib import Path

from security_skill_scan.core.types import CompressionStatus, FileChunk
from security_skill_scan.readers._ast_extract import (
    _extract_file_ast,
    _filter_ast_by_range,
)
from security_skill_scan.readers._compress import serialize_code


def _add_chunks_for_file(
    fpath: Path,
    skill_dir: Path,
    out_chunks: list[FileChunk],
    cap_lines: int,
    is_code: bool,
) -> bool:
    """Read *fpath*, split into line-based chunks, append to *out_chunks*.

    Strategy A: when the file's line count exceeds ``cap_lines``, run
    ``serialize_code`` first to drop comments + blank lines. Each chunk then
    carries a per-chunk ``line_map`` (1-based line offset → original line) so
    downstream findings can be remapped to original source coordinates.

    Args:
        fpath: Absolute path of the file to read.
        skill_dir: Root of the skill directory (for relative paths).
        out_chunks: List to which produced ``FileChunk`` objects are appended.
        cap_lines: Maximum lines per chunk. Files exceeding this are split.
        is_code: Whether this file is a code file (triggers AST extraction).

    Returns:
        ``True`` when the file was read, ``False`` when it could not be read.
    """
    try:
        source = fpath.read_text(encoding="utf-8", errors="ignore")
        rel = str(fpath.relative_to(skill_dir))
    except (OSError, ValueError):
        return False
    full_ast = _extract_file_ast(fpath, source) if is_code else None

    lines = source.split("\n")
    serialized = False
    ext = fpath.suffix.lower()

    if len(lines) > cap_lines:
        result = serialize_code(source, ext)
        if result.compressed_lines < result.original_lines:
            work_text = result.compressed_text
            full_line_map = result.line_map
            serialized = True
        else:
            work_text = source
            full_line_map = {}
            serialized = False
    else:
        work_text = source
        full_line_map = {}

    work_lines = work_text.split("\n")
    total_lines = len(work_lines)
    num_chunks = max(1, (total_lines + cap_lines - 1) // cap_lines)
    truncated = num_chunks > 1

    for ci in range(num_chunks):
        start = ci * cap_lines
        end = min(start + cap_lines, total_lines)
        chunk_text = "\n".join(work_lines[start:end])

        if full_line_map:
            chunk_line_map: dict[int, int] = {}
            for offset in range(end - start):
                comp_line_global = start + offset + 1
                chunk_line_map[offset + 1] = full_line_map.get(
                    comp_line_global, comp_line_global
                )
        else:
            chunk_line_map = {}

        orig_start = min(chunk_line_map.values()) if chunk_line_map else start + 1
        orig_end = max(chunk_line_map.values()) if chunk_line_map else end

        chunk_ast = None
        if is_code and full_ast is not None:
            chunk_ast = _filter_ast_by_range(full_ast, orig_start, orig_end)

        out_chunks.append(
            FileChunk(
                file_path=rel,
                start_line=orig_start,
                end_line=orig_end,
                is_code=is_code,
                content=chunk_text,
                ast_summary=chunk_ast,
                is_truncated=truncated,
                compression_status=(
                    CompressionStatus.AST_COMPRESSED
                    if (is_code and chunk_ast) or serialized
                    else CompressionStatus.RAW
                ),
                line_map=chunk_line_map,
            )
        )
    return True

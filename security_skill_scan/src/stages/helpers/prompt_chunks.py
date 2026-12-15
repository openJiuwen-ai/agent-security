"""Render code chunks into prompt-ready blocks."""

from __future__ import annotations

from collections.abc import Sequence

from security_skill_scan.core.types import FileChunk


def render_chunk_parts(chunks: Sequence[FileChunk]) -> list[tuple[str, str]]:
    """Render chunks into per-file ``(label, text)`` parts."""
    parts: list[tuple[str, str]] = []
    for chunk in chunks:
        body = chunk.effective_content or ""
        if not body:
            continue
        label = f"{chunk.file_path}:{chunk.start_line}-{chunk.end_line}"
        parts.append((label, f"--- {label} ---\n{body}"))
    return parts


def chunk_header(chunk: FileChunk) -> str:
    """Return the exact prompt header rendered for *chunk*."""
    return f"--- {chunk.file_path}:{chunk.start_line}-{chunk.end_line} ---\n"


def max_chunk_header_length(chunks: Sequence[FileChunk]) -> int:
    """Return the longest prompt header across *chunks*."""
    return max((len(chunk_header(chunk)) for chunk in chunks), default=0)


def render_chunks_block(chunks: Sequence[FileChunk]) -> str:
    """Render chunks into the ``<<<FILES>>>`` substitution text."""
    return "\n\n".join(text for _label, text in render_chunk_parts(chunks))

"""Cross-file chunk batching for LLM calls (Strategy D).

Provides:
- :func:`batch_chunks_by_budget`: Greedy batching with optional pinned chunks
  that are replicated into every batch.

Design intent:
- ``pinned`` chunks (e.g. SKILL.md) go into EVERY batch so the LLM always
  has context about the skill's declared purpose.
- Remaining chunks fill each batch up to ``max_chars_per_batch`` chars
  (sum of ``chunk.content``), preserving order.
- An oversized single chunk does NOT raise — it becomes a batch of its own
  even if it exceeds the budget (the caller is expected to have already
  chunked large files at the reader level).
"""

from __future__ import annotations

from collections.abc import Sequence

from security_skill_scan.core.types import FileChunk


def _chunk_length(chunk: FileChunk) -> int:
    """Return the length the caller actually sends to the model.

    ``effective_content`` prefers the LLM/AST-compressed variant.  Using
    ``content`` here under-counted compressed chunks and could pack a batch
    that is larger than the real prompt.
    """
    return len(chunk.effective_content)


def split_chunk_for_budget(
    chunk: FileChunk,
    max_chars: int,
    *,
    header_reserve: int | None = None,
) -> list[FileChunk]:
    """Split *chunk* into pieces whose rendered size fits *max_chars*.

    The reader already splits most files, but a single reader chunk (or a
    minified line) can still be larger than the LLM prompt budget.  Dropping
    it loses coverage; hard-cutting it without preserving source coordinates
    loses evidence.  This helper splits on line boundaries and, for a single
    line longer than the budget, hard-splits that line while keeping its
    original line number.

    The returned chunks are new ``FileChunk`` objects with:
    - ``content`` set to the slice (``compressed_content`` cleared so
      ``effective_content`` does not point back at the original chunk);
    - ``start_line`` / ``end_line`` adjusted to original source lines;
    - ``is_truncated=True`` so downstream code knows the file was split.

    Args:
        chunk: Source chunk to split.
        max_chars: Maximum rendered size of one piece.  ``header_reserve`` is
            subtracted for the ``--- path:start-end ---`` prompt header.
        header_reserve: Conservative per-piece header overhead.

    Returns:
        A list of one or more chunks.  The concatenation of their content is
        byte-for-byte equal to ``chunk.effective_content``.
    """
    content = chunk.effective_content or ""
    if header_reserve is None:
        header_reserve = len(
            f"--- {chunk.file_path}:{chunk.start_line}-{chunk.end_line} ---\n"
        )
    body_budget = max(1, max_chars - max(0, header_reserve))
    if len(content) <= body_budget:
        return [chunk]

    lines = content.splitlines(keepends=True)
    if not lines:
        lines = [content]

    pieces: list[FileChunk] = []
    buffer: list[str] = []
    buffer_len = 0
    buffer_start_line = chunk.start_line

    def _map_line(local_line: int) -> int:
        """Map a 1-based line inside ``chunk.content`` to the source line."""
        if chunk.line_map:
            return chunk.line_map.get(local_line, chunk.start_line + local_line - 1)
        return chunk.start_line + local_line - 1

    def _emit(
        text: str, start_line: int, end_line: int, local_start: int = 1
    ) -> None:
        if not text:
            return
        local_count = len(text.splitlines()) or 1
        line_map = {
            local: _map_line(local_start + local - 1)
            for local in range(1, local_count + 1)
        }
        pieces.append(
            FileChunk(
                file_path=chunk.file_path,
                start_line=start_line,
                end_line=max(start_line, end_line),
                is_code=chunk.is_code,
                content=text,
                ast_summary=chunk.ast_summary,
                is_truncated=True,
                compression_status=chunk.compression_status,
                compressed_content=None,
                line_map=line_map,
            )
        )

    def _flush_buffer() -> None:
        nonlocal buffer, buffer_len
        if not buffer:
            return
        text = "".join(buffer)
        start = _map_line(buffer_start_line)
        end = _map_line(buffer_start_line + len(buffer) - 1)
        _emit(text, start, end, buffer_start_line)
        buffer = []
        buffer_len = 0

    for offset, line in enumerate(lines, start=1):
        # A single minified line can exceed the whole budget.  Flush the
        # current buffer, then hard-split the line while preserving its line
        # number (all pieces belong to the same source line).
        if len(line) > body_budget:
            _flush_buffer()
            original_line = _map_line(offset)
            for start in range(0, len(line), body_budget):
                _emit(
                    line[start:start + body_budget],
                    original_line,
                    original_line,
                    offset,
                )
            buffer_start_line = offset + 1
            continue

        if buffer and buffer_len + len(line) > body_budget:
            _flush_buffer()
            buffer_start_line = offset

        if not buffer:
            buffer_start_line = offset
        buffer.append(line)
        buffer_len += len(line)

    _flush_buffer()

    # Defensive: never return an empty list for non-empty input.
    if not pieces:
        _emit(content[:body_budget], chunk.start_line, chunk.end_line, 1)
    return pieces


def batch_chunks_by_budget(
    chunks: Sequence[FileChunk],
    *,
    pinned: Sequence[FileChunk] | None = None,
    max_chars_per_batch: int = 200_000,
    reserve_chars: int = 0,
    per_chunk_overhead: int = 0,
) -> list[list[FileChunk]]:
    """Greedy-batch *chunks* into groups each ≤ *max_chars_per_batch* chars.

    *pinned* chunks (if any) are placed at the **front** of **every** batch.
    Remaining (non-pinned) chunks are added in order until the budget is
    exhausted, then a new batch is started.

    The budget applies to the **rendered prompt**, not just the chunk bodies.
    Two overheads are easy to forget and used to produce a batch that fit
    here but overflowed in the stage's prompt assembly:

    - ``reserve_chars``: fixed chars for the system prompt, user template,
      declaration document, and truncation marker;
    - ``per_chunk_overhead``: chars added per chunk by the
      ``--- path:start-end ---`` header (plus separators).

    Both are subtracted from the capacity before chunks are packed.

    Args:
        chunks: The chunks to batch.
        pinned: Chunks that must appear in every batch (e.g. SKILL.md).
        max_chars_per_batch: Maximum rendered-prompt characters per batch.
        reserve_chars: Fixed prompt chars outside the chunk bodies.
        per_chunk_overhead: Per-chunk rendering overhead.

    Returns:
        A list of batches, where each batch is a ``list[FileChunk]``.
        Returns ``[]`` when *chunks* is empty (even if *pinned* is provided
        — pinned without any other chunks is a degenerate case that produces
        no batches).
    """
    pinned_list: list[FileChunk] = list(pinned) if pinned else []

    if not chunks:
        if pinned_list:
            return [list(pinned_list)]
        return []

    reserve = max(0, reserve_chars)
    overhead = max(0, per_chunk_overhead)
    pinned_size = sum(
        _chunk_length(c) + overhead for c in pinned_list
    )

    capacity = max_chars_per_batch - reserve - pinned_size
    # Edge case: pinned alone already fills or exceeds the budget.
    # Treat each pinned chunk as its own batch header and fill from chunks.
    if capacity <= 0:
        # pinned exceeds budget — each batch is just pinned + 1 regular chunk
        batches: list[list[FileChunk]] = []
        remaining = list(chunks)
        idx = 0
        while idx < len(remaining):
            batch = list(pinned_list)
            batch.append(remaining[idx])
            idx += 1
            batches.append(batch)
        return batches

    batches = []
    current_batch: list[FileChunk] = []
    current_size = 0

    for ch in chunks:
        ch_cost = _chunk_length(ch) + overhead

        # If adding this chunk would exceed the budget (and the batch
        # already has content), start a new batch.
        if current_batch and current_size + ch_cost > capacity:
            # Finalise current batch with pinned prefix
            batches.append(pinned_list + current_batch)
            current_batch = []
            current_size = 0

        current_batch.append(ch)
        current_size += ch_cost

    # Don't forget the last batch
    if current_batch:
        batches.append(pinned_list + current_batch)

    # Edge case: no batches were created (should not happen since chunks
    # is non-empty, but be defensive).
    if not batches:
        batches.append(pinned_list + list(chunks))

    return batches

"""Async map-reduce helpers for chunked and file-level LLM processing.

Provides:
- :func:`map_reduce_chunks`: Process chunks via batched ``map_fn`` with
  optional signature injection, strategy-D cross-file batching, and reduce.
- :func:`map_reduce_files`: File-level variant (no chunking).
- :func:`_run_with_concurrency`: Semaphore-bounded gather with exception isolation.

Design intent:
- Stages focus on the ``map_fn`` (detection logic) and don't reimplement
  concurrency control, error isolation, or signature injection.
- Signature injection (Strategy A header) is applied automatically when
  ``inject_signatures=True``, only for truncated text chunks.
- Cross-file batching (Strategy D) groups chunks into budget-limited batches
  so the LLM receives multiple related chunks in one call.  Pinned chunks
  (e.g. SKILL.md) are replicated into every batch.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Sequence
from typing import Any

from security_skill_scan.core.types import FileChunk, Finding, SkillContext, SkillFile

logger = logging.getLogger(__name__)
from security_skill_scan.stages.helpers.batch import batch_chunks_by_budget

# ─── Signature injection (optional dependency) ─────────────────────────────
#
# ``readers/_signature_map.py`` is created by another agent in the same phase.
# If it is not present at import time (e.g. during the initial rollout) we
# fall back to no-ops so this module is always importable without error.

_SIGNATURE_AVAILABLE: bool = False

try:
    from security_skill_scan.readers._signature_map import (  # type: ignore[import-unidentified]  # noqa: F811
        apply_signature_injection,
        build_signature_map,
    )

    _SIGNATURE_AVAILABLE = True
except ImportError:  # pragma: no cover

    def build_signature_map(ctx: SkillContext) -> Any:  # type: ignore[misc]  # noqa: F811
        """Fallback: return empty map when ``_signature_map`` is absent."""
        return {}

    def apply_signature_injection(  # type: ignore[misc]  # noqa: F811
        chunk: FileChunk, sig_map: Any, max_size_tokens: int = 500
    ) -> FileChunk:
        """Fallback: return chunk unchanged when ``_signature_map`` is absent."""
        return chunk


# ─── Concurrency helper ────────────────────────────────────────────────────


async def _run_with_concurrency(
    coros: list[Awaitable[list[Finding]]],
    max_concurrency: int,
) -> list[list[Finding]]:
    """Execute awaitables with bounded concurrency and exception isolation.

    Each awaitable is scheduled using an ``asyncio.Semaphore`` so no more
    than *max_concurrency* run simultaneously.  Exceptions are captured via
    ``return_exceptions=True`` — a single failing task never blocks others.

    Args:
        coros: List of awaitables, each producing ``list[Finding]``.
        max_concurrency: Maximum number of awaitables to run concurrently.

    Returns:
        A list of results (``list[Finding]``).  Failed tasks are represented
        as empty lists.
    """
    # ``Semaphore(0)`` never releases: every task would await forever with no
    # timeout, hanging the whole stage.  A non-positive limit is a config
    # error, but serialising beats deadlocking.
    sem = asyncio.Semaphore(max(1, max_concurrency))

    async def _bounded(coro: Awaitable[list[Finding]]) -> list[Finding]:
        async with sem:
            return await coro

    results = await asyncio.gather(
        *(_bounded(c) for c in coros), return_exceptions=True
    )

    failures = [r for r in results if isinstance(r, BaseException)]
    if failures:
        logger.warning(
            "map_reduce: %d of %d tasks failed; returning empty findings "
            "for them (first error: %s)",
            len(failures),
            len(results),
            failures[0],
        )
    return [r if not isinstance(r, BaseException) else [] for r in results]


# ─── Chunk-level map-reduce with batching ──────────────────────────────────


async def map_reduce_chunks(
    chunks: Sequence[FileChunk],
    ctx: SkillContext,
    map_fn: Callable[[list[FileChunk], SkillContext], Awaitable[list[Finding]]],
    *,
    max_concurrency: int = 4,
    inject_signatures: bool = True,
    pinned: Sequence[FileChunk] | None = None,
    max_chars_per_batch: int = 200_000,
    reserve_chars: int = 0,
    per_chunk_overhead: int = 0,
    reduce_fn: Callable[[list[Finding]], list[Finding]] | None = None,
) -> list[Finding]:
    """Process *chunks* through *map_fn* with optional batching.

    When ``pinned`` is provided **or** ``len(chunks) > 1``, chunks are
    grouped into budget-limited batches via :func:`batch_chunks_by_budget`.
    Each batch (a ``list[FileChunk]``) is passed to *map_fn* as a single
    call, enabling cross-file context (Strategy D).

    When there is exactly one chunk and no pinned chunks, it is passed as a
    single-element batch (backward-compatible behaviour).

    Signature injection (Strategy A) prepends a header to ``chunk.content``
    for truncated text chunks, helping the LLM understand the file's context.
    This is only applied when ``inject_signatures=True`` and the
    ``_signature_map`` module is available, and happens **before** batching.

    Args:
        chunks: The chunks to process.
        ctx: The ``SkillContext`` for this scan.
        map_fn: Async callable ``(batch, ctx) -> list[Finding]``.
            Called once per batch, where *batch* is a ``list[FileChunk]``.
        max_concurrency: Max concurrent ``map_fn`` invocations (default 4).
        inject_signatures: If ``True``, inject signature headers into chunk
            content (only for truncated text chunks).
        pinned: Chunks that appear in **every** batch (e.g. SKILL.md).
        max_chars_per_batch: Max rendered-prompt characters per batch.
        reserve_chars: Fixed prompt chars outside the chunk bodies
            (system prompt, user template, declaration, marker).
        per_chunk_overhead: Per-chunk rendering overhead (path header and
            separators).
        reduce_fn: Optional reducer.  If ``None``, return the flat list of
            all findings concatenated.  If provided, called once with the
            combined list and its result is returned.

    Returns:
        Flat list of ``Finding`` instances.
    """
    # 1. Optional signature injection (per-chunk, before batching)
    if inject_signatures and _SIGNATURE_AVAILABLE:
        sig_map = build_signature_map(ctx)
        working: list[FileChunk] = []
        for c in chunks:
            if c.is_truncated and not c.is_code:
                working.append(apply_signature_injection(c, sig_map))
            else:
                working.append(c)
        chunks = working

    # 2. Build batches
    use_batching = pinned is not None or len(chunks) > 1
    if use_batching:
        batches = batch_chunks_by_budget(
            chunks,
            pinned=pinned,
            max_chars_per_batch=max_chars_per_batch,
            reserve_chars=reserve_chars,
            per_chunk_overhead=per_chunk_overhead,
        )
    else:
        # Single chunk → single-element batch (backward compat)
        batches = [list(chunks)] if chunks else []

    # Defensive: if pinned was requested but batching produced no batches,
    # still call map_fn once with just the pinned chunks (no info loss).
    if not batches and pinned:
        batches = [list(pinned)]

    # 3. Map phase — one coroutine per batch
    coros: list[Awaitable[list[Finding]]] = [map_fn(b, ctx) for b in batches]

    # 4. Run with bounded concurrency
    per_batch_results: list[list[Finding]] = await _run_with_concurrency(
        coros, max_concurrency
    )

    # 5. Reduce phase
    all_findings: list[Finding] = []
    for batch_result in per_batch_results:
        all_findings.extend(batch_result)

    if reduce_fn is not None:
        return reduce_fn(all_findings)
    return all_findings


# ─── File-level map-reduce (no chunking) ───────────────────────────────────


async def map_reduce_files(
    files: Sequence[SkillFile],
    ctx: SkillContext,
    map_fn: Callable[[SkillFile, SkillContext], Awaitable[list[Finding]]],
    *,
    max_concurrency: int = 4,
    inject_signatures: bool = True,
    reduce_fn: Callable[[list[Finding]], list[Finding]] | None = None,
) -> list[Finding]:
    """Process *files* through *map_fn* with bounded concurrency.

    This is a file-level variant that does NOT chunk files — the entire
    ``SkillFile`` is passed to ``map_fn`` at once.

    Signature injection is not applicable at the file level (there is no
    chunk to modify), so *inject_signatures* is accepted for API consistency
    but ignored.

    Args:
        files: The files to process.
        ctx: The ``SkillContext`` for this scan.
        map_fn: Async callable ``(file, ctx) -> list[Finding]``.  Called
            once per file.
        max_concurrency: Max concurrent ``map_fn`` invocations (default 4).
        inject_signatures: Ignored at file level (no chunks to inject into).
        reduce_fn: Optional reducer.  If ``None``, return the flat list of
            all findings concatenated.

    Returns:
        Flat list of ``Finding`` instances.
    """
    # 1. Map phase — one coroutine per file
    coros: list[Awaitable[list[Finding]]] = [map_fn(f, ctx) for f in files]

    # 2. Run with bounded concurrency
    per_file_results: list[list[Finding]] = await _run_with_concurrency(
        coros, max_concurrency
    )

    # 3. Reduce phase
    all_findings: list[Finding] = []
    for file_result in per_file_results:
        all_findings.extend(file_result)

    if reduce_fn is not None:
        return reduce_fn(all_findings)
    return all_findings

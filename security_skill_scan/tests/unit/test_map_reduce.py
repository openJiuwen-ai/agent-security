# pylint: disable=all
"""Tests for stages/helpers/map_reduce.py — map-reduce helpers.

Covers:
- Basic ``map_fn`` (now takes ``list[FileChunk]``) called once per batch
- Batching: multiple chunks grouped into batches via ``batch_chunks_by_budget``
- Concurrency limit respected (timing test)
- Exception isolation (one task fails, others continue)
- Custom ``reduce_fn`` called once with full results
- Default ``reduce_fn`` = identity (flat list)
- Signature injection: ``inject_signatures=True`` modifies chunk content for
  truncated text chunks; ``inject_signatures=False`` leaves chunks untouched
- Pinned chunks replicated in every batch
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from unittest.mock import ANY, MagicMock, patch

import pytest

from security_skill_scan.core.types import (
    CompressionStatus,
    FileChunk,
    Finding,
    SkillContext,
    SkillFile,
)
from security_skill_scan.stages.helpers.map_reduce import (
    _run_with_concurrency,
    map_reduce_chunks,
    map_reduce_files,
)

# Import the module itself so we can patch module-level names.
import security_skill_scan.stages.helpers.map_reduce as _mr_module


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def ctx() -> MagicMock:
    """A mock ``SkillContext`` (no real data needed for unit tests)."""
    return MagicMock(spec=SkillContext)


@pytest.fixture
def make_chunk() -> Callable[..., FileChunk]:
    """Factory fixture: create a ``FileChunk`` with minimal required fields."""

    def _make(
        content: str = "some content",
        file_path: str = "test.py",
        *,
        is_code: bool = False,
        is_truncated: bool = False,
        start_line: int = 1,
        end_line: int = 2,
    ) -> FileChunk:
        return FileChunk(
            file_path=file_path,
            start_line=start_line,
            end_line=end_line,
            is_code=is_code,
            content=content,
            is_truncated=is_truncated,
        )

    return _make


@pytest.fixture
def make_file() -> Callable[..., SkillFile]:
    """Factory fixture: create a ``SkillFile`` with minimal fields."""

    def _make(rel_path: str = "test.py", content: str | None = "file content") -> SkillFile:
        return SkillFile(
            relative_path=rel_path,
            absolute_path=MagicMock(),
            extension=".py",
            size_bytes=len(content or ""),
            is_text=True,
            content=content,
        )

    return _make


@pytest.fixture
def finding() -> Finding:
    """A reusable dummy finding."""
    return Finding(
        rule_id="test.rule",
        severity="low",
        confidence=0.5,
        risk_point="test",
        stage="test",
    )


# ---------------------------------------------------------------------------
# Helpers — updated map_fn signatures (now take list[FileChunk])
# ---------------------------------------------------------------------------


async def _noop_map_fn(batch: list[FileChunk], ctx: SkillContext) -> list[Finding]:
    """Returns one finding per chunk in the batch, keyed on chunk start_line."""
    findings: list[Finding] = []
    for chunk in batch:
        findings.append(
            Finding(
                rule_id="test.rule",
                severity="low",
                confidence=0.5,
                file_path=chunk.file_path,
                line_number=chunk.start_line,
                stage="test",
            )
        )
    return findings


async def _file_map_fn(file: SkillFile, ctx: SkillContext) -> list[Finding]:
    """Returns one finding per file."""
    return [
        Finding(
            rule_id="test.rule",
            severity="low",
            confidence=0.5,
            file_path=file.relative_path,
            stage="test",
        )
    ]


async def _slow_map_fn(batch: list[FileChunk], ctx: SkillContext) -> list[Finding]:
    """Sleeps 50ms then returns one finding per chunk in the batch."""
    await asyncio.sleep(0.05)
    findings: list[Finding] = []
    for chunk in batch:
        findings.append(
            Finding(
                rule_id="test.rule",
                severity="low",
                confidence=0.5,
                file_path=chunk.file_path,
                stage="test",
            )
        )
    return findings


async def _failing_map_fn(batch: list[FileChunk], ctx: SkillContext) -> list[Finding]:
    """Raises when any chunk.content contains the word ``fail``."""
    for chunk in batch:
        if "fail" in chunk.content:
            raise RuntimeError(f"Simulated failure on {chunk.file_path}:{chunk.start_line}")
    findings: list[Finding] = []
    for chunk in batch:
        findings.append(
            Finding(
                rule_id="test.rule",
                severity="low",
                confidence=0.5,
                file_path=chunk.file_path,
                line_number=chunk.start_line,
                stage="test",
            )
        )
    return findings


def _dummy_inject(chunk: FileChunk, sig_map: object, max_size_tokens: int = 500) -> FileChunk:
    """Mock for ``apply_signature_injection``: prepend a header to truncated text chunks."""
    if chunk.is_truncated and not chunk.is_code:
        new_content = f"# SIGNATURE: test header\n{chunk.content}"
        return FileChunk(
            file_path=chunk.file_path,
            start_line=chunk.start_line,
            end_line=chunk.end_line,
            is_code=chunk.is_code,
            content=new_content,
            is_truncated=chunk.is_truncated,
        )
    return chunk


# ---------------------------------------------------------------------------
# _run_with_concurrency
# ---------------------------------------------------------------------------


class TestRunWithConcurrency:
    """Tests for the low-level semaphore-bounded gather helper."""

    async def test_all_succeed(self, finding: Finding) -> None:
        async def ok() -> list[Finding]:
            await asyncio.sleep(0.001)
            return [finding]

        results = await _run_with_concurrency([ok(), ok(), ok()], max_concurrency=2)
        assert len(results) == 3
        for r in results:
            assert r == [finding]

    async def test_exception_isolation(self, finding: Finding) -> None:
        async def fail() -> list[Finding]:
            raise ValueError("boom")

        async def ok() -> list[Finding]:
            return [finding]

        results = await _run_with_concurrency([fail(), ok(), fail()], max_concurrency=2)
        assert len(results) == 3
        assert results[0] == []
        assert results[1] == [finding]
        assert results[2] == []

    async def test_max_concurrency_respected(self) -> None:
        n = 6
        max_conc = 2
        sleep_s = 0.05

        async def sleeper() -> list[Finding]:
            await asyncio.sleep(sleep_s)
            return []

        t0 = time.monotonic()
        results = await _run_with_concurrency([sleeper() for _ in range(n)], max_concurrency=max_conc)
        elapsed = time.monotonic() - t0

        expected_min = (n / max_conc) * sleep_s * 0.8
        assert elapsed >= expected_min, (
            f"Expected ≥{expected_min:.3f}s for {n}×{sleep_s}s with concurrency={max_conc}, "
            f"got {elapsed:.3f}s — concurrency may not be bounded"
        )
        assert len(results) == n

    async def test_single_task(self, finding: Finding) -> None:
        async def ok() -> list[Finding]:
            return [finding]

        results = await _run_with_concurrency([ok()], max_concurrency=1)
        assert len(results) == 1
        assert results[0] == [finding]


# ---------------------------------------------------------------------------
# map_reduce_chunks — basic correctness (new map_fn signature)
# ---------------------------------------------------------------------------


class TestMapReduceChunksBasic:
    """Tests that do NOT involve signature injection (``_SIGNATURE_AVAILABLE=False``)."""

    async def test_map_fn_called_once_per_chunk_single_batch(self, ctx: MagicMock, make_chunk: MagicMock) -> None:
        """With single chunk and no pinned, map_fn receives a single-element batch."""
        chunks = [make_chunk(content="a", start_line=1)]

        results = await map_reduce_chunks(chunks, ctx, _noop_map_fn, inject_signatures=False)

        assert len(results) == 1
        assert results[0].line_number == 1

    async def test_map_fn_receives_all_chunks_in_batch(self, ctx: MagicMock, make_chunk: MagicMock) -> None:
        """Multiple chunks are batched — map_fn receives all."""
        chunks = [
            make_chunk(content="a", start_line=1),
            make_chunk(content="b", start_line=2),
            make_chunk(content="c", start_line=3),
        ]
        received_batches: list[list[FileChunk]] = []

        async def capture(batch: list[FileChunk], _ctx: SkillContext) -> list[Finding]:
            received_batches.append(batch)
            return [Finding(rule_id="test", severity="low", confidence=0.5, stage="test")]

        await map_reduce_chunks(chunks, ctx, capture, inject_signatures=False)

        # All 3 chunks should be in a single batch (they're tiny)
        assert len(received_batches) == 1
        assert len(received_batches[0]) == 3

    async def test_default_reduce_is_identity(self, ctx: MagicMock, make_chunk: MagicMock) -> None:
        chunks = [make_chunk(content="a", start_line=1), make_chunk(content="b", start_line=2)]

        results = await map_reduce_chunks(chunks, ctx, _noop_map_fn, inject_signatures=False)

        assert len(results) == 2
        assert all(f.rule_id == "test.rule" for f in results)

    async def test_empty_chunks(self, ctx: MagicMock) -> None:
        results = await map_reduce_chunks([], ctx, _noop_map_fn, inject_signatures=False)
        assert results == []

    async def test_map_fn_receives_original_content_when_inject_false(
        self, ctx: MagicMock, make_chunk: MagicMock
    ) -> None:
        received: list[str] = []

        async def capture(batch: list[FileChunk], _ctx: SkillContext) -> list[Finding]:
            for c in batch:
                received.append(c.content)
            return [Finding(rule_id="test", severity="low", confidence=0.5, stage="test")]

        chunks = [make_chunk(content="hello world", is_truncated=True, is_code=False)]
        await map_reduce_chunks(chunks, ctx, capture, inject_signatures=False)

        assert received == ["hello world"]


# ---------------------------------------------------------------------------
# map_reduce_chunks — concurrency
# ---------------------------------------------------------------------------


class TestMapReduceChunksConcurrency:
    async def test_concurrency_limit_respected(self, ctx: MagicMock, make_chunk: MagicMock) -> None:
        """With 6 chunks batched (1 chunk/batch due to budget), max_concurrency=2, total ≥~150ms."""
        chunks = [make_chunk(content="x" * 150_000 + str(i)) for i in range(6)]

        t0 = time.monotonic()
        results = await map_reduce_chunks(
            chunks, ctx, _slow_map_fn, max_concurrency=2,
            inject_signatures=False, max_chars_per_batch=100_000,
        )
        elapsed = time.monotonic() - t0

        expected_min = 0.12
        assert elapsed >= expected_min, (
            f"Expected ≥{expected_min}s for 6×50ms with concurrency=2, got {elapsed:.3f}s"
        )
        assert elapsed < 0.5, f"Too slow: {elapsed:.3f}s"
        assert len(results) == 6


# ---------------------------------------------------------------------------
# map_reduce_chunks — exception isolation
# ---------------------------------------------------------------------------


class TestMapReduceChunksExceptionIsolation:
    async def test_failing_task_does_not_block_others(self, ctx: MagicMock, make_chunk: MagicMock) -> None:
        """One batch with 'fail' in content raises; other batches still produce findings."""
        chunks = [
            make_chunk(content="ok one", start_line=1),
            make_chunk(content="fail two", start_line=2),
            make_chunk(content="ok three", start_line=3),
        ]

        # Force each chunk into its own batch with a tiny budget
        results = await map_reduce_chunks(
            chunks, ctx, _failing_map_fn,
            inject_signatures=False,
            max_chars_per_batch=5,
        )

        # The failing chunk's batch yields no findings; the other batches succeed
        assert len(results) == 2
        line_numbers = {f.line_number for f in results}
        assert line_numbers == {1, 3}

    async def test_all_fail(self, ctx: MagicMock, make_chunk: MagicMock) -> None:
        chunks = [
            make_chunk(content="fail a", start_line=1),
            make_chunk(content="fail b", start_line=2),
        ]

        results = await map_reduce_chunks(chunks, ctx, _failing_map_fn, inject_signatures=False)
        assert results == []


# ---------------------------------------------------------------------------
# map_reduce_chunks — custom reduce_fn
# ---------------------------------------------------------------------------


class TestMapReduceChunksReduceFn:
    async def test_reduce_fn_called_once_with_all_findings(self, ctx: MagicMock, make_chunk: MagicMock) -> None:
        chunks = [
            make_chunk(content="a", start_line=1),
            make_chunk(content="b", start_line=2),
            make_chunk(content="c", start_line=3),
        ]
        reduce_call_args: list[list[Finding]] = []

        def my_reduce(all_findings: list[Finding]) -> list[Finding]:
            reduce_call_args.append(all_findings)
            return all_findings[:2]

        results = await map_reduce_chunks(chunks, ctx, _noop_map_fn, inject_signatures=False, reduce_fn=my_reduce)

        assert len(reduce_call_args) == 1
        assert len(reduce_call_args[0]) == 3
        assert len(results) == 2

    async def test_reduce_fn_empty_input(self, ctx: MagicMock) -> None:
        reduce_call_args: list[list[Finding]] = []

        def my_reduce(all_findings: list[Finding]) -> list[Finding]:
            reduce_call_args.append(all_findings)
            return all_findings

        results = await map_reduce_chunks([], ctx, _noop_map_fn, inject_signatures=False, reduce_fn=my_reduce)
        assert len(reduce_call_args) == 1
        assert reduce_call_args[0] == []
        assert results == []

    async def test_reduce_fn_can_filter(self, ctx: MagicMock, make_chunk: MagicMock) -> None:
        chunks = [make_chunk(content=str(i), start_line=i) for i in range(1, 6)]

        def filter_even(all_findings: list[Finding]) -> list[Finding]:
            return [f for f in all_findings if f.line_number is not None and f.line_number % 2 == 0]

        results = await map_reduce_chunks(chunks, ctx, _noop_map_fn, inject_signatures=False, reduce_fn=filter_even)
        assert len(results) == 2
        assert {f.line_number for f in results} == {2, 4}


# ---------------------------------------------------------------------------
# map_reduce_chunks — signature injection
# ---------------------------------------------------------------------------


class TestMapReduceChunksSignatureInjection:
    """Tests for the ``inject_signatures`` parameter.

    These tests mock ``_SIGNATURE_AVAILABLE`` to ``True`` and provide a
    fake ``apply_signature_injection`` so we can verify the injection
    logic is triggered (or skipped) correctly.
    """

    async def test_inject_signatures_modifies_truncated_text_chunks(
        self, ctx: MagicMock, make_chunk: MagicMock
    ) -> None:
        chunks = [
            make_chunk(content="original", is_truncated=True, is_code=False),
            make_chunk(content="other", is_truncated=False, is_code=False),
        ]
        received: list[str] = []

        async def capture(batch: list[FileChunk], _ctx: SkillContext) -> list[Finding]:
            for c in batch:
                received.append(c.content)
            return [Finding(rule_id="test", severity="low", confidence=0.5, stage="test")]

        with patch.object(_mr_module, "_SIGNATURE_AVAILABLE", True), \
             patch.object(_mr_module, "build_signature_map", return_value={}), \
             patch.object(_mr_module, "apply_signature_injection", side_effect=_dummy_inject):
            await map_reduce_chunks(chunks, ctx, capture, inject_signatures=True)

        assert received[0].startswith("# SIGNATURE:"), (
            f"Expected header prefix, got: {received[0]!r}"
        )
        assert received[1] == "other"

    async def test_inject_signatures_false_leaves_content_unchanged(
        self, ctx: MagicMock, make_chunk: MagicMock
    ) -> None:
        chunks = [
            make_chunk(content="original", is_truncated=True, is_code=False),
        ]
        received: list[str] = []

        async def capture(batch: list[FileChunk], _ctx: SkillContext) -> list[Finding]:
            for c in batch:
                received.append(c.content)
            return [Finding(rule_id="test", severity="low", confidence=0.5, stage="test")]

        with patch.object(_mr_module, "_SIGNATURE_AVAILABLE", True), \
             patch.object(_mr_module, "build_signature_map", return_value={}), \
             patch.object(_mr_module, "apply_signature_injection", side_effect=_dummy_inject):
            await map_reduce_chunks(chunks, ctx, capture, inject_signatures=False)

        assert received == ["original"]

    async def test_inject_signatures_noop_when_module_unavailable(
        self, ctx: MagicMock, make_chunk: MagicMock
    ) -> None:
        chunks = [
            make_chunk(content="plain", is_truncated=True, is_code=False),
        ]
        received: list[str] = []

        async def capture(batch: list[FileChunk], _ctx: SkillContext) -> list[Finding]:
            for c in batch:
                received.append(c.content)
            return [Finding(rule_id="test", severity="low", confidence=0.5, stage="test")]

        with patch.object(_mr_module, "_SIGNATURE_AVAILABLE", False):
            await map_reduce_chunks(chunks, ctx, capture, inject_signatures=True)

        assert received == ["plain"]

    async def test_code_chunks_not_modified(
        self, ctx: MagicMock, make_chunk: MagicMock
    ) -> None:
        chunks = [
            make_chunk(content="def foo(): pass", is_truncated=True, is_code=True),
        ]
        received: list[str] = []

        async def capture(batch: list[FileChunk], _ctx: SkillContext) -> list[Finding]:
            for c in batch:
                received.append(c.content)
            return [Finding(rule_id="test", severity="low", confidence=0.5, stage="test")]

        with patch.object(_mr_module, "_SIGNATURE_AVAILABLE", True), \
             patch.object(_mr_module, "build_signature_map", return_value={}), \
             patch.object(_mr_module, "apply_signature_injection", side_effect=_dummy_inject):
            await map_reduce_chunks(chunks, ctx, capture, inject_signatures=True)

        assert received == ["def foo(): pass"]


# ---------------------------------------------------------------------------
# map_reduce_chunks — pinned parameter (Strategy D)
# ---------------------------------------------------------------------------


class TestMapReduceChunksPinned:
    """Tests for the ``pinned`` parameter — chunks replicated in every batch."""

    async def test_pinned_in_every_batch(self, ctx: MagicMock, make_chunk: MagicMock) -> None:
        pinned = [make_chunk(content="SKILL.md content", file_path="SKILL.md")]
        chunks = [
            make_chunk(content="x" * 150_000, file_path="a.txt"),
            make_chunk(content="y" * 150_000, file_path="b.txt"),
        ]
        received_batches: list[list[FileChunk]] = []

        async def capture(batch: list[FileChunk], _ctx: SkillContext) -> list[Finding]:
            received_batches.append(batch)
            return [Finding(rule_id="test", severity="low", confidence=0.5, stage="test")]

        await map_reduce_chunks(
            chunks, ctx, capture,
            inject_signatures=False,
            pinned=pinned,
            max_chars_per_batch=160_000,
        )

        # Each batch should contain the pinned chunk
        assert len(received_batches) == 2
        for batch in received_batches:
            assert batch[0].file_path == "SKILL.md"
            assert batch[0].content == "SKILL.md content"

    async def test_pinned_with_single_chunk_no_batching(self, ctx: MagicMock, make_chunk: MagicMock) -> None:
        """When pinned is provided, batching is always used (even with 1 chunk)."""
        pinned = [make_chunk(content="SKILL.md", file_path="SKILL.md")]
        chunks = [make_chunk(content="small", file_path="a.txt")]

        received_batches: list[list[FileChunk]] = []

        async def capture(batch: list[FileChunk], _ctx: SkillContext) -> list[Finding]:
            received_batches.append(batch)
            return [Finding(rule_id="test", severity="low", confidence=0.5, stage="test")]

        await map_reduce_chunks(
            chunks, ctx, capture,
            inject_signatures=False,
            pinned=pinned,
        )

        # Single batch with pinned + chunk
        assert len(received_batches) == 1
        assert len(received_batches[0]) == 2
        assert received_batches[0][0].file_path == "SKILL.md"
        assert received_batches[0][1].file_path == "a.txt"


# ---------------------------------------------------------------------------
# map_reduce_files
# ---------------------------------------------------------------------------


class TestMapReduceFiles:
    async def test_map_fn_called_once_per_file(self, ctx: MagicMock, make_file: MagicMock) -> None:
        files = [make_file(rel_path="a.py"), make_file(rel_path="b.py")]

        results = await map_reduce_files(files, ctx, _file_map_fn)

        assert len(results) == 2
        assert {f.file_path for f in results} == {"a.py", "b.py"}

    async def test_exception_isolation(self, ctx: MagicMock, make_file: MagicMock) -> None:
        async def picky(file: SkillFile, _ctx: SkillContext) -> list[Finding]:
            if "bad" in file.relative_path:
                raise RuntimeError("bad file")
            return [
                Finding(
                    rule_id="file",
                    severity="high",
                    confidence=1.0,
                    file_path=file.relative_path,
                    stage="test",
                )
            ]

        files = [make_file(rel_path="good.py"), make_file(rel_path="bad.py"), make_file(rel_path="also_good.py")]

        results = await map_reduce_files(files, ctx, picky)

        assert len(results) == 2
        assert {f.file_path for f in results} == {"good.py", "also_good.py"}

    async def test_empty_files(self, ctx: MagicMock) -> None:
        results = await map_reduce_files([], ctx, _file_map_fn)
        assert results == []

    async def test_reduce_fn(self, ctx: MagicMock, make_file: MagicMock) -> None:
        files = [make_file(rel_path="a.py"), make_file(rel_path="b.py")]

        def first_only(all_findings: list[Finding]) -> list[Finding]:
            return all_findings[:1]

        results = await map_reduce_files(files, ctx, _file_map_fn, reduce_fn=first_only)
        assert len(results) == 1

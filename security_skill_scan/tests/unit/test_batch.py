"""Tests for stages/helpers/batch.py — batch_chunks_by_budget.

Covers (§12.1):
- No pinned, chunks fit in one batch
- No pinned, chunks split across multiple batches
- With pinned chunks (replicated in every batch)
- Oversized single chunk
- Empty chunks list
- Pinned exceeding the budget
"""

from __future__ import annotations

from pathlib import Path

import pytest

from security_skill_scan.core.types import FileChunk
from security_skill_scan.stages.helpers.batch import (
    batch_chunks_by_budget,
    split_chunk_for_budget,
)


# ═══════════════════════════════════════════════════════════════════════════════
# Fixtures
# ═══════════════════════════════════════════════════════════════════════════════


@pytest.fixture
def make_chunk():
    """Factory: create a FileChunk with a content of known length."""

    def _make(text: str, file_path: str = "f.txt") -> FileChunk:
        return FileChunk(
            file_path=file_path,
            start_line=1,
            end_line=len(text.split("\n")),
            is_code=False,
            content=text,
        )

    return _make


# ═══════════════════════════════════════════════════════════════════════════════
# No pinned
# ═══════════════════════════════════════════════════════════════════════════════


class TestNoPinned:
    @staticmethod
    def test_all_fit_single_batch(make_chunk):
        chunks = [make_chunk("hello"), make_chunk("world")]
        result = batch_chunks_by_budget(chunks, max_chars_per_batch=100)
        assert len(result) == 1
        assert len(result[0]) == 2

    @staticmethod
    def test_split_across_batches(make_chunk):
        chunks = [
            make_chunk("x" * 80),
            make_chunk("y" * 80),
            make_chunk("z" * 80),
        ]
        result = batch_chunks_by_budget(chunks, max_chars_per_batch=100)
        assert len(result) == 3
        for batch in result:
            assert len(batch) == 1

    @staticmethod
    def test_two_in_first_one_in_second(make_chunk):
        chunks = [
            make_chunk("x" * 60),
            make_chunk("y" * 30),  # fits with first: 60+30=90 <= 100
            make_chunk("z" * 80),  # new batch
        ]
        result = batch_chunks_by_budget(chunks, max_chars_per_batch=100)
        assert len(result) == 2
        assert len(result[0]) == 2  # x + y
        assert len(result[1]) == 1  # z alone

    @staticmethod
    def test_empty_chunks(make_chunk):
        result = batch_chunks_by_budget([])
        assert result == []


# ═══════════════════════════════════════════════════════════════════════════════
# With pinned chunks
# ═══════════════════════════════════════════════════════════════════════════════


class TestWithPinned:
    @staticmethod
    def test_pinned_in_every_batch(make_chunk):
        pinned = [make_chunk("SKILL: pinned header", file_path="SKILL.md")]
        chunks = [
            make_chunk("x" * 60),
            make_chunk("y" * 60),
        ]
        result = batch_chunks_by_budget(
            chunks, pinned=pinned, max_chars_per_batch=100
        )
        # Each batch should start with the pinned chunk
        assert len(result) == 2
        for batch in result:
            assert batch[0].file_path == "SKILL.md"
            assert batch[0].content == "SKILL: pinned header"

    @staticmethod
    def test_pinned_fits_with_regular_chunks(make_chunk):
        pinned = [make_chunk("hdr" * 10)]  # 30 chars
        chunks = [
            make_chunk("x" * 60),   # 60+30 = 90 ≤ 100
            make_chunk("y" * 60),   # 60+30 = 90 ≤ 100
        ]
        result = batch_chunks_by_budget(chunks, pinned=pinned, max_chars_per_batch=100)
        assert len(result) == 2
        for batch in result:
            assert len(batch) == 2  # pinned + one regular chunk

    @staticmethod
    def test_pinned_multiple_chunks(make_chunk):
        pinned = [
            make_chunk("SKILL header", file_path="SKILL.md"),
            make_chunk("extra context", file_path="extra.md"),
        ]
        chunks = [
            make_chunk("x" * 80),
            make_chunk("y" * 80),
        ]
        # 2 pinned + 1 regular ≈ 80+14+80 = 174 > 100 → each batch = pinned + 1 chunk
        result = batch_chunks_by_budget(chunks, pinned=pinned, max_chars_per_batch=100)
        assert len(result) == 2
        for batch in result:
            assert len(batch) == 3  # 2 pinned + 1 regular

    @staticmethod
    def test_pinned_alone_exceeds_budget(make_chunk):
        """When pinned chunks alone exceed max_chars_per_batch, each batch
        still gets pinned + one regular chunk (each pinned chunk distributed)."""
        pinned = [make_chunk("x" * 150)]  # 150 chars > 100
        chunks = [make_chunk("a"), make_chunk("b"), make_chunk("c")]
        result = batch_chunks_by_budget(chunks, pinned=pinned, max_chars_per_batch=100)
        # Each batch = pinned + 1 chunk
        assert len(result) == 3
        for batch in result:
            assert len(batch) == 2
            assert batch[0].content == "x" * 150


# ═══════════════════════════════════════════════════════════════════════════════
# Edge cases
# ═══════════════════════════════════════════════════════════════════════════════


class TestEdgeCases:
    @staticmethod
    def test_oversized_single_chunk(make_chunk):
        """A single chunk larger than max_chars_per_batch becomes a
        single-element batch (caller is expected to handle chunking)."""
        chunk = make_chunk("x" * 500_000)
        result = batch_chunks_by_budget([chunk], max_chars_per_batch=100_000)
        assert len(result) == 1
        assert result[0][0] is chunk

    @staticmethod
    def test_oversized_with_pinned(make_chunk):
        pinned = [make_chunk("SKILL.md content", file_path="SKILL.md")]
        chunks = [make_chunk("x" * 500_000)]
        result = batch_chunks_by_budget(chunks, pinned=pinned, max_chars_per_batch=100_000)
        assert len(result) == 1
        assert len(result[0]) == 2
        assert result[0][0].file_path == "SKILL.md"

    @staticmethod
    def test_single_chunk_no_pinned(make_chunk):
        result = batch_chunks_by_budget([make_chunk("hello")], max_chars_per_batch=100)
        assert len(result) == 1
        assert len(result[0]) == 1

    @staticmethod
    def test_default_max_chars(make_chunk):
        """Default max_chars_per_batch=200_000 should be used."""
        chunks = [make_chunk("x" * 150_000), make_chunk("y" * 150_000)]
        result = batch_chunks_by_budget(chunks)
        # Each is under 200k, so two separate batches
        assert len(result) == 2

    @staticmethod
    def test_multiple_pinned_oversized(make_chunk):
        """When pinned chunks together exceed the budget."""
        pinned = [
            make_chunk("x" * 60),
            make_chunk("y" * 60),  # total pinned = 120 > 100
        ]
        chunks = [
            make_chunk("a"), make_chunk("b"),
        ]
        result = batch_chunks_by_budget(chunks, pinned=pinned, max_chars_per_batch=100)
        # pinned exceeds budget → each batch = pinned + 1 chunk
        assert len(result) == 2
        for batch in result:
            assert len(batch) == 3  # 2 pinned + 1 regular

    @staticmethod
    def test_all_chunks_fit_in_one_batch_with_pinned(make_chunk):
        pinned = [make_chunk("hdr")]
        chunks = [make_chunk("a"), make_chunk("b")]
        result = batch_chunks_by_budget(chunks, pinned=pinned, max_chars_per_batch=100)
        assert len(result) == 1
        assert len(result[0]) == 3  # pinned + a + b

    @staticmethod
    def test_very_small_budget(make_chunk):
        """Each chunk goes in its own batch when budget is tiny."""
        chunks = [make_chunk("a"), make_chunk("b"), make_chunk("c")]
        result = batch_chunks_by_budget(chunks, max_chars_per_batch=1)
        assert len(result) == 3
        for batch in result:
            assert len(batch) == 1


class TestNoDataLoss:
    """Verify batch_chunks_by_budget never silently drops a chunk."""

    @staticmethod
    def test_empty_chunks_no_pinned_returns_empty():
        from security_skill_scan.stages.helpers.batch import (
    batch_chunks_by_budget,
    split_chunk_for_budget,
)
        from security_skill_scan.core.types import FileChunk

        result = batch_chunks_by_budget([], pinned=None)
        assert result == []

    @staticmethod
    def test_empty_chunks_with_pinned_returns_pinned_batch():
        """Pinned SKILL.md MUST appear in at least one batch even when no other chunks exist."""
        from security_skill_scan.stages.helpers.batch import (
    batch_chunks_by_budget,
    split_chunk_for_budget,
)
        from security_skill_scan.core.types import FileChunk

        md = FileChunk(
            file_path="SKILL.md", start_line=1, end_line=10, is_code=False,
            content="x" * 1000,
        )
        result = batch_chunks_by_budget([], pinned=[md])
        assert len(result) == 1
        assert result[0] == [md]

    @staticmethod
    def test_oversized_single_chunk_processed_in_own_batch():
        """A single chunk larger than budget must NOT be silently dropped."""
        from security_skill_scan.stages.helpers.batch import (
    batch_chunks_by_budget,
    split_chunk_for_budget,
)
        from security_skill_scan.core.types import FileChunk

        huge = FileChunk(
            file_path="big.py", start_line=1, end_line=5000, is_code=True,
            content="x" * 500_000,
        )
        result = batch_chunks_by_budget([huge], max_chars_per_batch=10_000)
        assert len(result) == 1
        assert result[0] == [huge]

    @staticmethod
    def test_pinned_oversized_each_regular_gets_own_batch():
        from security_skill_scan.stages.helpers.batch import (
    batch_chunks_by_budget,
    split_chunk_for_budget,
)
        from security_skill_scan.core.types import FileChunk

        huge_md = FileChunk(
            file_path="SKILL.md", start_line=1, end_line=5000, is_code=False,
            content="x" * 500_000,
        )
        regular = [
            FileChunk(
                file_path=f"file{i}.py", start_line=1, end_line=10, is_code=True,
                content="y" * 100,
            )
            for i in range(5)
        ]
        result = batch_chunks_by_budget(regular, pinned=[huge_md])
        all_chunks = [c for batch in result for c in batch]
        regular_in_batches = [c for c in all_chunks if c.file_path != "SKILL.md"]
        assert len(regular_in_batches) == 5
        assert all(huge_md in batch for batch in result)

    @staticmethod
    def test_reserve_and_per_chunk_overhead_fit_capacity(make_chunk):
        chunks = [
            make_chunk("x" * 100, file_path=f"f{i}.py") for i in range(10)
        ]
        result = batch_chunks_by_budget(
            chunks,
            max_chars_per_batch=1_000,
            reserve_chars=100,
            per_chunk_overhead=50,
        )
        assert sum(len(batch) for batch in result) == 10
        for batch in result:
            rendered = sum(
                len(chunk.effective_content) + 50 for chunk in batch
            )
            assert rendered <= 900

    @staticmethod
    def test_all_chunks_appear_in_some_batch(tmp_path):
        """Exhaustive: no chunk is dropped across various configs."""
        from security_skill_scan.stages.helpers.batch import (
    batch_chunks_by_budget,
    split_chunk_for_budget,
)
        from security_skill_scan.core.types import FileChunk

        chunks = [
            FileChunk(
                file_path=f"file{i}.py", start_line=1, end_line=10, is_code=True,
                content="x" * (50 * (i + 1)),
            )
            for i in range(20)
        ]
        for budget in [100, 200, 500, 1000, 10000]:
            result = batch_chunks_by_budget(chunks, max_chars_per_batch=budget)
            seen = [c for batch in result for c in batch]
            assert len(seen) == len(chunks), f"lost chunks at budget {budget}"
            assert {c.file_path for c in seen} == {c.file_path for c in chunks}


class TestSplitChunkForBudget:
    """Oversized reader chunks are split, never silently dropped."""

    @staticmethod
    def test_short_chunk_is_returned_unchanged(make_chunk):
        chunk = make_chunk("hello")
        assert split_chunk_for_budget(chunk, 100, header_reserve=0) == [chunk]

    @staticmethod
    def test_long_single_line_is_hard_split_without_data_loss(make_chunk):
        content = "x" * 1000
        chunk = make_chunk(content, file_path="min.js")
        pieces = split_chunk_for_budget(chunk, 120, header_reserve=20)
        assert len(pieces) > 1
        assert "".join(p.content for p in pieces) == content
        assert all(p.start_line == 1 and p.end_line == 1 for p in pieces)
        assert all(len(p.content) <= 100 for p in pieces)

    @staticmethod
    def test_multiline_split_preserves_source_lines(make_chunk):
        content = "aaa\nbbb\nccc\nddd\n"
        chunk = make_chunk(content, file_path="a.py")
        pieces = split_chunk_for_budget(chunk, 10, header_reserve=0)
        assert "".join(p.content for p in pieces) == content
        assert pieces[0].start_line == 1
        assert [p.start_line for p in pieces] == sorted(
            p.start_line for p in pieces
        )
        assert pieces[-1].end_line == 4

    @staticmethod
    def test_empty_content_is_not_lost(make_chunk):
        chunk = make_chunk("", file_path="empty.py")
        pieces = split_chunk_for_budget(chunk, 10, header_reserve=0)
        assert len(pieces) == 1
        assert pieces[0].content == ""

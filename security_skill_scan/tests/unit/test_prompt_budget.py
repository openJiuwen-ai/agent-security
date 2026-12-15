"""Tests for the shared prompt rendering and budget helpers."""

from __future__ import annotations

import random
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from security_skill_scan.core.types import FileChunk
from security_skill_scan.stages.helpers.dedup import dedup_findings
from security_skill_scan.stages.helpers.prompt_batches import (
    prompt_over_budget_finding,
    run_prompt_batches,
)
from security_skill_scan.stages.helpers.prompt_budget import (
    DEFAULT_MAX_PROMPT_CHARS,
    PromptBudget,
    PromptStatus,
    fit_parts_to_budget,
    render_prompt,
    rendered_prompt_length,
    resolve_prompt_budget,
)


class TestRenderPrompt:
    @staticmethod
    def test_replaces_every_occurrence() -> None:
        assert render_prompt(
            "a<<<FILES>>>b<<<FILES>>>",
            {"<<<FILES>>>": "X"},
        ) == "aXbX"

    @staticmethod
    def test_unknown_placeholder_is_preserved() -> None:
        assert render_prompt(
            "<<<KNOWN>>><<<UNKNOWN>>>",
            {"<<<KNOWN>>>": "yes"},
        ) == "yes<<<UNKNOWN>>>"

    @staticmethod
    def test_inserted_value_is_not_re_expanded() -> None:
        assert render_prompt(
            "<<<OUTER>>>",
            {"<<<OUTER>>>": "<<<INNER>>>", "<<<INNER>>>": "secret"},
        ) == "<<<INNER>>>"

    @staticmethod
    def test_empty_value_removes_placeholder() -> None:
        assert render_prompt("a<<<FILES>>>b", {"<<<FILES>>>": ""}) == "ab"

    @staticmethod
    def test_rendered_prompt_length_counts_both_parts() -> None:
        assert rendered_prompt_length("sys", "user") == 7


class TestResolvePromptBudget:
    @staticmethod
    def test_uses_default_when_unset() -> None:
        assert resolve_prompt_budget(None) == DEFAULT_MAX_PROMPT_CHARS

    @staticmethod
    def test_rejects_values_below_the_minimum() -> None:
        with pytest.raises(ValueError, match="20000"):
            resolve_prompt_budget(1_000)


class TestFitPartsToBudget:
    @staticmethod
    def test_keeps_all_parts_when_they_fit() -> None:
        rendered, omitted = fit_parts_to_budget(
            [("a", "aaa"), ("b", "bbb")], 100
        )
        assert rendered == "aaa\n\nbbb"
        assert omitted == []

    @staticmethod
    def test_drops_later_part_and_names_it() -> None:
        rendered, omitted = fit_parts_to_budget(
            [("a", "aa"), ("b", "b" * 1_000)], 520
        )
        assert omitted == ["b"]
        assert "aa" in rendered
        assert "b" in rendered

    @staticmethod
    def test_kept_first_part_is_not_marked_partial() -> None:
        rendered, omitted = fit_parts_to_budget(
            [("a.py", "a" * 600), ("b.py", "b" * 600)], 1_000
        )
        assert omitted == ["b.py"]
        assert "a.py (partial)" not in omitted
        assert "a" * 600 in rendered
        assert "[CONTENT TRUNCATED]" in rendered




class TestFitPartsFuzz:
    @staticmethod
    def test_deterministic_budget_fuzz_never_exceeds_budget() -> None:
        rng = random.Random(0xF17)
        for _ in range(50):
            parts = [
                (f"p{i}.py", "x" * rng.randint(0, 2_000))
                for i in range(rng.randint(1, 4))
            ]
            budget = rng.randint(1, 2_000)
            rendered, _omitted = fit_parts_to_budget(parts, budget)
            assert len(rendered) <= budget


class TestPromptBudget:
    @staticmethod
    def test_length_counts_repeated_placeholders_exactly() -> None:
        budget = PromptBudget("sys", "a<<<FILES>>>b<<<FILES>>>", 100)
        assert budget.length({"<<<FILES>>>": "XY"}) == len("sysaXYbXY")

    @staticmethod
    def test_fits_is_inclusive_at_the_boundary() -> None:
        budget = PromptBudget("sys", "<<<FILES>>>", 5)
        assert budget.fits({"<<<FILES>>>": "XY"}) is True

    @staticmethod
    def test_remaining_applies_reserve_and_floor() -> None:
        budget = PromptBudget("sys", "<<<FILES>>>", 100)
        assert budget.remaining({"<<<FILES>>>": ""}, reserve=10) == 87
        assert budget.remaining({"<<<FILES>>>": ""}, reserve=10, minimum=50) == 87
        assert budget.remaining({"<<<FILES>>>": ""}, minimum=200) == 200

    @staticmethod
    def test_fit_parts_uses_the_remaining_budget() -> None:
        budget = PromptBudget("sys", "<<<FILES>>>", 1_000)
        rendered, omitted = budget.fit_parts(
            [("a", "a" * 1_000), ("b", "b" * 10)],
            {"<<<FILES>>>": ""},
        )
        assert omitted == ["a"]
        assert "b" * 10 in rendered
        assert "[CONTENT TRUNCATED]" in rendered
        assert budget.length({"<<<FILES>>>": rendered}) <= 1_000



class TestRunPromptBatchesBudgetExhaustion:
    @staticmethod
    @pytest.mark.asyncio
    async def test_fixed_prompt_exhausting_budget_returns_one_gap() -> None:
        ctx = SimpleNamespace(warnings=[])
        scan_batch = AsyncMock(return_value=[])
        budget = PromptBudget("x" * 100, "<<<FILES>>>", 50)

        findings = await run_prompt_batches(
            stage_name="llm_test",
            ctx=ctx,  # type: ignore[arg-type]
            chunks=[FileChunk("a.py", 1, 1, True, "a")],
            budget=budget,
            values={"<<<FILES>>>": ""},
            split_values={"<<<FILES>>>": ""},
            scan_batch=scan_batch,
            scan_kwargs={},
            max_concurrency=1,
            log_prefix="llm_test",
            truncate_marker="[TRUNCATED]",
        )

        scan_batch.assert_not_awaited()
        assert len(findings) == 1
        assert findings[0].rule_id == "coverage_gap.llm_test.prompt_over_budget"
        assert len(ctx.warnings) == 1
        assert "cannot shard" in ctx.warnings[0]

    @staticmethod
    @pytest.mark.asyncio
    async def test_medium_budget_shards_instead_of_dropping() -> None:
        ctx = SimpleNamespace(warnings=[])
        scan_batch = AsyncMock(return_value=[])
        budget = PromptBudget("s" * 100, "<<<FILES>>>", 700)

        findings = await run_prompt_batches(
            stage_name="llm_test",
            ctx=ctx,  # type: ignore[arg-type]
            chunks=[FileChunk("a.py", 1, 1, True, "x" * 20)],
            budget=budget,
            values={"<<<FILES>>>": "x" * 20},
            split_values={"<<<FILES>>>": ""},
            scan_batch=scan_batch,
            scan_kwargs={},
            max_concurrency=1,
            log_prefix="llm_test",
            truncate_marker="[TRUNCATED]",
        )

        scan_batch.assert_awaited()
        assert findings == []
        assert ctx.warnings == []

    @staticmethod
    @pytest.mark.asyncio
    async def test_small_body_budget_does_not_degenerate_to_one_char_chunks() -> None:
        ctx = SimpleNamespace(warnings=[])
        scan_batch = AsyncMock(return_value=[])
        budget = PromptBudget("s" * 100, "<<<FILES>>>", 450)

        findings = await run_prompt_batches(
            stage_name="llm_test",
            ctx=ctx,  # type: ignore[arg-type]
            chunks=[FileChunk("a.py", 1, 1, True, "x" * 100)],
            budget=budget,
            values={"<<<FILES>>>": "x" * 100},
            split_values={"<<<FILES>>>": ""},
            scan_batch=scan_batch,
            scan_kwargs={},
            max_concurrency=1,
            log_prefix="llm_test",
            truncate_marker="[TRUNCATED]",
        )

        assert findings == []
        assert ctx.warnings == []
        assert scan_batch.await_count < 10


class TestPromptPlan:
    @staticmethod
    def test_plan_reports_fit_without_trimming() -> None:
        plan = PromptBudget("sys", "<<<FILES>>>", 20).plan(
            {"<<<FILES>>>": "code"}
        )
        assert plan.status is PromptStatus.FITS
        assert plan.user == "code"
        assert plan.omitted == ()

    @staticmethod
    def test_plan_trims_parts_and_reports_omissions() -> None:
        plan = PromptBudget("sys", "<<<FILES>>>", 1_000).plan(
            parts=[("a", "a" * 1_000), ("b", "b" * 10)],
        )
        assert plan.status is PromptStatus.TRIMMED
        assert plan.omitted == ("a",)
        assert "b" * 10 in plan.user
        assert "[CONTENT TRUNCATED]" in plan.user
        assert plan.total <= 1_000

    @staticmethod
    def test_plan_reserves_marker_room_once() -> None:
        budget = PromptBudget("", "<<<SKILL>>>\n<<<FILES>>>", 1_650)
        plan = budget.plan(
            {"<<<SKILL>>>": "s" * 1_000},
            parts=[("a.py", "a" * 500), ("b.py", "b" * 200)],
        )
        assert plan.status is PromptStatus.TRIMMED
        assert plan.omitted == ("b.py",)
        assert "a" * 500 in plan.user
        assert "b" * 200 not in plan.user
        assert plan.total <= 1_650

    @staticmethod
    def test_plan_counts_repeated_block_placeholder() -> None:
        budget = PromptBudget("sys", "A<<<FILES>>>B<<<FILES>>>", 100)
        plan = budget.plan(parts=[("a.py", "x" * 10)])

        assert plan.status is PromptStatus.FITS
        assert plan.user == "A" + "x" * 10 + "B" + "x" * 10
        assert plan.total == len(budget.system) + len(plan.user)

    @staticmethod
    def test_plan_skips_when_fixed_prompt_already_exceeds() -> None:
        plan = PromptBudget("x" * 100, "template", 50).plan()
        assert plan.status is PromptStatus.SKIPPED
        assert plan.user == ""

    @staticmethod
    def test_plan_skips_when_all_parts_are_omitted() -> None:
        plan = PromptBudget("x" * 100, "<<<FILES>>>", 200).plan(
            parts=[("a", "a" * 100), ("b", "b" * 100)],
        )
        assert plan.status is PromptStatus.SKIPPED
        assert plan.user == ""
        assert plan.omitted

    @staticmethod
    def test_fit_text_truncates_only_when_needed() -> None:
        budget = PromptBudget("sys", "<<<TEXT>>>", 20)
        fit = budget.fit_text("abcdef", {"<<<TEXT>>>": ""}, reserve=0)
        assert fit.text == "abcdef"
        assert fit.truncated is False
        fit = budget.fit_text("a" * 100, {"<<<TEXT>>>": ""}, reserve=0)
        assert fit.text == "a" * 17
        assert fit.truncated is True


def test_prompt_over_budget_findings_without_referrals_stay_distinct() -> None:
    first = prompt_over_budget_finding(
        "llm_discovery",
        [FileChunk("a.py", 1, 1, True, "a")],
        100,
        50,
    )
    second = prompt_over_budget_finding(
        "llm_discovery",
        [FileChunk("b.py", 1, 1, True, "b")],
        100,
        50,
    )

    assert first.refers_to != second.refers_to
    assert len(dedup_findings([first, second])) == 2

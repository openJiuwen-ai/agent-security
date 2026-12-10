"""Tests for the shared prompt rendering and budget helpers."""

from __future__ import annotations

from security_skill_scan.stages.helpers.prompt import (
    PromptBudget,
    PromptStatus,
    fit_parts_to_budget,
    render_prompt,
    rendered_prompt_length,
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
        assert omitted == ["a (partial)", "b"]
        assert "[CONTENT TRUNCATED]" in rendered
        assert budget.length({"<<<FILES>>>": rendered}) <= 1_000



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
        assert plan.omitted == ("a (partial)", "b")
        assert "[CONTENT TRUNCATED]" in plan.user
        assert plan.total <= 1_000

    @staticmethod
    def test_plan_skips_when_fixed_prompt_already_exceeds() -> None:
        plan = PromptBudget("x" * 100, "template", 50).plan()
        assert plan.status is PromptStatus.SKIPPED
        assert plan.user == ""

    @staticmethod
    def test_fit_text_truncates_only_when_needed() -> None:
        budget = PromptBudget("sys", "<<<TEXT>>>", 20)
        fit = budget.fit_text("abcdef", {"<<<TEXT>>>": ""}, reserve=0)
        assert fit.text == "abcdef"
        assert fit.truncated is False
        fit = budget.fit_text("a" * 100, {"<<<TEXT>>>": ""}, reserve=0)
        assert fit.text == "a" * 17
        assert fit.truncated is True

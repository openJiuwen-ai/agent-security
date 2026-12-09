"""Tests for the shared prompt rendering and budget helpers."""

from __future__ import annotations

from security_skill_scan.stages.helpers.prompt import (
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

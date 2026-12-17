"""Canonical category vocabulary used by every scanner stage."""

from __future__ import annotations

import pytest
import yaml
from security_skill_scan.core.categories import (
    CANONICAL_CATEGORIES,
    CATEGORY_OTHER,
    STATIC_RULE_CATEGORIES,
    category_for_rule,
    normalize_category,
)
from security_skill_scan.paths import CONFIG_DIR


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("shell-injection", "shell-injection"),
        ("  Credential_Access ", "credential-access"),
        ("opaque-delivery", CATEGORY_OTHER),
        ("C", CATEGORY_OTHER),
        ("", CATEGORY_OTHER),
        (None, CATEGORY_OTHER),
        (3, CATEGORY_OTHER),
    ],
)
def test_normalize_category(value: object, expected: str) -> None:
    assert normalize_category(value) == expected


def test_normalize_never_returns_a_value_outside_the_vocabulary() -> None:
    assert normalize_category("made-up") in CANONICAL_CATEGORIES


def test_bundled_static_rules_are_fully_mapped() -> None:
    for name, key in (
        ("regex.yaml", "category"),
        ("semgrep.yaml", "metadata"),
        ("ast_grep.yaml", "metadata"),
    ):
        data = yaml.safe_load((CONFIG_DIR / "stages" / name).read_text())
        for rule in data["rules"]:
            rule_id = rule["id"]
            assert rule_id in STATIC_RULE_CATEGORIES, f"{name}: {rule_id} unmapped"
            if key == "metadata":
                declared = (rule.get("metadata") or {}).get("category")
            else:
                declared = rule.get("category")
            assert declared in CANONICAL_CATEGORIES, f"{name}: {rule_id}={declared!r}"
            assert category_for_rule(rule_id, declared) == declared


def test_rule_mapping_beats_a_legacy_letter() -> None:
    assert category_for_rule("regex-invisible-control-chars", "F") == "obfuscation"
    assert category_for_rule("file_integrity.unknown_extension") == "coverage-gap"
    assert category_for_rule("file_integrity.file_size_exceeded") == "coverage-gap"


def test_custom_rule_falls_back_to_declared_value() -> None:
    assert category_for_rule("custom-rule", "data-flow") == "data-flow"
    assert category_for_rule("custom-rule", "Z") == CATEGORY_OTHER


def test_all_mapping_values_are_canonical() -> None:
    assert set(STATIC_RULE_CATEGORIES.values()) <= CANONICAL_CATEGORIES

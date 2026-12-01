# pylint: disable=all
"""Two bundled defaults: the skill flow and the package flow.

A package declares itself in ``README.md``, which never enters a model's
context, so the markdown-injection rules and the text-discovery prompt have no
target there.  The package flow therefore omits ``regex_txt``,
``llm_discovery_text`` and ``llm_validate`` outright — the difference lives in
the DAG rather than in branches inside the stage code.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from security_skill_scan.core.errors import FlowValidationError
from security_skill_scan.core.flow import FlowConfig, FlowLoader, FlowStageEntry
from security_skill_scan.core.orchestrator import (
    DEFAULT_FLOW_PATH,
    PACKAGE_FLOW_PATH,
    _create_default_registry,
)
from security_skill_scan.core.stages import StageType

TEXT_SIDE = ("regex_txt", "llm_discovery_text", "llm_validate")


def _loader(default_path: Path) -> FlowLoader:
    return FlowLoader(default_path, _create_default_registry())


def _sync(name: str) -> FlowStageEntry:
    return FlowStageEntry(name=name, type=StageType.SYNC, depends_on=[], params={})


class TestPackageDefaultFlow:
    def test_loads_with_ten_stages(self) -> None:
        config = _loader(PACKAGE_FLOW_PATH).load(user_flow_path=None)
        assert len(config.stages) == 10

    @pytest.mark.parametrize("name", TEXT_SIDE)
    def test_text_side_present(self, name: str) -> None:
        names = set(_loader(PACKAGE_FLOW_PATH).default_names)
        assert name in names

    @pytest.mark.parametrize(
        "name",
        [
            "regex_code",
            "regex_txt",
            "semgrep",
            "llm_discovery_code",
            "llm_discovery_text",
            "llm_tp4",
            "file_integrity",
            "code_validate",
            "llm_validate",
            "summary",
        ],
    )
    def test_security_coverage_retained(self, name: str) -> None:
        """Code-side scanning and the declaration checks must survive."""
        assert name in set(_loader(PACKAGE_FLOW_PATH).default_names)

    def test_summary_reaches_the_direct_verdict_stages(self) -> None:
        config = _loader(PACKAGE_FLOW_PATH).load(user_flow_path=None)
        summary = next(s for s in config.stages if s.name == "summary")
        assert set(summary.depends_on) == {
            "code_validate",
            "llm_validate",
            "file_integrity",
        }

    def test_declares_no_parent(self) -> None:
        assert _loader(PACKAGE_FLOW_PATH).load(user_flow_path=None).extends is None

    def test_sits_alongside_the_skill_default(self) -> None:
        assert DEFAULT_FLOW_PATH.parent == PACKAGE_FLOW_PATH.parent
        assert DEFAULT_FLOW_PATH != PACKAGE_FLOW_PATH


class TestSkillDefaultFlowUnchanged:
    def test_still_has_ten_stages(self) -> None:
        config = _loader(DEFAULT_FLOW_PATH).load(user_flow_path=None)
        assert len(config.stages) == 10

    @pytest.mark.parametrize("name", TEXT_SIDE)
    def test_text_side_present(self, name: str) -> None:
        assert name in set(_loader(DEFAULT_FLOW_PATH).default_names)

    def test_names_match_the_canonical_constant(self) -> None:
        loader = _loader(DEFAULT_FLOW_PATH)
        assert set(loader.default_names) == set(FlowLoader.DEFAULT_NAMES)


class TestRule1IsPerDefault:
    """Rule 1 stays strict — it just measures against the loader's own base."""

    def test_package_flow_may_omit_the_text_side(self) -> None:
        """The whole point: those three are not required of a package flow."""
        loader = _loader(PACKAGE_FLOW_PATH)
        config = FlowConfig(
            extends=None, stages=[_sync(n) for n in loader.default_names]
        )
        loader._validate(config)  # does not raise

    def test_package_flow_may_not_drop_a_package_stage(self) -> None:
        loader = _loader(PACKAGE_FLOW_PATH)
        stages = [_sync(n) for n in loader.default_names if n != "semgrep"]
        with pytest.raises(FlowValidationError, match="semgrep"):
            loader._validate(FlowConfig(extends=None, stages=stages))

    def test_skill_flow_still_may_not_drop_regex_txt(self) -> None:
        loader = _loader(DEFAULT_FLOW_PATH)
        stages = [_sync(n) for n in loader.default_names if n != "regex_txt"]
        with pytest.raises(FlowValidationError, match="regex_txt"):
            loader._validate(FlowConfig(extends=None, stages=stages))

    def test_error_names_the_actual_base_default(self) -> None:
        loader = _loader(PACKAGE_FLOW_PATH)
        stages = [_sync(n) for n in loader.default_names if n != "summary"]
        with pytest.raises(FlowValidationError) as exc:
            loader._validate(FlowConfig(extends=None, stages=stages))
        assert "package_flow.yaml" in str(exc.value)


class TestRule2IsPerDefault:
    def test_params_on_a_package_default_stage_are_still_refused(self) -> None:
        loader = _loader(PACKAGE_FLOW_PATH)
        entry = FlowStageEntry(
            name="semgrep", type=StageType.SYNC, depends_on=[], params={"backend": "ast_grep"}
        )
        config = FlowConfig(extends="default", stages=[_sync(n) for n in loader.default_names])
        config.stages[config.stages.index(_sync("semgrep"))] = entry
        with pytest.raises(FlowValidationError, match="Cannot override params"):
            loader._validate(config)


class TestStageCodeHasNoTargetKindBranch:
    """The difference is declarative; the stage classes stay kind-agnostic."""

    @pytest.mark.parametrize(
        "relative",
        [
            "stages/regex_stage.py",
            "stages/llm_discovery_stage.py",
        ],
    )
    def test_text_stages_do_not_branch_on_target_kind(self, relative: str) -> None:
        """Only the orchestrator decides the kind; a stage never does."""
        source = (
            Path(__file__).resolve().parents[2] / "src" / relative
        ).read_text(encoding="utf-8")
        assert "TARGET_KIND" not in source
        assert "classify" not in source


class TestTp4ReachesTheSummary:
    """llm_tp4's findings must arrive at the sink, or its bucket stays empty.

    The package flow has no llm_validate to carry them, so summary depends on
    llm_tp4 directly.  Without that, the tp4 bucket in summary_package.yaml
    would never receive anything.
    """

    def test_summary_depends_on_llm_validate(self) -> None:
        config = FlowLoader(
            PACKAGE_FLOW_PATH, _create_default_registry()
        ).load(user_flow_path=None)
        summary = next(s for s in config.stages if s.name == "summary")
        assert "llm_tp4" not in (summary.depends_on or [])
        assert "llm_validate" in (summary.depends_on or [])

    def test_llm_tp4_has_a_consumer(self) -> None:
        config = FlowLoader(
            PACKAGE_FLOW_PATH, _create_default_registry()
        ).load(user_flow_path=None)
        consumers = [
            s.name for s in config.stages if "llm_tp4" in (s.depends_on or [])
        ]
        assert consumers, "llm_tp4's findings reach nothing"

    def test_the_skill_flow_keeps_tp4_inside_llm_validate(self) -> None:
        """The skill flow must not double count: llm_tp4 goes via llm_validate."""
        config = FlowLoader(
            DEFAULT_FLOW_PATH, _create_default_registry()
        ).load(user_flow_path=None)
        summary = next(s for s in config.stages if s.name == "summary")
        assert "llm_tp4" not in (summary.depends_on or [])
        llm_validate = next(s for s in config.stages if s.name == "llm_validate")
        assert "llm_tp4" in (llm_validate.depends_on or [])

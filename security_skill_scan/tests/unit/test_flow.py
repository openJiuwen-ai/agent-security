"""Unit tests for core/flow.py — FlowLoader, FlowConfig, FlowStageEntry.

Covers:
- Default flow loading
- Custom / user flow loading + merge
- All validation rules (§5.3) with positive and negative cases
- Topological sort (Kahn) — linear, parallel, complex DAG, cycle
- resolved_stages flattening
- empty (None) user flow path
- StageType enum values
- Framework/stage decoupling: arbitrary topology (validate→validate,
  detector→sink, skipping validators, ...) is the flow author's free
  choice; the framework only enforces "at least one sink".
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from security_skill_scan.core.errors import CycleError, FlowValidationError, StageNotFoundError
from security_skill_scan.core.flow import FlowConfig, FlowLoader, FlowStageEntry
from security_skill_scan.core.stages import StageRegistry, StageType

# ═════════════════════════════════════════════════════════════════════════════
#  Test helpers
# ═════════════════════════════════════════════════════════════════════════════

DEFAULT_NAMES: tuple[str, ...] = (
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
)
"""Canonical order of default stage names."""

ASYNC_NAMES: frozenset[str] = frozenset(
    {"code_validate", "llm_tp4", "llm_validate", "llm_discovery_code", "llm_discovery_text"}
)
"""Stages that should be registered as AsyncStage."""

DEFAULT_FLOW_YAML = """\
schema_version: 1
extends: null
stages:
  - name: regex_code
    type: sync
  - name: regex_txt
    type: sync
  - name: semgrep
    type: sync
    params: { backend: auto }
  - name: llm_discovery_code
    type: async
  - name: llm_discovery_text
    type: async
  - name: llm_tp4
    type: async
  - name: file_integrity
    type: sync
  - name: code_validate
    type: async
    depends_on: [regex_code, semgrep, llm_discovery_code]
  - name: llm_validate
    type: async
    depends_on: [llm_tp4, regex_txt, llm_discovery_text]
  - name: summary
    type: sync
    depends_on: [code_validate, llm_validate, file_integrity]
"""


# ── Stub stage factories ──────────────────────────────────────────────────


def _sync_stub_cls(name: str):
    """Return a class that structurally conforms to SyncStage."""
    cls = type(
        name,
        (),
        {
            "name": name,
            "run": lambda self, ctx, upstream, **params: [],
        },
    )
    return cls


def _async_stub_cls(name: str):
    """Return a class that structurally conforms to AsyncStage."""

    async def _run(self, ctx, upstream, **params):
        return []

    cls = type(name, (), {"name": name, "run": _run})
    return cls


# ── Registry helper ───────────────────────────────────────────────────────


def make_registry(extra_names: list[str] | None = None) -> StageRegistry:
    """Create a StageRegistry with default (and optional extra) stage names.

    Each stub class uses the correct protocol (Sync vs Async).
    """
    registry = StageRegistry()
    names = list(DEFAULT_NAMES) + (extra_names or [])
    for name in names:
        cls = _async_stub_cls(name) if name in ASYNC_NAMES else _sync_stub_cls(name)
        registry.register(cls)
    return registry


# ── Flow YAML writers ─────────────────────────────────────────────────────


def write_default_yaml(tmp_path: Path) -> Path:
    """Write the canonical default_flow.yaml to *tmp_path*."""
    path = tmp_path / "default_flow.yaml"
    path.write_text(DEFAULT_FLOW_YAML)
    return path


def write_flow_yaml(
    tmp_path: Path,
    stages: list[dict],
    extends: str | None = "default",
    filename: str = "user_flow.yaml",
) -> Path:
    """Write an arbitrary flow YAML and return its path."""
    data = {"schema_version": 1, "extends": extends, "stages": stages}
    path = tmp_path / filename
    path.write_text(yaml.dump(data))
    return path


def default_stage_dicts() -> list[dict]:
    """Return the default flow stages as a list of dicts (for user flow overrides)."""
    return [
        {"name": "regex_code", "type": "sync"},
        {"name": "regex_txt", "type": "sync"},
        {"name": "semgrep", "type": "sync"},
        {"name": "llm_discovery_code", "type": "async"},
        {"name": "llm_discovery_text", "type": "async"},
        {"name": "llm_tp4", "type": "async"},
        {"name": "file_integrity", "type": "sync"},
        {"name": "code_validate", "type": "async", "depends_on": ["regex_code", "semgrep", "llm_discovery_code"]},
        {"name": "llm_validate", "type": "async", "depends_on": ["llm_tp4", "regex_txt", "llm_discovery_text"]},
        {"name": "summary", "type": "sync", "depends_on": ["code_validate", "llm_validate", "file_integrity"]},
    ]


def default_entries() -> list[FlowStageEntry]:
    """Return the default stages as FlowStageEntry objects."""
    return [
        FlowStageEntry(name="regex_code", type=StageType.SYNC),
        FlowStageEntry(name="regex_txt", type=StageType.SYNC),
        FlowStageEntry(name="semgrep", type=StageType.SYNC),
        FlowStageEntry(name="llm_discovery_code", type=StageType.ASYNC),
        FlowStageEntry(name="llm_discovery_text", type=StageType.ASYNC),
        FlowStageEntry(name="llm_tp4", type=StageType.ASYNC),
        FlowStageEntry(name="file_integrity", type=StageType.SYNC),
        FlowStageEntry(
            name="code_validate",
            type=StageType.ASYNC,
            depends_on=["regex_code", "semgrep", "llm_discovery_code"],
        ),
        FlowStageEntry(
            name="llm_validate",
            type=StageType.ASYNC,
            depends_on=["llm_tp4", "regex_txt", "llm_discovery_text"],
        ),
        FlowStageEntry(
            name="summary",
            type=StageType.SYNC,
            depends_on=["code_validate", "llm_validate", "file_integrity"],
        ),
    ]


# ── Loader fixture ────────────────────────────────────────────────────────


@pytest.fixture
def loader(tmp_path: Path) -> FlowLoader:
    """Create a FlowLoader backed by a temp default_flow.yaml."""
    default_path = write_default_yaml(tmp_path)
    registry = make_registry()
    return FlowLoader(default_path, registry)


# ═════════════════════════════════════════════════════════════════════════════
#  FlowStageEntry & FlowConfig basics
# ═════════════════════════════════════════════════════════════════════════════


class TestFlowStageEntry:
    @staticmethod
    def test_create():
        entry = FlowStageEntry(name="regex_code", type=StageType.SYNC)
        assert entry.name == "regex_code"
        assert entry.type == StageType.SYNC
        assert entry.depends_on == []
        assert entry.params == {}

    @staticmethod
    def test_create_with_depends():
        entry = FlowStageEntry(
            name="code_validate",
            type=StageType.ASYNC,
            depends_on=["regex_code", "semgrep"],
            params={"threshold": 0.5},
        )
        assert entry.depends_on == ["regex_code", "semgrep"]
        assert entry.params == {"threshold": 0.5}


class TestFlowConfig:
    @staticmethod
    def test_empty():
        cfg = FlowConfig(extends=None)
        assert cfg.extends is None
        assert cfg.stages == []
        assert cfg.levels == []
        assert cfg.resolved_stages == []

    @staticmethod
    def test_with_stages():
        s1 = FlowStageEntry(name="a", type=StageType.SYNC)
        s2 = FlowStageEntry(name="b", type=StageType.ASYNC, depends_on=["a"])
        cfg = FlowConfig(extends=None, stages=[s1, s2])
        assert len(cfg.stages) == 2


# ═════════════════════════════════════════════════════════════════════════════
#  Default flow loading
# ═════════════════════════════════════════════════════════════════════════════


class TestDefaultFlowLoading:
    @staticmethod
    def test_loads_all_ten_stages(loader: FlowLoader):
        config = loader.load(user_flow_path=None)
        assert len(config.stages) == 10
        names = [s.name for s in config.stages]
        assert names == [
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
        ]

    @staticmethod
    def test_extends_is_none(loader: FlowLoader):
        config = loader.load(user_flow_path=None)
        assert config.extends is None

    @staticmethod
    def test_topological_levels_default(loader: FlowLoader):
        """Default DAG produces 3 levels.

          Level 0: all 7 source stages (regex_code, regex_txt, semgrep,
                   llm_discovery_code, llm_discovery_text, llm_tp4,
                   file_integrity)
          Level 1: code_validate (← regex_code, semgrep, llm_discovery_code),
                   llm_validate (← llm_tp4, regex_txt, llm_discovery_text)
          Level 2: summary (← code_validate, llm_validate, file_integrity)
        """
        config = loader.load(user_flow_path=None)
        assert len(config.levels) == 3

        # Level 0: sources with no deps (all 7)
        level0_names = {s.name for s in config.levels[0]}
        assert level0_names == {
            "regex_code",
            "regex_txt",
            "semgrep",
            "llm_discovery_code",
            "llm_discovery_text",
            "llm_tp4",
            "file_integrity",
        }

        # Level 1: code_validate and llm_validate
        level1_names = {s.name for s in config.levels[1]}
        assert level1_names == {"code_validate", "llm_validate"}

        # Level 2: summary (sink, needs both validators)
        level2_names = {s.name for s in config.levels[2]}
        assert level2_names == {"summary"}

    @staticmethod
    def test_resolved_stages_flattened(loader: FlowLoader):
        config = loader.load(user_flow_path=None)
        # resolved_stages == all 10 in topological order
        assert len(config.resolved_stages) == 10
        # Every name appears exactly once in order
        seen = [s.name for s in config.resolved_stages]
        assert len(seen) == len(set(seen))  # no duplicates

    @staticmethod
    def test_default_flow_stage_types(loader: FlowLoader):
        config = loader.load(user_flow_path=None)
        by_name = {s.name: s for s in config.stages}
        assert by_name["regex_code"].type == StageType.SYNC
        assert by_name["semgrep"].type == StageType.SYNC
        assert by_name["llm_discovery_code"].type == StageType.ASYNC
        assert by_name["llm_discovery_text"].type == StageType.ASYNC
        assert by_name["code_validate"].type == StageType.ASYNC
        assert by_name["llm_tp4"].type == StageType.ASYNC
        assert by_name["llm_validate"].type == StageType.ASYNC
        assert by_name["summary"].type == StageType.SYNC


# ═════════════════════════════════════════════════════════════════════════════
#  User flow loading & merge
# ═════════════════════════════════════════════════════════════════════════════


class TestUserFlowMerge:
    @staticmethod
    def test_merge_custom_stage(loader: FlowLoader, tmp_path: Path):
        """User adds a custom stage that is a terminal (depends on level-2)."""
        stages = default_stage_dicts()
        # Custom stage depends on llm_validate (runs before summary)
        stages.append(
            {"name": "my_custom", "type": "sync", "depends_on": ["llm_validate"]}
        )
        user_path = write_flow_yaml(tmp_path, stages)
        registry = make_registry(extra_names=["my_custom"])
        loader.registry = registry
        config = loader.load(user_flow_path=user_path)
        names = [s.name for s in config.stages]
        assert "my_custom" in names
        # my_custom is after defaults (appended during merge)
        assert names.index("my_custom") > names.index("summary")

    @staticmethod
    def test_merge_redeclare_default_no_params(loader: FlowLoader, tmp_path: Path):
        """User re-declares a default stage without params — allowed."""
        stages = default_stage_dicts()
        stages[0] = {"name": "regex_code", "type": "sync"}  # same as default
        user_path = write_flow_yaml(tmp_path, stages)
        config = loader.load(user_flow_path=user_path)
        assert len([s for s in config.stages if s.name == "regex_code"]) == 1

    @staticmethod
    def test_merge_empty_user_flow(loader: FlowLoader, tmp_path: Path):
        """User provides a flow with no extra stages (just default re-declaration)."""
        stages = default_stage_dicts()
        user_path = write_flow_yaml(tmp_path, stages)
        config = loader.load(user_flow_path=user_path)
        assert len(config.stages) == 10

    @staticmethod
    def test_load_none_uses_default(loader: FlowLoader):
        """Calling load(None) returns a copy of the default config."""
        config1 = loader.load(user_flow_path=None)
        config2 = loader.load(user_flow_path=None)
        # Each call returns an independent copy
        assert config1 is not config2
        assert len(config1.stages) == 10
        assert len(config2.stages) == 10

    @staticmethod
    def test_merge_does_not_mutate_default(loader: FlowLoader, tmp_path: Path):
        """Calling load() with a user path leaves default_config unchanged."""
        original_default_stages = len(loader.default_config.stages)
        assert original_default_stages == 10
        stages = default_stage_dicts()
        # Custom stage that runs after llm_validate (not after summary — avoids cycles)
        stages.append({"name": "extra", "type": "sync", "depends_on": ["llm_validate"]})
        user_path = write_flow_yaml(tmp_path, stages)
        registry = make_registry(extra_names=["extra"])
        loader.registry = registry
        loader.load(user_flow_path=user_path)
        assert len(loader.default_config.stages) == original_default_stages


# ═════════════════════════════════════════════════════════════════════════════
#  Validation rules (6 rules, §5.3)
# ═════════════════════════════════════════════════════════════════════════════


class TestValidationRule1AllDefaultsPresent:
    """Rule 1: All DEFAULT_NAMES must be present in the config."""

    @staticmethod
    def test_positive(loader: FlowLoader):
        """Default config passes Rule 1."""
        config = loader.load(user_flow_path=None)
        assert len(config.stages) == 10

    @staticmethod
    def test_missing_one_default(loader: FlowLoader):
        """A config missing a default stage raises FlowValidationError."""
        stages = default_entries()
        stages = [s for s in stages if s.name != "regex_code"]
        config = FlowConfig(extends=None, stages=stages)
        with pytest.raises(FlowValidationError, match="Default stages missing"):
            getattr(loader, "_validate")(config)

    @staticmethod
    def test_missing_several_defaults(loader: FlowLoader):
        """Omitting multiple defaults raises FlowValidationError."""
        stages = default_entries()
        stages = [s for s in stages if s.name not in ("regex_code", "regex_txt", "semgrep", "summary")]
        config = FlowConfig(extends=None, stages=stages)
        with pytest.raises(FlowValidationError) as exc:
            getattr(loader, "_validate")(config)
        assert "regex_code" in str(exc.value)
        assert "semgrep" in str(exc.value)
        assert "summary" in str(exc.value)


class TestValidationRule2NoParamsOnDefault:
    """Rule 2: User cannot override params on default stages."""

    @staticmethod
    def test_positive_empty_params(loader: FlowLoader):
        """Default stages pass Rule 2 (semgrep carries ``backend`` param)."""
        config = loader.load(user_flow_path=None)
        semgrep = next(s for s in config.stages if s.name == "semgrep")
        assert semgrep.params == {"backend": "auto"}
        # All other default stages should have no params
        others = [s for s in config.stages if s.name != "semgrep"]
        assert all(s.params == {} for s in others)

    @staticmethod
    def test_positive_user_redeclare_no_params(loader: FlowLoader, tmp_path: Path):
        """User re-declares a default stage with empty params — OK."""
        stages = default_stage_dicts()
        stages[0] = {"name": "regex_code", "type": "sync", "params": {}}
        user_path = write_flow_yaml(tmp_path, stages)
        config = loader.load(user_flow_path=user_path)
        assert len(config.stages) == 10

    @staticmethod
    def test_params_on_default_stage(loader: FlowLoader):
        """User setting params on a default stage raises FlowValidationError."""
        stages = default_entries()
        for s in stages:
            if s.name == "regex_code":
                s.params = {"foo": "bar"}
        config = FlowConfig(extends="default", stages=stages)
        with pytest.raises(FlowValidationError, match="Cannot override params"):
            getattr(loader, "_validate")(config)

    @staticmethod
    def test_params_on_another_default(loader: FlowLoader):
        """User params on any default stage are rejected."""
        stages = default_entries()
        for s in stages:
            if s.name == "code_validate":
                s.params = {"threshold": 0.9}
        config = FlowConfig(extends="default", stages=stages)
        with pytest.raises(FlowValidationError, match="Cannot override params"):
            getattr(loader, "_validate")(config)

    @staticmethod
    def test_user_flow_params_on_a_default_stage_are_rejected(
        loader: FlowLoader, tmp_path: Path
    ):
        """The merge path refuses them too, not just the validator."""
        stages = default_stage_dicts()
        stages[0] = {"name": "regex_code", "type": "sync", "params": {"foo": "bar"}}
        user_path = write_flow_yaml(tmp_path, stages)
        with pytest.raises(FlowValidationError, match="Cannot override params"):
            loader.load(user_flow_path=user_path)


    @staticmethod
    def test_a_flow_identical_to_the_default_is_not_an_override(
        loader: FlowLoader, tmp_path: Path
    ):
        """Passing the bundled flow as the user flow is a copy, not a change."""
        user_path = write_flow_yaml(tmp_path, default_stage_dicts())
        config = loader.load(user_flow_path=user_path)
        semgrep = next(s for s in config.stages if s.name == "semgrep")
        assert semgrep.params == {"backend": "auto"}


class TestDefaultParamsSurviveTheMerge:
    """Params the bundled default ships are inherited, not overridden.

    The bundled flows carry the TP4 prompt name on their ``llm_tp4`` stage.
    A user flow extends that flow; it must not have to re-declare the
    prompt, and it must not be able to change it either.
    """

    @staticmethod
    def _loader_with_prompt_param(tmp_path: Path) -> FlowLoader:
        default_path = tmp_path / "default_flow.yaml"
        default_path.write_text(
            DEFAULT_FLOW_YAML.replace(
                "  - name: llm_tp4\n    type: async\n",
                "  - name: llm_tp4\n    type: async\n    params: { prompt: tp4.txt }\n",
            )
        )
        return FlowLoader(default_path, make_registry())

    def test_inherited_by_a_user_flow(
        self, tmp_path: Path
    ):
        loader = self._loader_with_prompt_param(tmp_path)
        user_path = write_flow_yaml(
            tmp_path, [{"name": "custom", "type": "sync"}]
        )
        registry = make_registry(extra_names=["custom"])
        loader.registry = registry

        config = loader.load(user_flow_path=user_path)

        tp4 = next(s for s in config.stages if s.name == "llm_tp4")
        assert tp4.params == {"prompt": "tp4.txt"}

    def test_a_user_flow_may_not_change_it(self, tmp_path: Path):
        loader = self._loader_with_prompt_param(tmp_path)
        user_path = write_flow_yaml(
            tmp_path,
            [{"name": "llm_tp4", "type": "async", "params": {"prompt": "other.txt"}}],
        )

        with pytest.raises(FlowValidationError, match="Cannot override params"):
            loader.load(user_flow_path=user_path)


class TestValidationRule3DependsOnExists:
    """Rule 3: All depends_on entries must reference existing stage names."""

    @staticmethod
    def test_positive(loader: FlowLoader):
        """Default config passes Rule 3."""
        config = loader.load(user_flow_path=None)
        assert config is not None

    @staticmethod
    def test_nonexistent_dependency(loader: FlowLoader, tmp_path: Path):
        """depends_on pointing to a stage not in the flow raises error."""
        stages = default_stage_dicts()
        stages.append(
            {"name": "custom", "type": "sync", "depends_on": ["nobody_home"]}
        )
        user_path = write_flow_yaml(tmp_path, stages)
        registry = make_registry(extra_names=["custom"])
        loader.registry = registry
        with pytest.raises(FlowValidationError, match="depends_on"):
            loader.load(user_flow_path=user_path)

    @staticmethod
    def test_self_dependency(loader: FlowLoader, tmp_path: Path):
        """A stage depends_on itself — should be caught."""
        stages = default_stage_dicts()
        stages.append(
            {"name": "custom", "type": "sync", "depends_on": ["custom"]}
        )
        user_path = write_flow_yaml(tmp_path, stages)
        registry = make_registry(extra_names=["custom"])
        loader.registry = registry
        with pytest.raises(FlowValidationError, match="depends_on"):
            loader.load(user_flow_path=user_path)


class TestValidationRule4StageRegistered:
    """Rule 4: All stage names must be registered in StageRegistry."""

    @staticmethod
    def test_positive(loader: FlowLoader):
        """Default config passes Rule 4."""
        config = loader.load(user_flow_path=None)
        assert config is not None

    @staticmethod
    def test_unregistered_default(tmp_path: Path):
        """A default stage name that isn't in the registry raises StageNotFoundError."""
        default_path = write_default_yaml(tmp_path)
        empty_registry = StageRegistry()
        loader = FlowLoader(default_path, empty_registry)
        with pytest.raises(StageNotFoundError, match="is not registered"):
            loader.load(user_flow_path=None)

    @staticmethod
    def test_unregistered_custom(loader: FlowLoader, tmp_path: Path):
        """A custom stage not in the registry raises StageNotFoundError."""
        stages = default_stage_dicts()
        stages.append({"name": "not_registered", "type": "sync"})
        user_path = write_flow_yaml(tmp_path, stages)
        with pytest.raises(StageNotFoundError, match="not_registered"):
            loader.load(user_flow_path=user_path)


class TestValidationRule5AtLeastOneSink:
    """Rule 5: The DAG must have at least one sink (a stage no other stage depends on).

    The framework is fully decoupled from specific stage names — it does not
    require ``summary``, ``code_validate`` or ``llm_validate`` to exist.  The
    only structural shape it enforces is that the DAG has a sink.  Arbitrary
    topology (validate→validate, detector→sink, skipping validators, ...)
    is the flow author's free choice.
    """

    @staticmethod
    def test_positive_default(loader: FlowLoader):
        """Default config passes Rule 5 (summary is a sink)."""
        config = loader.load(user_flow_path=None)
        assert config is not None

    @staticmethod
    def test_summary_can_depend_on_any_subset(loader: FlowLoader, tmp_path: Path):
        """summary may depend on any subset of stages — no validator mandate."""
        stages = default_stage_dicts()
        for s in stages:
            if s["name"] == "summary":
                s["depends_on"] = ["llm_validate"]  # only one dep — still a sink
        user_path = write_flow_yaml(tmp_path, stages)
        config = loader.load(user_flow_path=user_path)
        assert config is not None

    @staticmethod
    def test_summary_empty_depends_is_sink(loader: FlowLoader, tmp_path: Path):
        """A summary with empty depends_on is itself a valid sink."""
        stages = default_stage_dicts()
        for s in stages:
            if s["name"] == "summary":
                s["depends_on"] = []
        user_path = write_flow_yaml(tmp_path, stages)
        config = loader.load(user_flow_path=user_path)
        assert config is not None

    @staticmethod
    def test_no_sink_raises(loader: FlowLoader, tmp_path: Path):
        """A DAG where every stage is consumed by another has no sink → error."""
        stages = default_stage_dicts()
        # Make every stage consumed: add a post_summary that consumes summary,
        # then summary depends on post_summary → cycle would be caught by
        # CycleError. Instead, keep summary with a dep that makes it consumed,
        # and add a custom stage that is also consumed.
        # Simplest: add a custom stage consumed by summary, and nothing else
        # is a sink.
        stages.append({"name": "post_summary", "type": "sync", "depends_on": ["summary"]})
        for s in stages:
            if s["name"] == "summary":
                s["depends_on"] = ["code_validate", "llm_validate", "file_integrity", "post_summary"]
        user_path = write_flow_yaml(tmp_path, stages)
        registry = make_registry(extra_names=["post_summary"])
        loader.registry = registry
        # This forms a cycle (summary→post_summary→summary), so either
        # FlowValidationError or CycleError is acceptable.
        with pytest.raises((FlowValidationError, CycleError)):
            loader.load(user_flow_path=user_path)

    @staticmethod
    def test_validate_chain_validate_to_validate(loader: FlowLoader, tmp_path: Path):
        """validate→validate topology is allowed: a custom validator can depend
        on another validator rather than detectors directly.
        """
        stages = default_stage_dicts()
        stages.append(
            {"name": "second_validator", "type": "async", "depends_on": ["code_validate"]}
        )
        # summary consumes second_validator (making second_validator non-sink,
        # summary the sink). code_validate now feeds a validator, not summary.
        for s in stages:
            if s["name"] == "summary":
                s["depends_on"] = ["llm_validate", "second_validator", "file_integrity"]
        user_path = write_flow_yaml(tmp_path, stages)
        registry = make_registry(extra_names=["second_validator"])
        loader.registry = registry
        config = loader.load(user_flow_path=user_path)
        names = [s.name for s in config.stages]
        assert "second_validator" in names
        assert "code_validate" in names

    @staticmethod
    def test_detector_directly_into_sink(loader: FlowLoader, tmp_path: Path):
        """A detector can feed the sink directly, skipping validators."""
        stages = default_stage_dicts()
        for s in stages:
            if s["name"] == "summary":
                # summary depends on a detector directly, no validators
                s["depends_on"] = ["regex_code", "llm_discovery_text"]
        user_path = write_flow_yaml(tmp_path, stages)
        config = loader.load(user_flow_path=user_path)
        summary = next(s for s in config.stages if s.name == "summary")
        assert set(summary.depends_on) == {"regex_code", "llm_discovery_text"}

    @staticmethod
    def test_custom_terminal_sink_allowed(loader: FlowLoader, tmp_path: Path):
        """A custom stage with no downstream consumers is a valid sink —
        no requirement to list it in any other stage's depends_on.
        """
        stages = default_stage_dicts()
        stages.append({"name": "orphan", "type": "sync", "depends_on": ["regex_code"]})
        # orphan is a sink (nothing consumes it). Default summary is also a sink.
        # Two sinks is fine.
        user_path = write_flow_yaml(tmp_path, stages)
        registry = make_registry(extra_names=["orphan"])
        loader.registry = registry
        config = loader.load(user_flow_path=user_path)
        assert "orphan" in [s.name for s in config.resolved_stages]


# ═════════════════════════════════════════════════════════════════════════════
#  Topological sort (Kahn's algorithm)
# ═════════════════════════════════════════════════════════════════════════════


class TestTopologicalSort:
    @staticmethod
    def test_linear_chain():
        """A -> B -> C produces 3 levels."""
        stages = [
            FlowStageEntry(name="a", type=StageType.SYNC),
            FlowStageEntry(name="b", type=StageType.SYNC, depends_on=["a"]),
            FlowStageEntry(name="c", type=StageType.SYNC, depends_on=["b"]),
        ]
        loader = _bare_loader()
        levels = getattr(loader, "_topological_levels")(stages)
        assert len(levels) == 3
        assert [s.name for s in levels[0]] == ["a"]
        assert [s.name for s in levels[1]] == ["b"]
        assert [s.name for s in levels[2]] == ["c"]

    @staticmethod
    def test_two_parallel_then_merge():
        """A, B -> C produces 2 levels with parallel sources."""
        stages = [
            FlowStageEntry(name="a", type=StageType.SYNC),
            FlowStageEntry(name="b", type=StageType.SYNC),
            FlowStageEntry(name="c", type=StageType.SYNC, depends_on=["a", "b"]),
        ]
        loader = _bare_loader()
        levels = getattr(loader, "_topological_levels")(stages)
        assert len(levels) == 2
        assert {s.name for s in levels[0]} == {"a", "b"}
        assert [s.name for s in levels[1]] == ["c"]

    @staticmethod
    def test_complex_dag():
        """            ┌────┐
            a ──┬──► c ──► e
                │
            b ──┴──► d ──┘
        """
        stages = [
            FlowStageEntry(name="a", type=StageType.SYNC),
            FlowStageEntry(name="b", type=StageType.SYNC),
            FlowStageEntry(name="c", type=StageType.SYNC, depends_on=["a"]),
            FlowStageEntry(name="d", type=StageType.SYNC, depends_on=["b"]),
            FlowStageEntry(name="e", type=StageType.SYNC, depends_on=["c", "d"]),
        ]
        loader = _bare_loader()
        levels = getattr(loader, "_topological_levels")(stages)
        assert len(levels) == 3
        assert {s.name for s in levels[0]} == {"a", "b"}
        assert {s.name for s in levels[1]} == {"c", "d"}
        assert [s.name for s in levels[2]] == ["e"]

    @staticmethod
    def test_default_flow_three_levels(loader: FlowLoader):
        """Default flow has exactly 3 topological levels.

        llm_discovery_code, llm_discovery_text and llm_tp4 are source stages;
        code_validate depends on llm_discovery_code, llm_validate depends on
        llm_tp4, summary depends on both validators.
        """
        config = loader.load(user_flow_path=None)
        assert len(config.levels) == 3

    @staticmethod
    def test_single_stage():
        """Single stage with no deps produces 1 level."""
        stages = [FlowStageEntry(name="only", type=StageType.SYNC)]
        loader = _bare_loader()
        levels = getattr(loader, "_topological_levels")(stages)
        assert len(levels) == 1
        assert [s.name for s in levels[0]] == ["only"]

    @staticmethod
    def test_no_deps_all_parallel():
        """All stages with no deps go in level 0."""
        stages = [
            FlowStageEntry(name="a", type=StageType.SYNC),
            FlowStageEntry(name="b", type=StageType.SYNC),
            FlowStageEntry(name="c", type=StageType.SYNC),
        ]
        loader = _bare_loader()
        levels = getattr(loader, "_topological_levels")(stages)
        assert len(levels) == 1
        assert {s.name for s in levels[0]} == {"a", "b", "c"}

    @staticmethod
    def test_cycle_detected():
        """A -> B -> A raises CycleError."""
        stages = [
            FlowStageEntry(name="a", type=StageType.SYNC, depends_on=["b"]),
            FlowStageEntry(name="b", type=StageType.SYNC, depends_on=["a"]),
        ]
        loader = _bare_loader()
        with pytest.raises(CycleError, match="Cycle detected"):
            getattr(loader, "_topological_levels")(stages)

    @staticmethod
    def test_self_loop_detected():
        """A -> A raises CycleError."""
        stages = [
            FlowStageEntry(name="a", type=StageType.SYNC, depends_on=["a"]),
        ]
        loader = _bare_loader()
        with pytest.raises(CycleError, match="Cycle detected"):
            getattr(loader, "_topological_levels")(stages)

    @staticmethod
    def test_longer_cycle():
        """A -> B -> C -> A raises CycleError."""
        stages = [
            FlowStageEntry(name="a", type=StageType.SYNC, depends_on=["c"]),
            FlowStageEntry(name="b", type=StageType.SYNC, depends_on=["a"]),
            FlowStageEntry(name="c", type=StageType.SYNC, depends_on=["b"]),
        ]
        loader = _bare_loader()
        with pytest.raises(CycleError, match="Cycle detected"):
            getattr(loader, "_topological_levels")(stages)

    @staticmethod
    def test_resolved_stages_matches_all(loader: FlowLoader):
        """resolved_stages contains every stage exactly once."""
        config = loader.load(user_flow_path=None)
        resolved_names = [s.name for s in config.resolved_stages]
        assert len(resolved_names) == len(set(resolved_names)) == 10
        # Must include all default names
        for name in DEFAULT_NAMES:
            assert name in resolved_names

    # ── Multi-level merge with topological sort ────────────────────────────

    @staticmethod
    def test_merge_with_custom_changes_topology(loader: FlowLoader, tmp_path: Path):
        """Adding a custom source stage shifts summary to a new level."""
        stages = default_stage_dicts()
        # A custom source stage (no deps)
        stages.append({"name": "extra", "type": "sync"})
        stages[-2]["depends_on"] = ["code_validate", "llm_validate", "extra"]
        user_path = write_flow_yaml(tmp_path, stages)
        registry = make_registry(extra_names=["extra"])
        loader.registry = registry
        config = loader.load(user_flow_path=user_path)
        # 3 levels originally + extra as source in level 0 → still 3 levels
        # (extra is source, summary depends on extra → summary still last)
        assert len(config.levels) == 3
        # extra should be in level 0 (source)
        assert "extra" in {s.name for s in config.levels[0]}
        # summary still in last level
        assert "summary" in {s.name for s in config.levels[-1]}


# ═════════════════════════════════════════════════════════════════════════════
#  Integration-style tests
# ═════════════════════════════════════════════════════════════════════════════


class TestIntegration:
    @staticmethod
    def test_default_flow_yaml_in_repo():
        """Load the actual default_flow.yaml from the project tree."""
        project_root = Path(__file__).resolve().parent.parent.parent
        default_path = (
            project_root
            / "src"
            / "configs"
            / "flow"
            / "default_flow.yaml"
        )
        assert default_path.is_file(), f"Not found: {default_path}"
        registry = make_registry()
        loader = FlowLoader(default_path, registry)
        config = loader.load(user_flow_path=None)
        assert len(config.stages) == 10
        # 3, not 4: llm_tp4 is a level-0 *source*, so code_validate and
        # llm_validate share level 1. Recompute from default_flow.yaml's
        # depends_on graph if that DAG is edited.
        assert len(config.levels) == 3

    @staticmethod
    def test_loader_rejects_invalid_yaml(tmp_path: Path):
        """Invalid YAML is wrapped as a flow validation error."""
        bad_path = tmp_path / "bad.yaml"
        bad_path.write_text("{{invalid_yaml: [}")
        registry = make_registry()
        default_path = write_default_yaml(tmp_path)
        loader = FlowLoader(default_path, registry)
        with pytest.raises(FlowValidationError, match="Malformed flow file"):
            getattr(loader, "_load_yaml")(bad_path)

    @staticmethod
    def test_loader_missing_file(tmp_path: Path):
        """FileNotFoundError when default flow doesn't exist."""
        missing = tmp_path / "does_not_exist.yaml"
        registry = make_registry()
        with pytest.raises(FileNotFoundError):
            FlowLoader(missing, registry)


# ═════════════════════════════════════════════════════════════════════════════
#  Internal helpers
# ═════════════════════════════════════════════════════════════════════════════


def _bare_loader() -> FlowLoader:
    """Minimal loader for topological-sort tests (doesn't need files)."""
    dummy = Path("/nonexistent/default_flow.yaml")
    registry = make_registry()
    # Create without triggering __init__ file read
    loader = getattr(object, "__new__")(FlowLoader)
    loader.default_path = dummy
    loader.registry = registry
    loader.default_config = None  # type:ignore[assignment]
    return loader


class TestValidationRule6PromptBudget:
    """Rule 6: configured prompt budgets below 20k fail at flow load time."""

    @staticmethod
    def _load_with_budget(tmp_path: Path, budget: object):
        stages = default_stage_dicts()
        stages.append(
            {
                "name": "budget_stage",
                "type": "sync",
                "params": {"max_chars_per_batch": budget},
            }
        )
        user_path = write_flow_yaml(tmp_path, stages)
        loader = FlowLoader(
            write_default_yaml(tmp_path),
            make_registry(extra_names=["budget_stage"]),
        )
        return loader.load(user_flow_path=user_path)

    @staticmethod
    def test_rejects_budget_below_minimum(tmp_path: Path):
        with pytest.raises(FlowValidationError, match="minimum is 20000"):
            TestValidationRule6PromptBudget._load_with_budget(tmp_path, 19_999)

    @staticmethod
    def test_accepts_exact_minimum(tmp_path: Path):
        config = TestValidationRule6PromptBudget._load_with_budget(tmp_path, 20_000)
        assert config is not None

    @staticmethod
    def test_rejects_non_integer_budget(tmp_path: Path):
        with pytest.raises(FlowValidationError, match="expected an integer"):
            TestValidationRule6PromptBudget._load_with_budget(
                tmp_path, "not-a-number"
            )

    @staticmethod
    def test_rejects_bool_budget(tmp_path: Path):
        with pytest.raises(
            FlowValidationError, match="sets max_chars_per_batch to a bool"
        ):
            TestValidationRule6PromptBudget._load_with_budget(tmp_path, True)


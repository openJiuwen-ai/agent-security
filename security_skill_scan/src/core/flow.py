"""Flow configuration loader and DAG validator.

Spec §5 — Flow Config + "只增不减" enforcement:

- :class:`FlowStageEntry`: A single stage node in the DAG.
- :class:`FlowConfig`: The complete DAG definition with topological levels.
- :class:`FlowLoader`: Loads, validates, and merges ``default_flow.yaml`` with
  optional ``user_flow.yaml``.

The framework is fully decoupled from specific stage names: it only knows that
the DAG has one or more **sink** stages (stages that no other stage depends
on). Sinks are scheduled normally as the last topological level and receive
their ``depends_on`` upstream just like any other stage. How the findings are
consumed is entirely the stage's own concern.

Validation rules:
  1. All default stages must be present.
  2. User cannot override ``params`` on default stages.
  3. All ``depends_on`` entries must reference existing stage names.
  4. All stage names must be registered in :class:`StageRegistry`.
  5. The DAG must have at least one sink (a stage that no other stage
     depends on). This is the only structural shape the framework enforces;
     the rest of the topology (validate→validate, detector→sink, skipping
     validators, ...) is the flow author's free choice.
  6. A configured ``max_chars_per_batch`` must be at least
     :data:`security_skill_scan.stages.helpers.prompt_budget.MIN_PROMPT_CHARS`.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import yaml

from security_skill_scan.core.errors import CycleError, FlowValidationError, StageNotFoundError
from security_skill_scan.core.stages import StageRegistry, StageType
from security_skill_scan.stages.helpers.prompt_budget import MIN_PROMPT_CHARS

# ─── Data models ──────────────────────────────────────────────────────────────


@dataclass
class FlowStageEntry:
    """A single stage declaration in a flow YAML file.

    Maps 1:1 to a ``stages[]`` entry in ``default_flow.yaml`` or
    ``user_flow.yaml``.
    """

    name: str
    """Stage name — must match ``cls.name`` on the registered class."""

    type: StageType
    """``sync`` or ``async`` — must match the registered class's protocol."""

    depends_on: list[str] = field(default_factory=list)
    """Names of stages that must complete before this one starts."""

    params: dict[str, Any] = field(default_factory=dict)
    """Arbitrary keyword parameters passed to ``stage.run(**params)``."""


@dataclass
class FlowConfig:
    """A fully resolved flow configuration with topological ordering.

    Produced by :meth:`FlowLoader.load` after validation and topological sort.
    ``levels`` and ``resolved_stages`` are populated by the loader.
    """

    extends: str | None
    """``None`` for the default flow; ``"default"`` for user-defined flows."""

    stages: list[FlowStageEntry] = field(default_factory=list)
    """All stage entries (merged default + user for user flows)."""

    levels: list[list[FlowStageEntry]] = field(default_factory=list)
    """Topologically sorted levels: stages in the same level run in parallel."""

    resolved_stages: list[FlowStageEntry] = field(default_factory=list)
    """Flattened ``levels`` — all stages in a single topological order."""

    user_declared: frozenset[str] | None = None
    """Names of the stages the *user* flow declared.

    ``None`` means "unknown" — a hand-built config, not the product of a
    merge — and Rule 2 is then applied to every default stage.  A merged
    config carries the real set, so Rule 2 fires on the user's own
    declarations and not on the params the bundled default ships.
    """


# ─── FlowLoader ───────────────────────────────────────────────────────────────


class FlowLoader:
    """Load, validate, and (optionally) merge flow configuration YAML files.

    Usage::

        loader = FlowLoader(Path("src/configs/flow/default_flow.yaml"), registry)
        config = loader.load(user_flow_path=None)            # default only
        config = loader.load(user_flow_path=Path("user.yaml"))  # merge
    """

    #: Stages of the canonical skill default.  Rule 1/2 use :attr:`default_names`
    #: instead, which is derived from the loader's own default file.
    DEFAULT_NAMES: tuple[str, ...] = (
        "regex_code",
        "regex_txt",
        "semgrep",
        "llm_discovery_code",
        "llm_discovery_text",
        "file_integrity",
        "code_validate",
        "llm_tp4",
        "llm_validate",
        "summary",
    )

    def __init__(self, default_path: Path, registry: StageRegistry) -> None:
        self.default_path = default_path
        self.registry = registry
        self.default_config = self._load_default()
        #: Stages this loader's base default declares.  Rule 1 and Rule 2 are
        #: evaluated against it, so each default defines its own required
        #: surface — a user flow may extend, never drop.
        self.default_names: tuple[str, ...] = tuple(
            s.name for s in self.default_config.stages
        )

    # ─── Public API ─────────────────────────────────────────────────────────

    def load(self, user_flow_path: Path | None) -> FlowConfig:
        """Load, validate, and topologically sort a flow configuration.

        Args:
            user_flow_path: Path to a ``user_flow.yaml``, or ``None`` to use
                only the default flow.

        Returns:
            A validated :class:`FlowConfig` with ``levels`` and
            ``resolved_stages`` populated.

        Raises:
            FlowValidationError: If any of the 6 validation rules fail.
            StageNotFoundError: If a stage name is not registered.
            CycleError: If the DAG contains a cycle.
        """
        if user_flow_path is None:
            config = copy.deepcopy(self.default_config)
        else:
            config = self._merge_user(user_flow_path)
        self._validate(config)
        config.levels = self._topological_levels(config.stages)
        config.resolved_stages = [s for level in config.levels for s in level]
        return config

    # ─── YAML loading ───────────────────────────────────────────────────────

    def _load_default(self) -> FlowConfig:
        """Read and parse the default flow YAML file."""
        return self._load_yaml(self.default_path)

    def _load_user(self, user_path: Path) -> FlowConfig:
        """Read and parse a user flow YAML file (without merging)."""
        return self._load_yaml(user_path)

    @staticmethod
    def _load_yaml(path: Path) -> FlowConfig:
        """Parse a flow YAML file into a :class:`FlowConfig`.

        Args:
            path: Path to the YAML file.

        Returns:
            A :class:`FlowConfig` with ``stages`` populated but **without**
            topological levels (call :meth:`load` to produce the full result).
        """
        with open(path, encoding="utf-8") as f:
            try:
                data = yaml.safe_load(f)
                raw_stages = (data.get("stages") or []) if data else []
                stages: list[FlowStageEntry] = []
                for s in raw_stages:
                    stage_type = StageType(s["type"])
                    stages.append(
                        FlowStageEntry(
                            name=s["name"],
                            type=stage_type,
                            # ``depends_on:``/``params:`` may be present but
                            # empty in YAML (``null``); treat that as "not
                            # given" instead of iterating ``None`` later.
                            depends_on=s.get("depends_on") or [],
                            params=s.get("params") or {},
                        )
                    )
                extends: str | None = data.get("extends") if data else None
            except (
                AttributeError,
                KeyError,
                TypeError,
                ValueError,
                yaml.YAMLError,
            ) as exc:
                raise FlowValidationError(
                    f"Malformed flow file '{path}': {exc.__class__.__name__}: {exc}. "
                    f"Fix: every stages[] entry needs a valid 'name' and 'type' "
                    f"('sync' or 'async'), and the document must be a mapping."
                ) from exc

        return FlowConfig(extends=extends, stages=stages)

    # ─── Merge logic ────────────────────────────────────────────────────────

    def _merge_user(self, user_path: Path) -> FlowConfig:
        """Merge a user flow on top of the default flow.

        Default stages are kept in their original position.  If the user
        re-declares a default-stage entry **and** the entry carries no
        ``params``, it replaces the original (allowing the user to override
        ``depends_on`` / ``type``).  Custom user stages are appended at the
        end.

        The params the bundled default ships on its own stages (e.g. the
        TP4 prompt name) are inherited, not overridden — Rule 2 restricts
        what the *user* declares.

        Args:
            user_path: Path to the user flow YAML.

        Returns:
            A merged :class:`FlowConfig` (not yet validated or sorted).

        Raises:
            FlowValidationError: If the user flow sets params on a stage
                the default already declares (Rule 2).
        """
        user_cfg = self._load_yaml(user_path)
        default_by_name = {s.name: s for s in self.default_config.stages}
        merged: list[FlowStageEntry] = list(self.default_config.stages)

        for entry in user_cfg.stages:
            if entry.name in default_by_name:
                # Re-declaration of a default stage.  Params that match the
                # default exactly are a copy, not an override (this is what
                # ``loader.load(default_path)`` produces).
                if entry.params and entry.params != default_by_name[entry.name].params:
                    raise FlowValidationError(
                        f"Cannot override params on default stage '{entry.name}': "
                        f"{entry.params}. "
                        f"Fix: remove the params line, or use a custom stage name."
                    )
                idx = next(i for i, s in enumerate(merged) if s.name == entry.name)
                merged[idx] = replace(
                    merged[idx], type=entry.type, depends_on=entry.depends_on
                )
            else:
                merged.append(entry)

        return FlowConfig(
            extends="default",
            stages=merged,
            user_declared=frozenset(e.name for e in user_cfg.stages),
        )

    # ─── Validation (6 rules) ──────────────────────────────────────────────

    def _validate(self, config: FlowConfig) -> None:
        """Apply all 6 validation rules from §5.3.

        Args:
            config: The flow configuration to validate (must have ``stages``).

        Raises:
            FlowValidationError: If any rule is violated.
            StageNotFoundError: If a stage name is not registered (Rule 4).
        """
        seen: set[str] = set()
        duplicates: list[str] = []
        for entry in config.stages:
            if entry.name in seen:
                duplicates.append(entry.name)
            seen.add(entry.name)
        if duplicates:
            raise FlowValidationError(
                f"Duplicate stage names in flow: {sorted(set(duplicates))}. "
                f"Fix: every stage name must be unique."
            )

        names = {s.name for s in config.stages}

        # ── Rule 1: Every stage of the base default must be present ────────
        missing = [n for n in self.default_names if n not in names]
        if missing:
            raise FlowValidationError(
                f"Default stages missing from flow: {missing}. "
                f"Fix: a user flow may extend '{self.default_path.name}' "
                f"but must not drop any of its stages."
            )

        # ── Rule 2: No params on default-stage re-declarations ─────────────
        # Only user flows (extends="default") are subject to this restriction.
        # The default flow itself MAY set params on its own stages, and a
        # user flow inherits them — Rule 2 restricts what the user declares.
        if config.extends == "default":
            declared = config.user_declared
            default_params = {s.name: s.params for s in self.default_config.stages}
            for entry in config.stages:
                if entry.name not in self.default_names or not entry.params:
                    continue
                if declared is not None and entry.name not in declared:
                    continue  # inherited from the default, not the user's
                if entry.params == default_params.get(entry.name):
                    continue  # re-declared without params, default values kept
                raise FlowValidationError(
                    f"Cannot override params on default stage '{entry.name}': "
                    f"{entry.params}. "
                    f"Fix: remove the params line, or use a custom stage name."
                )

        # ── Rule 3: depends_on must reference existing stages ──────────────
        for entry in config.stages:
            for dep in entry.depends_on:
                if dep not in names:
                    raise FlowValidationError(
                        f"Stage '{entry.name}' depends_on '{dep}', "
                        f"but '{dep}' is not in the flow. "
                        f"Known: {sorted(names)}."
                    )

        # ── Rule 4: All stage names must be registered ─────────────────────
        for entry in config.stages:
            if not self.registry.has(entry.name):
                raise StageNotFoundError(
                    f"Stage '{entry.name}' is not registered. "
                    f"Default: {self.default_names}. "
                    f"Custom: importable Python modules."
                )

        # ── Rule 5: The DAG must have at least one sink ───────────────────
        #   A sink is a stage that no other stage depends on. The framework
        #   is agnostic to stage names: it only requires that the DAG has a
        #   sink (the terminal/aggregator stage). The rest of the topology —
        #   validate→validate, detector→sink, skipping validators, ... — is
        #   the flow author's free choice.
        consumed = {dep for s in config.stages for dep in s.depends_on}
        sinks = [s.name for s in config.stages if s.name not in consumed]
        if not sinks:
            raise FlowValidationError(
                "Flow DAG has no sink (every stage is consumed by another). "
                "Fix: at least one stage must have no downstream consumers."
            )

        # ── Rule 6: Prompt budgets must be model-viable ────────────────────
        self._validate_prompt_budgets(config)

    @staticmethod
    def _validate_prompt_budgets(config: FlowConfig) -> None:
        """Reject sub-20k prompt budgets at startup, not scan time."""
        for entry in config.stages:
            raw_budget = entry.params.get("max_chars_per_batch")
            if raw_budget is None:
                continue
            if isinstance(raw_budget, bool):
                raise FlowValidationError(
                    f"Stage '{entry.name}' sets max_chars_per_batch to a bool; "
                    f"expected an integer >= {MIN_PROMPT_CHARS}."
                )
            try:
                budget = int(raw_budget)
            except (TypeError, ValueError) as exc:
                raise FlowValidationError(
                    f"Stage '{entry.name}' sets max_chars_per_batch="
                    f"{raw_budget!r}; expected an integer >= {MIN_PROMPT_CHARS}."
                ) from exc
            if budget < MIN_PROMPT_CHARS:
                raise FlowValidationError(
                    f"Stage '{entry.name}' sets max_chars_per_batch={budget}; "
                    f"minimum is {MIN_PROMPT_CHARS}. Fix: remove the override "
                    f"or set it to at least {MIN_PROMPT_CHARS}."
                )

    # ─── Topological sort (Kahn's algorithm) ───────────────────────────────

    @staticmethod
    def _topological_levels(
        stages: list[FlowStageEntry]
    ) -> list[list[FlowStageEntry]]:
        """Kahn's algorithm — group stages into parallelisable levels.

        Stages in the same level have no dependency on each other and **can**
        run concurrently.  Levels are ordered so that every stage's
        dependencies appear in earlier levels.

        Args:
            stages: All stage entries in the flow.

        Returns:
            A list of levels; each level is a list of
            :class:`FlowStageEntry` instances.

        Raises:
            CycleError: If the dependency graph contains a cycle.
        """
        by_name = {s.name: s for s in stages}
        in_degree: dict[str, int] = {s.name: len(s.depends_on) for s in stages}
        children: dict[str, list[str]] = {s.name: [] for s in stages}

        for s in stages:
            for dep in s.depends_on:
                children[dep].append(s.name)

        levels: list[list[FlowStageEntry]] = []
        current = [s for s in stages if in_degree[s.name] == 0]
        visited: set[str] = set()

        while current:
            levels.append(list(current))  # defensive copy
            next_level: list[FlowStageEntry] = []
            for s in current:
                visited.add(s.name)
                for child_name in children[s.name]:
                    in_degree[child_name] -= 1
                    if in_degree[child_name] == 0:
                        next_level.append(by_name[child_name])
            current = next_level

        if len(visited) != len(stages):
            remaining = [s.name for s in stages if s.name not in visited]
            raise CycleError(
                f"Cycle detected in flow DAG. Cannot resolve: {remaining}. "
                f"Fix: check depends_on for circular dependencies."
            )

        return levels

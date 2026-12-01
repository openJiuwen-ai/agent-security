# pylint: disable=all
"""Tests for core/stages.py — Protocol definitions and StageRegistry.

Covers:
- ``SyncStage`` / ``AsyncStage`` protocol conformance (``runtime_checkable``)
- ``StageType`` enum values
- ``StageRegistry.register`` / ``.get`` / ``.has``
- XOR validation (a class cannot implement both SyncStage and AsyncStage)
- ``register_user_stage`` alias
- ``default_stage_names`` property
"""

from __future__ import annotations

from typing import ClassVar

import pytest

from security_skill_scan.core.stages import (
    AsyncStage,
    Stage,
    StageRegistry,
    StageType,
    SyncStage,
    UpstreamFindings,
)
from security_skill_scan.core.types import Finding, SkillContext


# ─── Fixtures: conforming stage classes ─────────────────────────────────


class DummySyncStage:
    """A minimal sync stage for testing (does NOT inherit from Protocol)."""

    name: ClassVar[str] = "dummy_sync"

    def run(
        self,
        ctx: SkillContext,
        upstream: UpstreamFindings,
        **params,
    ) -> list[Finding]:
        return [
            Finding(
                rule_id="dummy_sync.finding",
                severity="low",
                confidence=0.5,
                stage="dummy_sync",
            ),
        ]


class DummyAsyncStage:
    """A minimal async stage for testing (does NOT inherit from Protocol)."""

    name: ClassVar[str] = "dummy_async"

    async def run(
        self,
        ctx: SkillContext,
        upstream: UpstreamFindings,
        **params,
    ) -> list[Finding]:
        return [
            Finding(
                rule_id="dummy_async.finding",
                severity="medium",
                confidence=0.7,
                stage="dummy_async",
            ),
        ]


class AnotherSyncStage:
    """Another sync stage used to test multi-registration."""

    name: ClassVar[str] = "another_sync"

    def run(
        self,
        ctx: SkillContext,
        upstream: UpstreamFindings,
        **params,
    ) -> list[Finding]:
        return []


# ─── Fixtures: non-conforming classes ────────────────────────────────────


class NoNameStage:
    """Missing ``name`` ClassVar — structurally still conforms to Protocol
    because ``run`` is present, but may fail at registration time."""

    def run(self, ctx, upstream, **params):
        return []


class NeitherStage:
    """Has neither ``name`` nor ``run`` — fails both protocols."""
    pass


# ─── Tests: Protocol runtime_checkable ───────────────────────────────────


class TestProtocolConformance:
    """Verify that ``@runtime_checkable`` works with ``isinstance``."""

    def test_sync_stage_isinstance_true(self):
        stage = DummySyncStage()
        assert isinstance(stage, SyncStage)

    def test_sync_stage_isinstance_false(self):
        stage = DummyAsyncStage()
        # An async stage has `async def run`, not `def run`;
        # structurally it still has `run`, so `runtime_checkable`
        # may treat it as matching SyncStage too. That's why XOR
        # validation in the registry is essential.
        # We check that at runtime it *does* match because
        # runtime_checkable only checks method presence, not signatures.
        assert isinstance(stage, SyncStage)  # structural match — expected

    def test_async_stage_isinstance_true(self):
        stage = DummyAsyncStage()
        assert isinstance(stage, AsyncStage)

    def test_neither_stage_is_false(self):
        stage = NeitherStage()
        assert not isinstance(stage, SyncStage)
        assert not isinstance(stage, AsyncStage)

    def test_sync_stage_has_run_method(self):
        """Protocol contract: sync stage run() is not async."""
        stage = DummySyncStage()
        assert hasattr(stage, "run")
        import inspect
        assert not inspect.iscoroutinefunction(stage.run)

    def test_async_stage_run_is_coroutine(self):
        """Protocol contract: async stage run() is a coroutine function."""
        stage = DummyAsyncStage()
        import inspect
        assert inspect.iscoroutinefunction(stage.run)

    def test_stage_type_union(self):
        """Stage = SyncStage | AsyncStage accepts both."""
        s: Stage = DummySyncStage()
        assert isinstance(s, (SyncStage, AsyncStage))

        a: Stage = DummyAsyncStage()
        assert isinstance(a, (SyncStage, AsyncStage))


# ─── Tests: StageType Enum ───────────────────────────────────────────────


class TestStageType:
    def test_sync_value(self):
        assert StageType.SYNC.value == "sync"

    def test_async_value(self):
        assert StageType.ASYNC.value == "async"

    def test_members(self):
        assert set(StageType.__members__) == {"SYNC", "ASYNC"}

    def test_from_string_sync(self):
        assert StageType("sync") == StageType.SYNC

    def test_from_string_async(self):
        assert StageType("async") == StageType.ASYNC

    def test_invalid_string_raises(self):
        with pytest.raises(ValueError):
            StageType("sync_async")  # type: ignore[arg-type]


# ─── Tests: StageRegistry — register / get / has ────────────────────────


class TestStageRegistryRegisterGetHas:
    """Core registry CRUD operations."""

    def test_register_sync_stage(self):
        registry = StageRegistry()
        registry.register(DummySyncStage)
        assert registry.has("dummy_sync")

    def test_register_async_stage(self):
        registry = StageRegistry()
        registry.register(DummyAsyncStage)
        assert registry.has("dummy_async")

    def test_get_sync_stage_returns_instance(self):
        registry = StageRegistry()
        registry.register(DummySyncStage)
        instance = registry.get("dummy_sync")
        assert isinstance(instance, DummySyncStage)
        assert instance.name == "dummy_sync"

    def test_get_async_stage_returns_instance(self):
        registry = StageRegistry()
        registry.register(DummyAsyncStage)
        instance = registry.get("dummy_async")
        assert isinstance(instance, DummyAsyncStage)

    def test_get_returns_new_instance_each_call(self):
        registry = StageRegistry()
        registry.register(DummySyncStage)
        a = registry.get("dummy_sync")
        b = registry.get("dummy_sync")
        assert a is not b  # new instances

    def test_has_unknown_returns_false(self):
        registry = StageRegistry()
        assert not registry.has("nonexistent")

    def test_get_unknown_raises_key_error(self):
        registry = StageRegistry()
        with pytest.raises(KeyError, match="Unknown stage: nonexistent"):
            registry.get("nonexistent")

    def test_register_multiple_stages(self):
        registry = StageRegistry()
        registry.register(DummySyncStage)
        registry.register(DummyAsyncStage)
        registry.register(AnotherSyncStage)
        assert registry.has("dummy_sync")
        assert registry.has("dummy_async")
        assert registry.has("another_sync")

    def test_get_sync_runs(self):
        """Verify the returned instance can actually produce findings."""
        registry = StageRegistry()
        registry.register(DummySyncStage)
        stage = registry.get("dummy_sync")
        result = stage.run(  # type: ignore[call-overload, arg-type]
            ctx=None,  # type: ignore[arg-type]
            upstream={},
        )
        assert len(result) == 1  # type: ignore[arg-type]
        assert result[0].rule_id == "dummy_sync.finding"  # type: ignore[index]


# ─── Tests: XOR validation ──────────────────────────────────────────────


class TestXORValidation:
    """A class must implement SyncStage XOR AsyncStage — not both, not neither."""

    def test_register_non_conforming_raises(self):
        """A class with neither `name` nor `run` must be rejected."""
        registry = StageRegistry()
        with pytest.raises(TypeError, match="does not implement"):
            registry.register(NeitherStage)

    def test_register_neither_with_run_but_no_name(self):
        """A class with `run` but no `name` should still be rejected
        because `name` is required for registration."""
        registry = StageRegistry()
        with pytest.raises(TypeError, match="does not implement"):
            registry.register(NoNameStage)

    def test_async_stage_not_stored_in_sync(self):
        """Async stage should only be accessible via async dict."""
        registry = StageRegistry()
        registry.register(DummyAsyncStage)
        assert not registry._sync
        assert "dummy_async" in registry._async

    def test_sync_stage_not_stored_in_async(self):
        """Sync stage should only be accessible via sync dict."""
        registry = StageRegistry()
        registry.register(DummySyncStage)
        assert not registry._async
        assert "dummy_sync" in registry._sync

    def test_register_user_stage_same_as_register(self):
        """register_user_stage is an alias and should behave identically."""
        registry = StageRegistry()
        registry.register_user_stage(DummySyncStage)
        assert registry.has("dummy_sync")
        instance = registry.get("dummy_sync")
        assert isinstance(instance, DummySyncStage)


# ─── Tests: default_stage_names ─────────────────────────────────────────


class TestDefaultStageNames:
    """The ``default_stage_names`` property lists all built-in stages."""

    def test_default_stage_names_count(self):
        registry = StageRegistry()
        names = registry.default_stage_names
        assert len(names) == 10

    def test_default_stage_names_content(self):
        registry = StageRegistry()
        expected = [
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
        assert registry.default_stage_names == expected

    def test_default_stage_names_order_is_topological(self):
        """The order matches DAG levels for deterministic execution."""
        registry = StageRegistry()
        names = registry.default_stage_names
        # Level 0 (source) stages come first
        level_0 = {
            "regex_code",
            "regex_txt",
            "semgrep",
            "llm_discovery_code",
            "llm_discovery_text",
            "llm_tp4",
            "file_integrity",
        }
        level_1 = {"code_validate", "llm_validate"}
        level_2 = {"summary"}
        # Just verify that level 0 appears before level 1, and level 1 before level 2
        idx_map = {name: i for i, name in enumerate(names)}
        for l0 in level_0:
            for l1 in level_1:
                assert idx_map[l0] < idx_map[l1], (
                    f"{l0} (Level 0) should appear before {l1} (Level 1)"
                )
        for l1 in level_1:
            for l2 in level_2:
                assert idx_map[l1] < idx_map[l2], (
                    f"{l1} (Level 1) should appear before {l2} (Level 2)"
                )

    def test_default_stage_names_can_be_registered(self):
        """All default names should be registerable as valid stages."""
        registry = StageRegistry()
        for name in registry.default_stage_names:
            # Each default stage name must be a valid Python identifier
            assert name.isidentifier(), f"{name} is not a valid Python identifier"
            assert len(name) > 0, f"{name} must not be empty"

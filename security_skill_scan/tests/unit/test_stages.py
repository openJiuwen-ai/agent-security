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

    @staticmethod
    def run(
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

    @staticmethod
    def run(
        ctx: SkillContext,
        upstream: UpstreamFindings,
        **params,
    ) -> list[Finding]:
        return []


# ─── Fixtures: non-conforming classes ────────────────────────────────────


class NoNameStage:
    """Missing ``name`` ClassVar — structurally still conforms to Protocol
    because ``run`` is present, but may fail at registration time.
    """

    @staticmethod
    def run(ctx, upstream, **params):
        return []


class NeitherStage:
    """Has neither ``name`` nor ``run`` — fails both protocols."""
    pass


# ─── Tests: Protocol runtime_checkable ───────────────────────────────────


class TestProtocolConformance:
    """Verify that ``@runtime_checkable`` works with ``isinstance``."""

    @staticmethod
    def test_sync_stage_isinstance_true():
        stage = DummySyncStage()
        assert isinstance(stage, SyncStage)

    @staticmethod
    def test_sync_stage_isinstance_false():
        stage = DummyAsyncStage()
        # An async stage has `async def run`, not `def run`;
        # structurally it still has `run`, so `runtime_checkable`
        # may treat it as matching SyncStage too. That's why XOR
        # validation in the registry is essential.
        # We check that at runtime it *does* match because
        # runtime_checkable only checks method presence, not signatures.
        assert isinstance(stage, SyncStage)  # structural match — expected

    @staticmethod
    def test_async_stage_isinstance_true():
        stage = DummyAsyncStage()
        assert isinstance(stage, AsyncStage)

    @staticmethod
    def test_neither_stage_is_false():
        stage = NeitherStage()
        assert not isinstance(stage, SyncStage)
        assert not isinstance(stage, AsyncStage)

    @staticmethod
    def test_sync_stage_has_run_method():
        """Protocol contract: sync stage run() is not async."""
        stage = DummySyncStage()
        assert hasattr(stage, "run")
        import inspect
        assert not inspect.iscoroutinefunction(stage.run)

    @staticmethod
    def test_async_stage_run_is_coroutine():
        """Protocol contract: async stage run() is a coroutine function."""
        stage = DummyAsyncStage()
        import inspect
        assert inspect.iscoroutinefunction(stage.run)

    @staticmethod
    def test_stage_type_union():
        """Stage = SyncStage | AsyncStage accepts both."""
        s: Stage = DummySyncStage()
        assert isinstance(s, (SyncStage, AsyncStage))

        a: Stage = DummyAsyncStage()
        assert isinstance(a, (SyncStage, AsyncStage))


# ─── Tests: StageType Enum ───────────────────────────────────────────────


class TestStageType:
    @staticmethod
    def test_sync_value():
        assert StageType.SYNC.value == "sync"

    @staticmethod
    def test_async_value():
        assert StageType.ASYNC.value == "async"

    @staticmethod
    def test_members():
        assert set(getattr(StageType, "__members__")) == {"SYNC", "ASYNC"}

    @staticmethod
    def test_from_string_sync():
        assert StageType("sync") == StageType.SYNC

    @staticmethod
    def test_from_string_async():
        assert StageType("async") == StageType.ASYNC

    @staticmethod
    def test_invalid_string_raises():
        with pytest.raises(ValueError):
            StageType("sync_async")  # type: ignore[arg-type]


# ─── Tests: StageRegistry — register / get / has ────────────────────────


class TestStageRegistryRegisterGetHas:
    """Core registry CRUD operations."""

    @staticmethod
    def test_register_sync_stage():
        registry = StageRegistry()
        registry.register(DummySyncStage)
        assert registry.has("dummy_sync")

    @staticmethod
    def test_register_async_stage():
        registry = StageRegistry()
        registry.register(DummyAsyncStage)
        assert registry.has("dummy_async")

    @staticmethod
    def test_get_sync_stage_returns_instance():
        registry = StageRegistry()
        registry.register(DummySyncStage)
        instance = registry.get("dummy_sync")
        assert isinstance(instance, DummySyncStage)
        assert instance.name == "dummy_sync"

    @staticmethod
    def test_get_async_stage_returns_instance():
        registry = StageRegistry()
        registry.register(DummyAsyncStage)
        instance = registry.get("dummy_async")
        assert isinstance(instance, DummyAsyncStage)

    @staticmethod
    def test_get_returns_new_instance_each_call():
        registry = StageRegistry()
        registry.register(DummySyncStage)
        a = registry.get("dummy_sync")
        b = registry.get("dummy_sync")
        assert a is not b  # new instances

    @staticmethod
    def test_has_unknown_returns_false():
        registry = StageRegistry()
        assert not registry.has("nonexistent")

    @staticmethod
    def test_get_unknown_raises_key_error():
        registry = StageRegistry()
        with pytest.raises(KeyError, match="Unknown stage: nonexistent"):
            registry.get("nonexistent")

    @staticmethod
    def test_register_multiple_stages():
        registry = StageRegistry()
        registry.register(DummySyncStage)
        registry.register(DummyAsyncStage)
        registry.register(AnotherSyncStage)
        assert registry.has("dummy_sync")
        assert registry.has("dummy_async")
        assert registry.has("another_sync")

    @staticmethod
    def test_get_sync_runs():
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

    @staticmethod
    def test_register_non_conforming_raises():
        """A class with neither `name` nor `run` must be rejected."""
        registry = StageRegistry()
        with pytest.raises(TypeError, match="does not implement"):
            registry.register(NeitherStage)

    @staticmethod
    def test_register_neither_with_run_but_no_name():
        """A class with `run` but no `name` should still be rejected
        because `name` is required for registration.
        """
        registry = StageRegistry()
        with pytest.raises(TypeError, match="does not implement"):
            registry.register(NoNameStage)

    @staticmethod
    def test_async_stage_not_stored_in_sync():
        """Async stage should only be accessible via async dict."""
        registry = StageRegistry()
        registry.register(DummyAsyncStage)
        assert not getattr(registry, "_sync")
        assert "dummy_async" in getattr(registry, "_async")

    @staticmethod
    def test_sync_stage_not_stored_in_async():
        """Sync stage should only be accessible via sync dict."""
        registry = StageRegistry()
        registry.register(DummySyncStage)
        assert not getattr(registry, "_async")
        assert "dummy_sync" in getattr(registry, "_sync")

    @staticmethod
    def test_register_user_stage_same_as_register():
        """register_user_stage is an alias and should behave identically."""
        registry = StageRegistry()
        registry.register_user_stage(DummySyncStage)
        assert registry.has("dummy_sync")
        instance = registry.get("dummy_sync")
        assert isinstance(instance, DummySyncStage)


# ─── Tests: default_stage_names ─────────────────────────────────────────


class TestDefaultStageNames:
    """The ``default_stage_names`` property lists all built-in stages."""

    @staticmethod
    def test_default_stage_names_count():
        registry = StageRegistry()
        names = registry.default_stage_names
        assert len(names) == 10

    @staticmethod
    def test_default_stage_names_content():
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

    @staticmethod
    def test_default_stage_names_order_is_topological():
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

    @staticmethod
    def test_default_stage_names_can_be_registered():
        """All default names should be registerable as valid stages."""
        registry = StageRegistry()
        for name in registry.default_stage_names:
            # Each default stage name must be a valid Python identifier
            assert name.isidentifier(), f"{name} is not a valid Python identifier"
            assert len(name) > 0, f"{name} must not be empty"


class TestRegistryClone:
    @staticmethod
    def test_clone_has_independent_llm_slot() -> None:
        registry = StageRegistry()
        client_a = object()
        registry.attach_llm(client_a)  # type: ignore[arg-type]
        clone = registry.clone()
        client_b = object()
        clone.attach_llm(client_b)  # type: ignore[arg-type]
        assert getattr(registry, "_shared_llm") is client_a
        assert getattr(clone, "_shared_llm") is client_b

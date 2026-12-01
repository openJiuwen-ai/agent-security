"""Tests for the default stage implementations.

Verifies per-stage:
- Correct ``name`` :class:`ClassVar` (matches ``default_flow.yaml``).
- Correct sync / async type (structural match with ``SyncStage`` /
  ``AsyncStage`` protocol).
- ``run()`` returns ``list[Finding]`` (stub behaviour).

Verifies collectively:
- All default stages can be registered in a single ``StageRegistry``.
- ``StageRegistry.default_stage_names`` lists exactly the expected names.
- ``registry.get(name)`` returns a working instance for every default stage.
"""

from __future__ import annotations

import inspect

from security_skill_scan.core.stages import StageRegistry
from security_skill_scan.core.types import Finding
from security_skill_scan.stages import (
    CodeValidateStage,
    FileIntegrityStage,
    LLMDiscoveryCodeStage,
    LLMDiscoveryTextStage,
    LLMTP4Stage,
    LLMValidateStage,
    RegexCodeStage,
    RegexStage,
    RegexTxtStage,
    SemgrepStage,
    SummaryStage,
)

# ─── Per-stage tests ─────────────────────────────────────────────────────


class TestRegexStage:
    """RegexStage — sync, source stage."""

    @staticmethod
    def test_name():
        assert RegexStage.name == "regex"

    @staticmethod
    def test_run_is_sync():
        assert not inspect.iscoroutinefunction(RegexStage.run)

    @staticmethod
    def test_run_returns_list_of_finding():
        result = RegexStage().run(ctx=None, upstream={})  # type: ignore[arg-type]
        assert isinstance(result, list)
        for f in result:
            assert isinstance(f, Finding)


class TestSemgrepStage:
    """SemgrepStage — sync, source stage."""

    @staticmethod
    def test_name():
        assert SemgrepStage.name == "semgrep"

    @staticmethod
    def test_run_is_sync():
        assert not inspect.iscoroutinefunction(SemgrepStage.run)

    @staticmethod
    def test_run_returns_list_of_finding():
        result = SemgrepStage().run(ctx=None, upstream={})  # type: ignore[arg-type]
        assert isinstance(result, list)


class TestLLMDiscoveryCodeStage:
    """LLMDiscoveryCodeStage — async, source stage (code chunks only)."""

    @staticmethod
    def test_name():
        assert LLMDiscoveryCodeStage.name == "llm_discovery_code"

    @staticmethod
    def test_run_is_async():
        assert inspect.iscoroutinefunction(LLMDiscoveryCodeStage.run)

    async def test_run_returns_list_of_finding(self):
        result = await LLMDiscoveryCodeStage().run(ctx=None, upstream={})  # type: ignore[arg-type]
        assert isinstance(result, list)


class TestLLMDiscoveryTextStage:
    """LLMDiscoveryTextStage — async, source stage (text chunks only)."""

    @staticmethod
    def test_name():
        assert LLMDiscoveryTextStage.name == "llm_discovery_text"

    @staticmethod
    def test_run_is_async():
        assert inspect.iscoroutinefunction(LLMDiscoveryTextStage.run)

    async def test_run_returns_list_of_finding(self):
        result = await LLMDiscoveryTextStage().run(ctx=None, upstream={})  # type: ignore[arg-type]
        assert isinstance(result, list)


class TestCodeValidateStage:
    """CodeValidateStage — async, validator (regex + semgrep)."""

    @staticmethod
    def test_name():
        assert CodeValidateStage.name == "code_validate"

    @staticmethod
    def test_run_is_async():
        assert inspect.iscoroutinefunction(CodeValidateStage.run)

    async def test_run_returns_list_of_finding(self):
        upstream = {"regex": [], "semgrep": []}
        result = await CodeValidateStage().run(ctx=None, upstream=upstream)  # type: ignore[arg-type]
        assert isinstance(result, list)


class TestLLMTP4Stage:
    """LLMTP4Stage — async, validator (llm_discovery_code + llm_discovery_text)."""

    @staticmethod
    def test_name():
        assert LLMTP4Stage.name == "llm_tp4"

    @staticmethod
    def test_run_is_async():
        assert inspect.iscoroutinefunction(LLMTP4Stage.run)

    async def test_run_returns_list_of_finding(self):
        # llm_tp4 receives findings from both code and text discovery
        result = await LLMTP4Stage().run(ctx=None, upstream={})  # type: ignore[arg-type]
        assert isinstance(result, list)


class TestLLMValidateStage:
    """LLMValidateStage — async, validator (llm_tp4 + regex_txt)."""

    @staticmethod
    def test_name():
        assert LLMValidateStage.name == "llm_validate"

    @staticmethod
    def test_run_is_async():
        assert inspect.iscoroutinefunction(LLMValidateStage.run)

    async def test_run_returns_list_of_finding(self):
        # llm_validate receives llm_tp4 and regex_txt (llm_discovery removed)
        upstream = {"llm_tp4": [], "regex_txt": []}
        result = await LLMValidateStage().run(ctx=None, upstream=upstream)  # type: ignore[arg-type]
        assert isinstance(result, list)


class TestSummaryStage:
    """SummaryStage — sync, aggregator (code_validate + llm_validate)."""

    @staticmethod
    def test_name():
        assert SummaryStage.name == "summary"

    @staticmethod
    def test_run_is_sync():
        assert not inspect.iscoroutinefunction(SummaryStage.run)

    @staticmethod
    def test_run_returns_summary_finding():
        upstream = {"code_validate": [], "llm_validate": []}
        result = SummaryStage().run(ctx=None, upstream=upstream)  # type: ignore[arg-type]
        assert isinstance(result, list)
        assert len(result) == 1
        f = result[0]
        assert isinstance(f, Finding)
        assert f.rule_id == "summary.overall"
        assert f.severity == "none"
        assert f.confidence == 0.0
        assert f.stage == "summary"


# ─── Registry integration tests ──────────────────────────────────────────


class TestDefaultStageRegistry:
    """Collective registration + retrieval of all default stages."""

    @staticmethod
    def _full_registry() -> StageRegistry:
        registry = StageRegistry()
        registry.register(RegexCodeStage)
        registry.register(RegexTxtStage)
        registry.register(SemgrepStage)
        registry.register(LLMDiscoveryCodeStage)
        registry.register(LLMDiscoveryTextStage)
        registry.register(FileIntegrityStage)
        registry.register(CodeValidateStage)
        registry.register(LLMTP4Stage)
        registry.register(LLMValidateStage)
        registry.register(SummaryStage)
        return registry

    def test_register_all_defaults(self):
        registry = self._full_registry()
        for name in (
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
        ):
            assert registry.has(name), f"Stage '{name}' not registered"

    @staticmethod
    def test_default_stage_names_contents():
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
        registry = StageRegistry()
        assert registry.default_stage_names == expected

    def test_get_each_stage_returns_instance(self):
        registry = self._full_registry()
        for name in registry.default_stage_names:
            instance = registry.get(name)
            assert instance is not None
            assert instance.name == name

    @staticmethod
    def test_default_stage_names_length():
        registry = StageRegistry()
        assert len(registry.default_stage_names) == 10

    def test_sync_stages_run_without_async(self):
        """Sync stages can be called directly (no event loop needed)."""
        registry = self._full_registry()
        for name in ("regex_code", "regex_txt", "semgrep", "summary"):
            stage = registry.get(name)
            result = stage.run(ctx=None, upstream={})  # type: ignore[arg-type, call-overload]
            assert isinstance(result, list)

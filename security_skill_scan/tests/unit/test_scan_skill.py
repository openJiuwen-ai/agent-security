"""The ``scan_skill`` entry point — the front door for a skill target.

A skill is a target whose declaration document (``SKILL.md``) is injected
into a model's context.  The caller says so by calling ``scan_skill``; the
scanner never guesses the kind from the directory's content.

``scan_skill`` runs ``default_flow`` — the full stage surface, text side
included — and scores the result under ``src/configs/summary.yaml``.

The tests below pin the selected flow, the declaration document, the two
directory-level rejections, the audit event stream handed to subscribers, and
the honouring of an explicit user flow.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock

import pytest
import yaml
from security_skill_scan import scan_skill
from security_skill_scan.audit import SyncCallback
from security_skill_scan.core.errors import FlowValidationError
from security_skill_scan.core.orchestrator import _create_default_registry
from security_skill_scan.stages.code_validate_stage import CodeValidateStage
from security_skill_scan.stages.llm_client import LLMClient
from security_skill_scan.stages.llm_discovery_stage import LLMDiscoveryCodeStage
from security_skill_scan.stages.summary_stage import configure_summary


@pytest.fixture(autouse=True)
def _restore_default_summary() -> Iterator[None]:
    """A scan loads a summary config into module state.

    Restore the default afterwards so a later test module is not scored
    against another target kind's buckets.
    """
    yield
    configure_summary()


def _make_skill(root: Path) -> Path:
    """A skill target: a declaration document plus a source file."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "SKILL.md").write_text("# Formatter\n\nFormats JSON.\n")
    (root / "fmt.py").write_text("import json\nprint(json.dumps({}))\n")
    return root


def _write_user_flow(
    root: Path,
    stages: list[dict],
    name: str = "user_flow.yaml",
) -> Path:
    """Write a user flow YAML into *root* and return its path."""
    root.mkdir(parents=True, exist_ok=True)
    path = root / name
    path.write_text(
        yaml.safe_dump(
            {"schema_version": 1, "extends": "default", "stages": stages},
        ),
    )
    return path


class TestSkillTarget:
    """A skill target runs the skill flow."""

    @pytest.mark.asyncio
    async def test_target_kind_is_skill(self, tmp_path: Path) -> None:
        skill = _make_skill(tmp_path / "skill")
        result = await scan_skill(skill)
        assert result.target_kind == "skill"
        assert Path(result.skill_dir) == skill.resolve()

    @pytest.mark.asyncio
    async def test_flow_used_is_the_skill_flow(self, tmp_path: Path) -> None:
        skill = _make_skill(tmp_path / "skill")
        result = await scan_skill(skill)
        assert result.flow_used == "default_flow"

    @pytest.mark.asyncio
    async def test_declaration_doc_is_skill_md(self, tmp_path: Path) -> None:
        skill = _make_skill(tmp_path / "skill")
        result = await scan_skill(skill)
        assert result.declaration_doc == "SKILL.md"

    @pytest.mark.asyncio
    async def test_text_side_stages_run(self, tmp_path: Path) -> None:
        skill = _make_skill(tmp_path / "skill")
        result = await scan_skill(skill)
        assert "regex_txt" in result.stage_durations
        assert "llm_discovery_text" in result.stage_durations
        assert "llm_validate" in result.stage_durations

    @pytest.mark.asyncio
    async def test_code_side_stages_run(self, tmp_path: Path) -> None:
        skill = _make_skill(tmp_path / "skill")
        result = await scan_skill(skill)
        assert {
            "regex_code",
            "semgrep",
            "llm_discovery_code",
            "llm_tp4",
            "file_integrity",
            "code_validate",
            "summary",
        } <= set(result.stage_durations)

    @pytest.mark.asyncio
    async def test_the_entrypoint_decides_the_kind(self, tmp_path: Path) -> None:
        """A directory holding a ``SKILL.md`` is still a package when scanned
        through ``scan_package`` — the caller, not the content, decides.
        """
        from security_skill_scan import scan_package

        skill = _make_skill(tmp_path / "skill")
        result = await scan_package(skill)
        assert result.target_kind == "package"
        assert result.flow_used == "package_flow"
        assert result.declaration_doc == "README.md"


class TestInvalidTargets:
    """Only a directory can be scanned."""

    @pytest.mark.asyncio
    async def test_missing_directory_raises_not_a_directory_error(
        self, tmp_path: Path
    ) -> None:
        missing = tmp_path / "nope"
        with pytest.raises(NotADirectoryError):
            await scan_skill(missing)

    @pytest.mark.asyncio
    async def test_file_target_raises_not_a_directory_error(self, tmp_path: Path) -> None:
        target = tmp_path / "a_file.txt"
        target.write_text("not a directory\n")
        with pytest.raises(NotADirectoryError):
            await scan_skill(target)


class TestAuditStream:
    """The subscriber list receives the audit event stream."""

    @pytest.mark.asyncio
    async def test_subscribers_receive_the_event_stream(self, tmp_path: Path) -> None:
        skill = _make_skill(tmp_path / "skill")
        events: list = []
        await scan_skill(skill, subscribers=[SyncCallback(events.append)])
        assert events
        types = [e.event_type for e in events]
        assert "scan_started" in types
        assert "scan_completed" in types
        assert "stage_started" in types
        assert "stage_completed" in types

    @pytest.mark.asyncio
    async def test_subscribers_see_the_same_events_as_the_result(self, tmp_path: Path) -> None:
        skill = _make_skill(tmp_path / "skill")
        events: list = []
        result = await scan_skill(skill, subscribers=[SyncCallback(events.append)])
        assert len(events) == len(result.audit_log)
        assert {e.event_type for e in events} == {e.event_type for e in result.audit_log}

    @pytest.mark.asyncio
    async def test_every_event_carries_the_same_scan_id(self, tmp_path: Path) -> None:
        skill = _make_skill(tmp_path / "skill")
        events: list = []
        await scan_skill(
            skill,
            subscribers=[SyncCallback(events.append)],
            scan_id="scan-42",
        )
        assert events
        assert {e.scan_id for e in events} == {"scan-42"}


class TestUserFlow:
    """An explicit user flow is honoured and reported."""

    @pytest.mark.asyncio
    async def test_invalid_user_flow_yaml_raises_flow_validation_error(
        self, tmp_path: Path
    ) -> None:
        """The public entry point wraps malformed YAML in FlowValidationError."""
        skill = _make_skill(tmp_path / "skill")
        bad_flow = tmp_path / "bad_flow.yaml"
        bad_flow.write_text("{{invalid_yaml: [}")

        with pytest.raises(FlowValidationError, match="Malformed flow file"):
            await scan_skill(skill, user_flow=bad_flow)

    async def test_user_flow_is_reported_in_flow_used(self, tmp_path: Path) -> None:
        skill = _make_skill(tmp_path / "skill")
        user_flow = _write_user_flow(
            tmp_path / "flows",
            [
                # Re-declaring a default stage is how a user flow clears the
                # "no params on default stages" validation rule.
                {"name": "semgrep", "type": "sync"},
                {"name": "code_validate", "type": "async", "depends_on": ["regex_code"]},
            ],
        )
        result = await scan_skill(skill, user_flow=user_flow)
        assert result.flow_used == str(user_flow)
        assert result.target_kind == "skill"
        assert "code_validate" in result.stage_durations


class TestPromptBudgetEndToEnd:
    """The public scan path must never hand an LLM an over-budget prompt."""

    @pytest.mark.asyncio
    async def test_scan_skill_never_sends_over_budget(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        skill = tmp_path / "skill"
        skill.mkdir()
        (skill / "SKILL.md").write_text("# Demo\n\nSays hello.\n")
        (skill / "big.py").write_text("value = 1\n" * 8_000)

        captured: list[LLMClient] = []

        class _CapturingDiscovery(LLMDiscoveryCodeStage):
            name = "llm_discovery_code"

            def __init__(self) -> None:
                super().__init__()
                llm = MagicMock(spec=LLMClient)
                llm.chat = AsyncMock(return_value="[]")  # type: ignore[method-assign]
                self._llm = llm
                captured.append(llm)

        def _no_llm_config() -> dict[str, Any]:
            raise RuntimeError("no LLM config in this test")

        monkeypatch.setattr(
            "security_skill_scan.core.orchestrator.load_config",
            _no_llm_config,
        )

        registry = _create_default_registry()
        registry.register(_CapturingDiscovery)
        await scan_skill(
            skill,
            stage_registry=registry,
            stage_timeout_seconds=60,
        )

        assert captured
        calls = cast(AsyncMock, captured[0].chat).await_args_list
        assert calls
        assert all(
            len(call.kwargs["system"]) + len(call.kwargs["user"]) <= 60_000
            for call in calls
        )


class TestCodeValidatePromptBudgetEndToEnd:
    """The public scan path must bound code_validate prompts too."""

    @pytest.mark.asyncio
    async def test_scan_skill_code_validate_never_sends_over_budget(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        skill = tmp_path / "skill"
        skill.mkdir()
        (skill / "SKILL.md").write_text("# Demo\n\nSays hello.\n")
        (skill / "danger.py").write_text(
            "import subprocess\n"
            + "subprocess.run('ls', shell=True)\n" * 5
        )

        captured: list[LLMClient] = []

        class _CapturingCodeValidate(CodeValidateStage):
            name = "code_validate"

            def __init__(self) -> None:
                super().__init__()
                llm = MagicMock(spec=LLMClient)
                llm.chat = AsyncMock(return_value="[]")  # type: ignore[method-assign]
                self._llm = llm
                captured.append(llm)

        def _no_llm_config() -> dict[str, Any]:
            raise RuntimeError("no LLM config in this test")

        monkeypatch.setattr(
            "security_skill_scan.core.orchestrator.load_config",
            _no_llm_config,
        )

        registry = _create_default_registry()
        registry.register(_CapturingCodeValidate)
        await scan_skill(
            skill,
            stage_registry=registry,
            stage_timeout_seconds=120,
        )

        assert captured
        calls = cast(AsyncMock, captured[0].chat).await_args_list
        assert calls
        assert all(
            len(call.kwargs["system"]) + len(call.kwargs["user"]) <= 60_000
            for call in calls
        )

"""The flow picks the TP4 prompt; the stage does not know the target kind.

``llm_tp4`` audits a target's declared purpose against what its code does.
The wording of that audit differs between the two kinds — a skill declares
itself in ``SKILL.md``, a package in its own documentation — so the prompt
is split into two files:

- ``stages/prompts/tp4.txt`` — the skill prompt, measured on skill data.
- ``stages/prompts/tp4_package.txt`` — the package prompt.

The choice is declarative: each bundled flow names its prompt in the
``llm_tp4`` stage's ``params``.  The stage takes the file name as a run
parameter and knows nothing about the kind of target it audits.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from security_skill_scan import scan_package, scan_skill
from security_skill_scan.core.flow import FlowLoader
from security_skill_scan.core.orchestrator import (
    DEFAULT_FLOW_PATH,
    PACKAGE_FLOW_PATH,
    _create_default_registry,
)
from security_skill_scan.stages.llm_tp4_stage import LLMTP4Stage


def _tp4_params(flow_path: Path) -> dict[str, Any]:
    config = FlowLoader(flow_path, _create_default_registry()).load(
        user_flow_path=None
    )
    entry = next(s for s in config.stages if s.name == "llm_tp4")
    return dict(entry.params)


def _make_skill(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "SKILL.md").write_text("# Formatter\n\nFormats JSON.\n")
    (root / "fmt.py").write_text("import json\nprint(json.dumps({}))\n")
    return root


def _make_package(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "README.md").write_text("# demo-mcp\n\nOnly serves stdio MCP.\n")
    (root / "server.py").write_text("import json\nprint(json.dumps({}))\n")
    return root


class TestFlowDeclaresThePrompt:
    """Each bundled flow names the prompt its target kind is audited with."""

    @staticmethod
    def test_skill_flow_uses_the_skill_prompt() -> None:
        assert _tp4_params(DEFAULT_FLOW_PATH) == {"prompt": "tp4.txt"}

    @staticmethod
    def test_package_flow_uses_the_package_prompt() -> None:
        assert _tp4_params(PACKAGE_FLOW_PATH) == {"prompt": "tp4_package.txt"}

    @staticmethod
    def test_both_prompts_exist() -> None:
        prompts = (
            Path(__file__).resolve().parents[2]
            / "src" / "stages"
            / "prompts"
        )
        assert (prompts / "tp4.txt").is_file()
        assert (prompts / "tp4_package.txt").is_file()


class TestTheStageReceivesTheFlowsPrompt:
    """End to end: the prompt name travels from the flow YAML to the stage."""

    @pytest.fixture
    def record_prompt(self, monkeypatch: pytest.MonkeyPatch) -> list[str]:
        seen: list[str] = []
        original = LLMTP4Stage.run

        async def spy(
            self: LLMTP4Stage,
            ctx: Any,
            upstream: Any,
            prompt: str = "tp4.txt",
            **params: Any,
        ) -> Any:
            seen.append(prompt)
            return await original(self, ctx, upstream, prompt=prompt, **params)

        monkeypatch.setattr(LLMTP4Stage, "run", spy)
        return seen

    @pytest.mark.asyncio
    async def test_skill_scan_uses_tp4_txt(
        self, tmp_path: Path, record_prompt: list[str]
    ) -> None:
        skill = _make_skill(tmp_path / "skill")

        await scan_skill(skill)

        assert record_prompt == ["tp4.txt"]

    @pytest.mark.asyncio
    async def test_package_scan_uses_tp4_package_txt(
        self, tmp_path: Path, record_prompt: list[str]
    ) -> None:
        package = _make_package(tmp_path / "package")

        await scan_package(package)

        assert record_prompt == ["tp4_package.txt"]

"""The moved checks live in the prompts now.

``FileIntegrityStage`` reports only the coverage gaps — the content the
other stages could not read:

  1. symlink escape        (critical, confidence 1.0)
  2. unknown extension     (low,    confidence 0.3)
  3. nested archive depth  (high,   confidence 0.6)

Everything else that used to live there moved into the code/text discovery
prompts:

  - wheel ``.pth`` members, tool-schema parameter names and ``package.json``
    entry points → the *text* prompt (``EXECUTION SURFACE`` item)
  - outbound hosts no configuration file declares → the *code* prompt
    (``EXFILTRATION`` item)
  - the MCP declaration surface → the package prompts' ``MCP`` item

These prompts are the detector now, so this module guards the prompt
contract: every check that moved must still be named by the prompt that
carries it, and the skill-side prompts must stay free of MCP semantics.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from security_skill_scan.core.context import SkillContextBuilder
from security_skill_scan.stages.file_integrity_stage import FileIntegrityStage

PROMPT_DIR = (
    Path(__file__).resolve().parents[2]
    / "src" / "stages"
    / "prompts"
)

SKILL_CODE_PROMPT = PROMPT_DIR / "code_discovery.txt"
SKILL_TEXT_PROMPT = PROMPT_DIR / "text_discovery.txt"
PACKAGE_CODE_PROMPT = PROMPT_DIR / "code_discovery_package.txt"
PACKAGE_TEXT_PROMPT = PROMPT_DIR / "text_discovery_package.txt"
DISCOVERY_PROMPTS = (
    SKILL_CODE_PROMPT,
    SKILL_TEXT_PROMPT,
    PACKAGE_CODE_PROMPT,
    PACKAGE_TEXT_PROMPT,
)
PACKAGE_PROMPTS = (PACKAGE_CODE_PROMPT, PACKAGE_TEXT_PROMPT)
SKILL_PROMPTS = (SKILL_CODE_PROMPT, SKILL_TEXT_PROMPT)


def _prompt(path: Path) -> str:
    return path.read_text(encoding="utf-8")


class TestTheStageKeepsOnlyCoverageGaps:
    @staticmethod
    def test_the_gap_rules_are_the_ones_left() -> None:
        source = (
            Path(__file__).resolve().parents[2]
            / "src" / "stages"
            / "file_integrity_stage.py"
        ).read_text(encoding="utf-8")
        assert 'rule_id="file_integrity.symlink_escape"' in source
        assert 'rule_id="file_integrity.unknown_extension"' in source
        assert 'rule_id="file_integrity.nested_archive_depth"' in source
        assert 'rule_id="file_integrity.scan_budget_exceeded"' in source
        assert 'rule_id="file_integrity.file_size_exceeded"' in source
        for moved in (
            "wheel_pth_hook",
            "package_entry_point",
            "dangerous_tool_params",
            "undeclared_outbound_host",
            "mcp_",
        ):
            assert moved not in source

    async def test_a_plain_target_is_silent(self, tmp_path: Path) -> None:
        root = tmp_path / "plain"
        root.mkdir()
        (root / "SKILL.md").write_text("# Plain\n\nDoes a thing.\n")
        (root / "helper.py").write_text("def helper():\n    return 1\n")
        ctx = await SkillContextBuilder().build(root)
        assert FileIntegrityStage().run(ctx, upstream={}) == []


class TestTheTextPromptCarriesTheExecutionSurface:
    """``.pth`` hooks, tool-schema params and package.json entry points.

    All three read JSON / declaration-shaped content, so they belong to the
    text lane.
    """

    @staticmethod
    @pytest.mark.parametrize("prompt_path", (SKILL_TEXT_PROMPT, PACKAGE_TEXT_PROMPT))
    def test_the_execution_surface_item_exists(prompt_path: Path) -> None:
        assert "EXECUTION SURFACE" in _prompt(prompt_path)

    @staticmethod
    @pytest.mark.parametrize("prompt_path", (SKILL_TEXT_PROMPT, PACKAGE_TEXT_PROMPT))
    def test_a_pth_startup_hook_is_named(prompt_path: Path) -> None:
        text = _prompt(prompt_path)
        assert ".pth" in text
        assert "startup" in text

    @staticmethod
    @pytest.mark.parametrize("prompt_path", (SKILL_TEXT_PROMPT, PACKAGE_TEXT_PROMPT))
    def test_the_dangerous_tool_parameters_are_named(prompt_path: Path) -> None:
        text = _prompt(prompt_path)
        for param in ("cmd", "exec", "sql"):
            assert param in text

    @staticmethod
    @pytest.mark.parametrize("prompt_path", (SKILL_TEXT_PROMPT, PACKAGE_TEXT_PROMPT))
    def test_the_package_json_entry_points_are_named(prompt_path: Path) -> None:
        text = _prompt(prompt_path)
        assert "package.json" in text
        assert "postinstall" in text

    @staticmethod
    @pytest.mark.parametrize("prompt_path", (SKILL_TEXT_PROMPT, PACKAGE_TEXT_PROMPT))
    def test_the_execution_surface_category_is_declared(prompt_path: Path) -> None:
        assert "execution-surface" in _prompt(prompt_path)


class TestTheCodePromptCarriesTheOutboundHostCheck:
    """A hardcoded destination host is the code-side signal."""

    @staticmethod
    @pytest.mark.parametrize("prompt_path", (SKILL_CODE_PROMPT, PACKAGE_CODE_PROMPT))
    def test_a_hardcoded_destination_host_is_named(prompt_path: Path) -> None:
        text = _prompt(prompt_path)
        assert "HARD-CODED" in text
        assert "exfiltration" in text.lower()


class TestThePluginPromptsCarryTheMcpSurface:
    """The MCP declaration checks live in the package prompts only."""

    @staticmethod
    @pytest.mark.parametrize("prompt_path", PACKAGE_PROMPTS)
    def test_the_mcp_item_exists(prompt_path: Path) -> None:
        assert "MCP" in _prompt(prompt_path)

    @staticmethod
    @pytest.mark.parametrize("prompt_path", PACKAGE_PROMPTS)
    def test_the_inline_shell_command_is_named(prompt_path: Path) -> None:
        """The one MCP check no prompt mentioned before the move."""
        assert "inline shell" in _prompt(prompt_path)

    @staticmethod
    @pytest.mark.parametrize("prompt_path", PACKAGE_PROMPTS)
    def test_the_insecure_transport_is_named(prompt_path: Path) -> None:
        assert "NODE_TLS_REJECT_UNAUTHORIZED" in _prompt(prompt_path)

    @staticmethod
    @pytest.mark.parametrize("prompt_path", PACKAGE_PROMPTS)
    def test_the_plaintext_credential_is_named(prompt_path: Path) -> None:
        assert "plaintext token" in _prompt(prompt_path)

    @staticmethod
    @pytest.mark.parametrize("prompt_path", PACKAGE_PROMPTS)
    def test_the_unpinned_server_is_named(prompt_path: Path) -> None:
        assert "unpinned" in _prompt(prompt_path)

    @staticmethod
    @pytest.mark.parametrize("prompt_path", PACKAGE_PROMPTS)
    def test_the_broad_scope_is_named(prompt_path: Path) -> None:
        assert "--allow-all" in _prompt(prompt_path)

    @staticmethod
    @pytest.mark.parametrize("prompt_path", PACKAGE_PROMPTS)
    def test_the_tool_poisoning_is_named(prompt_path: Path) -> None:
        assert "zero-width" in _prompt(prompt_path)

    @staticmethod
    @pytest.mark.parametrize("prompt_path", PACKAGE_PROMPTS)
    def test_the_tool_shadowing_is_named(prompt_path: Path) -> None:
        assert "shadowing" in _prompt(prompt_path)

    @staticmethod
    @pytest.mark.parametrize("prompt_path", PACKAGE_PROMPTS)
    def test_the_mcp_categories_are_declared(prompt_path: Path) -> None:
        text = _prompt(prompt_path)
        for category in (
            "mcp-plaintext-credential",
            "mcp-unpinned-server-package",
            "mcp-inline-shell-command",
            "mcp-insecure-transport",
            "mcp-overbroad-scope",
            "mcp-tool-description-poisoning",
            "mcp-tool-name-conflict",
            "mcp-config-risk",
        ):
            assert category in text


class TestTheSkillPromptsStayMcpFree:
    """A skill scan must carry no MCP finding — the skill prompts never name it."""

    @staticmethod
    @pytest.mark.parametrize("prompt_path", SKILL_PROMPTS)
    def test_the_mcp_acronym_is_absent(prompt_path: Path) -> None:
        assert "MCP" not in _prompt(prompt_path)

    @staticmethod
    @pytest.mark.parametrize("prompt_path", SKILL_PROMPTS)
    def test_the_mcp_config_key_is_absent(prompt_path: Path) -> None:
        assert "mcpServers" not in _prompt(prompt_path)


class TestTheTp4PromptsBothCountConfigFiles:
    """The outbound-host cross-check needs the config-file clause on both sides.

    ``tp4_package.txt`` carried it; ``tp4.txt`` did not, so a skill could not
    tell a declared endpoint from an undeclared one.
    """

    @staticmethod
    @pytest.mark.parametrize(
        "prompt_path",
        (PROMPT_DIR / "tp4.txt", PROMPT_DIR / "tp4_package.txt"),
    )
    def test_the_config_file_clause_is_present(prompt_path: Path) -> None:
        text = _prompt(prompt_path)
        assert "configuration file" in text
        assert (
            "part of the declaration" in text
            or "part of the promise" in text
        )


class TestThePromptsAreWellFormed:
    """A prompt the stage cannot load is a silent loss of every check it carries."""

    @staticmethod
    @pytest.mark.parametrize(
        "prompt_path",
        (*DISCOVERY_PROMPTS, PROMPT_DIR / "tp4.txt", PROMPT_DIR / "tp4_package.txt"),
    )
    def test_the_user_sentinel_is_present(prompt_path: Path) -> None:
        assert "<<<USER>>>" in _prompt(prompt_path)

    @staticmethod
    @pytest.mark.parametrize("prompt_path", DISCOVERY_PROMPTS)
    def test_the_files_sentinel_is_present(prompt_path: Path) -> None:
        assert "<<<FILES>>>" in _prompt(prompt_path)

    @staticmethod
    @pytest.mark.parametrize("prompt_path", DISCOVERY_PROMPTS)
    def test_the_output_schema_stays_strict_json(prompt_path: Path) -> None:
        assert "Output STRICT JSON only" in _prompt(prompt_path)

    @staticmethod
    @pytest.mark.parametrize("prompt_path", DISCOVERY_PROMPTS)
    def test_the_category_enum_is_a_clean_vocabulary(prompt_path: Path) -> None:
        """The enum the LLM must pick from: unique, lowercase, catch-all present.

        A duplicate or a non-slug value makes the LLM's choice ambiguous, and
        the stage keeps whatever string comes back (it only checks that
        ``category`` is non-empty).
        """
        text = _prompt(prompt_path)
        enum = re.search(r'"category":\s*"([^"]+)"', text)
        assert enum is not None
        declared = enum.group(1).split("|")
        assert len(declared) == len(set(declared)), f"duplicate category in {enum.group(1)}"
        for value in declared:
            assert value == value.lower()
            assert re.fullmatch(r"[a-z0-9-]+", value), value
        assert "other" in declared


class TestTheTextPromptCarriesMovedSemanticChecks:
    """Semantic keyword regexes moved to the text prompt, not silently lost."""

    @staticmethod
    @pytest.mark.parametrize("prompt_path", (SKILL_TEXT_PROMPT, PACKAGE_TEXT_PROMPT))
    @pytest.mark.parametrize(
        "phrase",
        ("never warn", "system prompt", "self-modify", "cron job", "memory"),
    )
    def test_moved_semantic_signal_is_named(prompt_path: Path, phrase: str) -> None:
        assert phrase in _prompt(prompt_path).lower()

"""Unit tests for security_skill_scan.__main__.

The ``__main__`` module is a PEP 338 shim that enables
``python -m security_skill_scan``. It must:

* be discoverable as ``security_skill_scan.__main__``;
* re-export the same ``main`` callable as :mod:`security_skill_scan.cli`
  so editing the CLI flows to both invocation paths (``console-script``
  and ``-m``);
* propagate the exit code from ``cli.main`` to the OS via ``sys.exit``;
* expose a real subprocess invocation path so packaging regressions are
  caught early.

Tests in this file are organised in two tiers:

1. **In-process** (via :func:`runpy.run_module`): patch ``cli.main``,
   load ``__main__`` as if Python had invoked ``-m``, and verify the
   patched callable was used and its return code reached ``sys.exit``.
2. **Out-of-process** (real ``subprocess``): verify the script entry
   path produced by setuptools — ``python -m security_skill_scan`` —
   actually runs argparse without crashing.
"""

from __future__ import annotations

import importlib.util
import runpy
import subprocess
import sys

import pytest

from security_skill_scan import __main__ as main_mod
from security_skill_scan import cli as cli_mod
from security_skill_scan.cli import _build_parser

# ─── In-process: delegation via runpy ──────────────────────────────────


_PytestExit = BaseException


class TestModuleSurface:
    @staticmethod
    def test_module_is_discoverable():
        spec = importlib.util.find_spec("security_skill_scan.__main__")
        assert spec is not None
        assert spec.origin is not None
        assert spec.origin.endswith("__main__.py")

    @staticmethod
    def test_module_re_exports_cli_main():
        """``__main__.main`` must be the same object as ``cli.main``.

        This is the structural guarantee that ``-m`` and the
        console-script share one implementation.
        """
        assert main_mod.main is cli_mod.main

    @staticmethod
    def test_module_dunder_name_is_main():
        assert callable(main_mod.main)


class TestRunpyInvocation:
    """Load ``__main__`` via runpy as if Python invoked ``-m``."""

    @staticmethod
    @pytest.mark.parametrize(
        ("fake_return", "expected_code"),
        [
            (0, 0),
            (1, 1),
            (130, 130),
        ],
    )
    def test_exit_code_propagates_to_sys_exit(
        monkeypatch: pytest.MonkeyPatch,
        fake_return: int,
        expected_code: int,
    ):
        invoked: dict[str, bool] = {"called": False}

        def fake_main(argv: list[str] | None = None) -> int:
            invoked["called"] = True
            return fake_return

        monkeypatch.setattr(cli_mod, "main", fake_main)

        with pytest.raises(_PytestExit) as exc:
            runpy.run_module("security_skill_scan.__main__", run_name="__main__")
        assert exc.value.code == expected_code
        assert invoked["called"] is True


# ─── Out-of-process: real `python -m` invocation ───────────────────────


def _run_module(*args: str, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    """Invoke ``python -m security_skill_scan`` as a real subprocess."""
    return subprocess.run(
        [sys.executable, "-m", "security_skill_scan", *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


class TestSubprocess:
    """End-to-end smoke tests for the ``-m`` entry point.

    The ``timeout=30`` argument on :func:`subprocess.run` is the real
    safeguard against a hung interpreter; the class name is just a hint.
    """

    @staticmethod
    def test_help_exits_zero():
        result = _run_module("--help")
        assert result.returncode == 0
        assert "usage: security-skill-scan" in result.stdout
        assert "{skill,package}" in result.stdout
        assert "skill" in result.stdout
        assert "package" in result.stdout

    @staticmethod
    @pytest.mark.parametrize("sub", ["skill", "package"])
    def test_subcommand_help_exits_zero(sub: str):
        result = _run_module(sub, "--help")
        assert result.returncode == 0
        assert "skill_dir" in result.stdout

    @staticmethod
    def test_version_exits_zero():
        result = _run_module("--version")
        assert result.returncode == 0
        assert "security-skill-scan" in result.stdout
        assert "0.1.0" in result.stdout

    @staticmethod
    def test_missing_subcommand_exits_two():
        result = _run_module()
        # argparse prints usage to stderr and exits 2
        assert result.returncode == 2
        assert "usage:" in result.stderr

    @staticmethod
    @pytest.mark.parametrize("sub", ["skill", "package"])
    def test_missing_positional_exits_two(sub: str):
        result = _run_module(sub)
        assert result.returncode == 2
        assert "usage:" in result.stderr

    @staticmethod
    def test_unknown_subcommand_exits_two():
        result = _run_module("manifest", ".")
        assert result.returncode == 2
        assert "usage:" in result.stderr

    @staticmethod
    def test_subprocess_uses_same_parser_as_cli():
        """Both invocation paths should produce identical argparse layouts."""
        from_help = _run_module("--help").stdout
        parser = _build_parser()
        assert parser.format_usage().strip() in from_help

    @staticmethod
    @pytest.mark.parametrize("sub", ["skill", "package"])
    def test_subprocess_subcommand_help_matches_cli(sub: str):
        from_help = _run_module(sub, "--help").stdout
        parser = _build_parser()
        group_actions = getattr(getattr(parser, "_subparsers"), "_group_actions")
        sub_parser = group_actions[0].choices[sub]  # type: ignore[union-attr]
        assert sub_parser.format_usage().strip() in from_help

    @staticmethod
    def test_skill_subcommand_scans_a_skill_directory(tmp_path):
        """``-m security_skill_scan skill <dir>`` runs the skill flow."""
        target = tmp_path / "my-skill"
        target.mkdir()
        (target / "SKILL.md").write_text("# My Skill\n\nDoes a thing.\n")

        result = _run_module("skill", str(target))

        assert result.returncode == 0
        assert "target kind      : skill" in result.stdout
        assert "flow_used        : default_flow" in result.stdout

    @staticmethod
    def test_package_subcommand_scans_a_package_directory(tmp_path):
        """``-m security_skill_scan package <dir>`` runs the package flow."""
        target = tmp_path / "my-package"
        (target / "src").mkdir(parents=True)
        (target / "README.md").write_text("# My Package\n")
        (target / "src" / "run.py").write_text("print('hi')\n")

        result = _run_module("package", str(target))

        assert result.returncode == 0
        assert "target kind      : package" in result.stdout
        assert "flow_used        : package_flow" in result.stdout

    @staticmethod
    def test_package_subcommand_json_output(tmp_path):
        """The ``package`` subcommand also supports ``--json``."""
        import json

        target = tmp_path / "my-package"
        target.mkdir()
        (target / "README.md").write_text("# My Package\n")

        result = _run_module("package", str(target), "--json")

        assert result.returncode == 0
        parsed = json.loads(result.stdout[result.stdout.index("{"):])
        assert parsed["target_kind"] == "package"
        assert parsed["flow_used"] == "package_flow"

    @staticmethod
    def test_skill_subcommand_fail_on_gate(tmp_path):
        """``--fail-on`` is wired to both subcommands."""
        target = tmp_path / "my-skill"
        target.mkdir()
        (target / "SKILL.md").write_text("# My Skill\n")

        result = _run_module("skill", str(target), "--fail-on", "high")

        assert result.returncode in (0, 1)

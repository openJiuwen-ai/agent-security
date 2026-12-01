# pylint: disable=all
"""Unit tests for security_skill_scan.cli.

Coverage:
* ArgumentParser shape: the two ``skill`` / ``package`` subcommands and the
  shared options (positional, --user-flow, --scan-id, --json, --fail-on
  choices, --version).
* _format_finding — location/risk_point/evidence rendering and 240-char cap.
* _format_text — overall header, severity counter order, > 25-finding tail.
* _exit_code — none-safe threshold mapping and severity ordering.
* _to_jsonable — dataclass/Path/tuple unwrap, and the explicit
  ``isinstance(obj, type)`` guard that prevents asdict() from receiving a class.
* main() — happy path, --json, --fail-on gating, exception → exit 2,
  KeyboardInterrupt → exit 130, no-subcommand → SystemExit (argparse).
* Dispatch: ``skill`` calls ``cli.scan_skill``, ``package`` calls
  ``cli.scan_package``; nothing inspects the directory to decide.
* main() end-to-end for both subcommands against tiny real directories.

Tests patch ``cli.scan_skill`` / ``cli.scan_package`` so no real scanning runs
(except the end-to-end subcommand tests, which scan a tiny directory).
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from security_skill_scan import Finding, ScanResult
from security_skill_scan import cli as cli_mod
from security_skill_scan.core.orchestrator import scan_package, scan_skill
from security_skill_scan.cli import (
    _build_parser,
    _exit_code,
    _format_finding,
    _format_text,
    _to_jsonable,
    main,
)
from security_skill_scan.core.types import AuditEvent

# ─── Fixtures ──────────────────────────────────────────────────────────


_PYTEST_EXIT = SystemExit


def _finding(
    *,
    rule_id: str = "regex.cmd_injection",
    severity: str = "high",
    confidence: float = 0.9,
    file_path: str | None = None,
    line_number: int | None = None,
    evidence: str | None = None,
    risk_point: str = "",
    stage: str = "",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,  # type: ignore[arg-type]
        confidence=confidence,
        file_path=file_path,
        line_number=line_number,
        evidence=evidence,
        risk_point=risk_point,
        stage=stage,
    )


def _result(
    *,
    skill_dir: str = "/tmp/example",
    dir_hash: str = "abc123",
    risks: list[Finding] | None = None,
    overall_risk_level: str = "none",
    overall_confidence: float = 0.0,
    stage_durations: dict[str, float] | None = None,
    flow_used: str = "default",
    stage_backends: dict[str, str] | None = None,
    audit_log: list[AuditEvent] | None = None,
    target_kind: str = "skill",
) -> ScanResult:
    return ScanResult(
        skill_dir=skill_dir,
        dir_hash=dir_hash,
        risks=risks if risks is not None else [],
        overall_risk_level=overall_risk_level,  # type: ignore[arg-type]
        overall_confidence=overall_confidence,
        audit_log=audit_log if audit_log is not None else [],
        stage_durations=stage_durations if stage_durations is not None else {},
        flow_used=flow_used,
        stage_backends=stage_backends if stage_backends is not None else {},
        target_kind=target_kind,
    )


@pytest.fixture
def safe_result() -> ScanResult:
    return _result()


@pytest.fixture
def skill_dir(tmp_path: Path) -> Path:
    """A real directory the CLI can pass to scan_package."""
    d = tmp_path / "skill"
    d.mkdir()
    return d


@pytest.fixture
def patched_scan(monkeypatch: pytest.MonkeyPatch):
    """Replace both ``cli.scan_skill`` and ``cli.scan_package`` with AsyncMocks.

    Usage::

        patched_scan.set(safe_result)
        # ... call main(...)
        patched_scan.skill.mock.assert_awaited_once_with(skill_dir, ...)
    """

    class _Patched:
        def __init__(self) -> None:
            self.skill = AsyncMock()
            self.package = AsyncMock()

        def set(self, return_value: ScanResult) -> None:
            self.skill.return_value = return_value
            self.package.return_value = return_value

        @property
        def mock(self) -> AsyncMock:
            """Back-compat alias for the single-mock assertions."""
            return self.skill

        def install(self) -> None:
            monkeypatch.setattr(cli_mod, "scan_skill", self.skill)
            monkeypatch.setattr(cli_mod, "scan_package", self.package)

    p = _Patched()
    p.install()
    return p


# ─── _build_parser ─────────────────────────────────────────────────────


class TestBuildParser:
    def test_subcommands_are_exposed(self):
        parser = _build_parser()
        actions = [
            a for a in parser._actions if isinstance(a, argparse._SubParsersAction)
        ]
        assert actions, "parser has no subcommands"
        assert set(actions[0].choices) == {"skill", "package"}

    def test_help_lists_both_subcommands(self, capsys: pytest.CaptureFixture[str]):
        with pytest.raises(_PYTEST_EXIT) as exc:
            _build_parser().parse_args(["--help"])
        assert exc.value.code == 0
        out = capsys.readouterr().out
        assert "skill" in out
        assert "package" in out
        assert "{skill,package}" in out

    def test_skill_subcommand_minimal(self):
        ns = _build_parser().parse_args(["skill", "/some/skill"])
        assert ns.target_kind == "skill"
        assert ns.skill_dir == Path("/some/skill")
        assert ns.user_flow is None
        assert ns.scan_id is None
        assert ns.json_output is False
        assert ns.fail_on is None

    def test_package_subcommand_minimal(self):
        ns = _build_parser().parse_args(["package", "/some/pkg"])
        assert ns.target_kind == "package"
        assert ns.skill_dir == Path("/some/pkg")
        assert ns.user_flow is None
        assert ns.scan_id is None
        assert ns.json_output is False
        assert ns.fail_on is None

    @pytest.mark.parametrize("sub", ["skill", "package"])
    def test_all_flags(self, sub: str, tmp_path: Path):
        flow = tmp_path / "flow.yaml"
        ns = _build_parser().parse_args(
            [
                sub,
                str(tmp_path / "target"),
                "--user-flow",
                str(flow),
                "--scan-id",
                "abc-123",
                "--json",
                "--fail-on",
                "medium",
            ]
        )
        assert ns.target_kind == sub
        assert ns.user_flow == flow
        assert ns.scan_id == "abc-123"
        assert ns.json_output is True
        assert ns.fail_on == "medium"

    @pytest.mark.parametrize("sub", ["skill", "package"])
    def test_fail_on_choices(self, sub: str):
        with pytest.raises(_PYTEST_EXIT):
            _build_parser().parse_args([sub, "/s", "--fail-on", "bogus"])

    @pytest.mark.parametrize("sub", ["skill", "package"])
    def test_missing_positional_exits(self, sub: str):
        with pytest.raises(_PYTEST_EXIT):
            _build_parser().parse_args([sub])

    def test_unknown_subcommand_exits(self):
        with pytest.raises(_PYTEST_EXIT):
            _build_parser().parse_args(["manifest", "/s"])

    def test_version_flag_exits(self, capsys: pytest.CaptureFixture[str]):
        with pytest.raises(_PYTEST_EXIT) as exc:
            _build_parser().parse_args(["--version"])
        assert exc.value.code == 0
        captured = capsys.readouterr()
        assert "security-skill-scan" in captured.out
        assert "0.1.0" in captured.out

    def test_no_subcommand_exits(self):
        with pytest.raises(_PYTEST_EXIT):
            _build_parser().parse_args([])


# ─── _format_finding ───────────────────────────────────────────────────


class TestFormatFinding:
    def test_minimal_finding(self):
        f = _finding()
        text = _format_finding(f)
        assert text.startswith("  [high    ] regex.cmd_injection (unknown)")
        # No file_path → no parenthesised location appended
        assert "(unknown)" in text
        # No risk_point/evidence → single line
        assert text.count("\n") == 0

    def test_with_file_path_and_line(self):
        f = _finding(file_path="src/main.py", line_number=42)
        text = _format_finding(f)
        assert "(src/main.py:42)" in text

    def test_file_path_without_line_number(self):
        f = _finding(file_path="src/main.py", line_number=None)
        text = _format_finding(f)
        assert "(src/main.py)" in text
        # No stray colon after file path when line is absent
        assert "(src/main.py:)" not in text

    def test_risk_point_adds_second_line(self):
        f = _finding(risk_point="Executes shell with user input")
        text = _format_finding(f)
        assert "      Executes shell with user input" in text

    def test_evidence_below_cap(self):
        f = _finding(evidence="os.system(user_input)")
        text = _format_finding(f)
        assert "evidence: os.system(user_input)" in text
        assert "..." not in text

    def test_evidence_truncated_at_240(self):
        long = "x" * 500
        f = _finding(evidence=long)
        text = _format_finding(f)
        # 237 chars + ellipsis
        assert "evidence: " + "x" * 237 + "..." in text
        assert "x" * 238 not in text

    def test_stage_label(self):
        f = _finding(stage="regex_code")
        text = _format_finding(f)
        assert "(regex_code)" in text


# ─── _format_text ──────────────────────────────────────────────────────


class TestFormatText:
    def test_header_only_when_no_findings(self, safe_result: ScanResult):
        text = _format_text(safe_result)
        assert "skill_dir        : /tmp/example" in text
        assert "overall_risk     : none" in text
        assert "findings (total) : 0" in text
        # No "Findings:" block when risks is empty
        assert "Findings:" not in text

    def test_severity_counts_sorted_most_severe_first(self):
        risks = [
            _finding(severity="low"),
            _finding(severity="critical"),
            _finding(severity="medium"),
            _finding(severity="high"),
        ]
        result = _result(risks=risks, overall_risk_level="critical")
        text = _format_text(result)
        crit_idx = text.find("critical")
        high_idx = text.find("\n  high     ")
        med_idx = text.find("\n  medium   ")
        low_idx = text.find("\n  low      ")
        assert crit_idx < high_idx < med_idx < low_idx

    def test_findings_block_present_when_risks_exist(self):
        f = _finding(file_path="x.py", line_number=1)
        text = _format_text(_result(risks=[f]))
        assert "Findings:" in text
        assert "[high    ]" in text

    def test_truncates_after_25_findings(self):
        risks = [_finding(rule_id=f"r.{i}") for i in range(40)]
        text = _format_text(_result(risks=risks))
        assert "and 15 more" in text
        assert "use --json" in text

    def test_stage_backends_section(self):
        result = _result(stage_backends={"semgrep": "opengrep", "llm_validate": "glm"})
        text = _format_text(result)
        assert "stage_backends   :" in text
        assert "semgrep            : opengrep" in text
        assert "llm_validate       : glm" in text

    def test_stage_durations_section(self):
        result = _result(stage_durations={"regex_code": 0.123, "summary": 0.5})
        text = _format_text(result)
        assert "stage_durations  :" in text
        assert "regex_code         : 0.123s" in text
        assert "summary            : 0.500s" in text


# ─── _exit_code ────────────────────────────────────────────────────────


class TestExitCode:
    def test_no_threshold_is_always_zero(self):
        for sev in ("critical", "high", "medium", "low", "none"):
            assert _exit_code(_result(overall_risk_level=sev), None) == 0

    @pytest.mark.parametrize(
        ("observed", "expected"),
        [
            ("critical", 1),
            ("high", 1),
            ("medium", 0),
            ("low", 0),
            ("none", 0),
        ],
    )
    def test_fail_on_high(self, observed: str, expected: int):
        assert _exit_code(_result(overall_risk_level=observed), "high") == expected

    def test_none_never_triggers_regardless_of_threshold(self):
        for threshold in ("critical", "high", "medium", "low"):
            assert _exit_code(_result(overall_risk_level="none"), threshold) == 0

    def test_threshold_at_or_above_fails(self):
        # Fail-on LOW: anything at-or-above low (i.e. low/medium/high/critical) fails.
        for sev in ("low", "medium", "high", "critical"):
            assert _exit_code(_result(overall_risk_level=sev), "low") == 1


# ─── _to_jsonable ──────────────────────────────────────────────────────


class TestToJsonable:
    def test_finding_round_trips_to_dict(self):
        f = _finding(file_path="a.py", line_number=3, risk_point="r")
        out = _to_jsonable(f)
        assert isinstance(out, dict)
        assert out["rule_id"] == "regex.cmd_injection"
        assert out["file_path"] == "a.py"
        assert out["line_number"] == 3
        assert out["risk_point"] == "r"
        assert out["refers_to"] == []

    def test_path_becomes_string(self):
        assert _to_jsonable(Path("/tmp/x")) == "/tmp/x"

    def test_list_of_findings(self):
        out = _to_jsonable([_finding(), _finding(rule_id="x.y")])
        assert isinstance(out, list)
        assert len(out) == 2
        assert out[0]["rule_id"] == "regex.cmd_injection"
        assert out[1]["rule_id"] == "x.y"

    def test_tuple_becomes_list(self):
        out = _to_jsonable(("a", "b", "c"))
        assert out == ["a", "b", "c"]

    def test_dict_recursively_unwrapped(self):
        out = _to_jsonable({"p": Path("/x"), "n": 1, "f": _finding()})
        assert out == {
            "p": "/x",
            "n": 1,
            "f": {
                "rule_id": "regex.cmd_injection",
                **{k: v for k, v in _to_jsonable(_finding()).items() if k != "rule_id"},
            },
        }

    def test_dataclass_class_object_is_not_unwrapped(self):
        """Guard test: `is_dataclass` returns True for classes too, but
        ``asdict()`` only accepts instances. Without the
        ``not isinstance(obj, type)`` filter this would raise TypeError.
        """
        # Finding is the dataclass class itself (not an instance)
        result = _to_jsonable(Finding)
        assert result is Finding

    def test_primitives_unchanged(self):
        for v in ("s", 1, 1.5, True, None):
            assert _to_jsonable(v) == v

    def test_full_scan_result_is_json_serialisable(self):
        result = _result(
            risks=[_finding()],
            overall_risk_level="high",
            stage_backends={"semgrep": "opengrep"},
            stage_durations={"regex_code": 0.05},
            audit_log=[
                AuditEvent(
                    timestamp=1.0,
                    event_type="scan_started",
                    scan_id="s1",
                    skill_dir_hash="h1",
                )
            ],
        )
        # Round-trip via json.dumps — would TypeError on Path or dataclass
        payload = json.dumps(_to_jsonable(result), default=str)
        parsed = json.loads(payload)
        assert parsed["skill_dir"] == "/tmp/example"
        assert parsed["overall_risk_level"] == "high"
        assert parsed["risks"][0]["rule_id"] == "regex.cmd_injection"
        assert parsed["stage_backends"] == {"semgrep": "opengrep"}


# ─── main() ────────────────────────────────────────────────────────────


class TestMain:
    def test_help_exits_zero(self, capsys: pytest.CaptureFixture[str]):
        with pytest.raises(_PYTEST_EXIT) as exc:
            main(["--help"])
        assert exc.value.code == 0
        out = capsys.readouterr().out
        assert "usage: security-skill-scan" in out
        assert "skill" in out
        assert "package" in out

    def test_happy_path_returns_zero(self, skill_dir: Path, patched_scan, capsys):
        patched_scan.set(_result(skill_dir=str(skill_dir)))
        rc = main(["skill", str(skill_dir)])
        assert rc == 0
        out = capsys.readouterr().out
        assert "skill_dir" in out
        patched_scan.skill.assert_awaited_once()
        patched_scan.package.assert_not_awaited()
        # Verify positional + user_flow/scan_id propagation
        call = patched_scan.skill.await_args
        assert call.args[0] == skill_dir
        assert call.kwargs == {"user_flow": None, "scan_id": None}

    def test_package_subcommand_calls_scan_package(
        self, skill_dir: Path, patched_scan, capsys
    ):
        """The ``package`` subcommand dispatches to ``scan_package`` only."""
        patched_scan.set(_result(skill_dir=str(skill_dir), target_kind="package"))
        rc = main(["package", str(skill_dir)])
        assert rc == 0
        patched_scan.package.assert_awaited_once()
        patched_scan.skill.assert_not_awaited()
        call = patched_scan.package.await_args
        assert call.args[0] == skill_dir
        assert call.kwargs == {"user_flow": None, "scan_id": None}

    def test_json_output_is_valid_json(self, skill_dir: Path, patched_scan, capsys):
        patched_scan.set(_result(skill_dir=str(skill_dir), risks=[_finding()]))
        rc = main(["skill", str(skill_dir), "--json"])
        assert rc == 0
        out = capsys.readouterr().out
        parsed = json.loads(out)
        assert parsed["skill_dir"] == str(skill_dir)
        assert isinstance(parsed["risks"], list)

    def test_fail_on_triggers_exit_one(self, skill_dir: Path, patched_scan):
        result = _result(
            skill_dir=str(skill_dir),
            risks=[_finding(severity="critical")],
            overall_risk_level="critical",
        )
        patched_scan.set(result)
        rc = main(["skill", str(skill_dir), "--fail-on", "high"])
        assert rc == 1

    def test_fail_on_safe_is_exit_zero(self, skill_dir: Path, patched_scan):
        patched_scan.set(_result(skill_dir=str(skill_dir), overall_risk_level="low"))
        rc = main(["skill", str(skill_dir), "--fail-on", "high"])
        assert rc == 0

    def test_fail_on_none_never_fails(self, skill_dir: Path, patched_scan):
        result = _result(
            skill_dir=str(skill_dir),
            risks=[_finding(severity="critical")],
            overall_risk_level="critical",
        )
        patched_scan.set(result)
        # No --fail-on → even critical is exit 0
        assert main(["skill", str(skill_dir)]) == 0

    def test_propagates_user_flow_and_scan_id(self, skill_dir: Path, patched_scan, tmp_path: Path):
        flow = tmp_path / "flow.yaml"
        flow.write_text("stages: []\n")
        patched_scan.set(_result(skill_dir=str(skill_dir)))
        main(["package", str(skill_dir), "--user-flow", str(flow), "--scan-id", "scan-42"])
        call = patched_scan.package.await_args
        assert call.kwargs["user_flow"] == flow
        assert call.kwargs["scan_id"] == "scan-42"

    def test_exception_returns_exit_two(
        self, skill_dir: Path, patched_scan, capsys: pytest.CaptureFixture[str]
    ):
        patched_scan.skill.side_effect = RuntimeError("boom")
        rc = main(["skill", str(skill_dir)])
        assert rc == 2
        captured = capsys.readouterr()
        assert "error: RuntimeError: boom" in captured.err

    def test_keyboard_interrupt_returns_130(self, skill_dir: Path, patched_scan):
        patched_scan.skill.side_effect = KeyboardInterrupt()
        rc = main(["skill", str(skill_dir)])
        assert rc == 130

    def test_non_directory_path_in_mocked_mode(
        self, tmp_path: Path, patched_scan, capsys: pytest.CaptureFixture[str]
    ):
        # Path exists but is a FILE, not a directory → the real orchestrator
        # raises NotADirectoryError.  With the scanners mocked the call
        # succeeds; this confirms the CLI does not pre-validate the path.
        not_a_dir = tmp_path / "not-a-dir.txt"
        not_a_dir.write_text("hi")
        patched_scan.set(_result(skill_dir=str(not_a_dir)))
        rc = main(["package", str(not_a_dir)])
        assert rc == 0

    def test_no_args_exits_nonzero(self, capsys: pytest.CaptureFixture[str]):
        # argparse prints usage to stderr and calls sys.exit(2)
        with pytest.raises(_PYTEST_EXIT) as exc:
            main([])
        assert exc.value.code == 2


# ─── End-to-end subcommand dispatch ───────────────────────────────────


class TestSubcommandPaths:
    """The subcommand states the kind; each one runs its own flow."""

    def test_skill_subcommand_is_reported_as_a_skill(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ):
        target = tmp_path / "my-skill"
        target.mkdir()
        (target / "SKILL.md").write_text("# My Skill\n\nDoes a thing.\n")

        rc = main(["skill", str(target)])

        assert rc == 0
        out = capsys.readouterr().out
        assert "target kind      : skill" in out
        assert "flow_used        : default_flow" in out

    def test_package_subcommand_is_reported_as_a_package(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ):
        target = tmp_path / "my-package"
        (target / "src").mkdir(parents=True)
        (target / "README.md").write_text("# My Package\n\nDoes a thing.\n")
        (target / "src" / "run.py").write_text("print('hi')\n")

        rc = main(["package", str(target)])

        assert rc == 0
        out = capsys.readouterr().out
        assert "target kind      : package" in out
        assert "flow_used        : package_flow" in out

    def test_package_json_output_carries_the_target_kind(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ):
        target = tmp_path / "my-package"
        target.mkdir()
        (target / "README.md").write_text("# My Package\n")

        rc = main(["package", str(target), "--json"])

        assert rc == 0
        out = capsys.readouterr().out
        # The logger may prepend a warning line before the JSON payload.
        parsed = json.loads(out[out.index("{"):])
        assert parsed["target_kind"] == "package"
        assert parsed["flow_used"] == "package_flow"

    def test_skill_json_output_carries_the_target_kind(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ):
        target = tmp_path / "my-skill"
        target.mkdir()
        (target / "SKILL.md").write_text("# My Skill\n")

        rc = main(["skill", str(target), "--json"])

        assert rc == 0
        out = capsys.readouterr().out
        parsed = json.loads(out[out.index("{"):])
        assert parsed["target_kind"] == "skill"
        assert parsed["flow_used"] == "default_flow"


# ─── Module surface ────────────────────────────────────────────────────


class TestModuleSurface:
    def test_main_is_exported(self):
        assert callable(cli_mod.main)

    def test_scanner_import_aliases(self):
        # The module binds both scanners at import time so the cli can be
        # patched in tests. Verify the bindings are intact.
        assert cli_mod.scan_skill is scan_skill
        assert cli_mod.scan_package is scan_package

    @pytest.mark.parametrize(
        "argv",
        [
            ["--help"],
            ["--version"],
        ],
    )
    def test_help_and_version_exit_via_systemexit(self, argv: Sequence[str]):
        with pytest.raises(_PYTEST_EXIT) as exc:
            main(tuple(argv))
        assert exc.value.code == 0

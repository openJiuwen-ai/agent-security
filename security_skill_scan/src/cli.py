"""Console-script entry point for security_skill_scan.

Registered as ``security-skill-scan`` in ``pyproject.toml [project.scripts]``.
Provides a thin argparse layer over the two public entry points,
:func:`security_skill_scan.scan_skill` and
:func:`security_skill_scan.scan_package`, for terminal and CI use.

There are two **subcommands**, and the subcommand is the caller's declaration
of the target kind — nothing is auto-detected::

    security-skill-scan skill   ./my-skill          # skill flow   (default_flow)
    security-skill-scan package ./my-tool-package   # package flow (package_flow)

Usage::

    security-skill-scan skill ./examples/clean_skill
    security-skill-scan package ./my-tool-package
    security-skill-scan skill ./my-skill --user-flow ./my_flow.yaml --json
    security-skill-scan skill ./my-skill --fail-on high   # CI gate

Exit codes:

* ``0`` — scan completed; under ``--fail-on LEVEL``, the overall risk is below
  the threshold (or ``"none"``).
* ``1`` — scan completed and exceeded ``--fail-on LEVEL``.
* ``2`` — scan aborted (bad args, missing dir, flow error, unexpected
  exception). The error is printed on stderr.
"""

from __future__ import annotations

import argparse
import asyncio
import dataclasses
import json
import logging
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from security_skill_scan import Finding, ScanResult
from security_skill_scan.core.logging import configure_logging
from security_skill_scan.core.orchestrator import scan_package, scan_skill
from security_skill_scan.core.types import TARGET_KIND_PACKAGE, TARGET_KIND_SKILL

__all__ = ["main"]


def _write_stream(stream, text: str) -> None:
    """Write *text* plus a newline to *stream* through logging."""
    output = logging.getLogger("security_skill_scan.cli.output")
    output.handlers.clear()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s"))
    output.addHandler(handler)
    output.setLevel(logging.INFO)
    output.propagate = False
    output.info(text)


# Index 0 = most severe. Used by --fail-on and pretty-text layout.
_SEVERITY_ORDER = ["critical", "high", "medium", "low", "none"]
"""Severity ordering, most severe first. Used for :attr:`_exit_code`."""

_VERSION = "0.1.0"
"""Mirrors ``pyproject.toml`` project version. Keep in sync."""

_SUBCOMMANDS: dict[str, str] = {
    TARGET_KIND_SKILL: "Scan a SKILL directory (SKILL.md declaration, default_flow).",
    TARGET_KIND_PACKAGE: "Scan a tool PACKAGE directory (README.md, package_flow).",
}
"""Subcommand name → one-line help. The name *is* the kind declaration."""


def _add_scan_arguments(sub: argparse.ArgumentParser) -> None:
    """Attach the shared scan options and the ``skill_dir`` positional.

    Args:
        sub: The subcommand parser to populate.
    """
    sub.add_argument(
        "skill_dir",
        type=Path,
        help="Path to the directory to scan.",
    )
    sub.add_argument(
        "--user-flow",
        type=Path,
        default=None,
        help="Optional path to a user_flow.yaml overriding the default DAG.",
    )
    sub.add_argument(
        "--scan-id",
        default=None,
        help="Optional custom scan ID (default: auto-generated UUID4).",
    )
    sub.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit the full ScanResult as JSON instead of pretty text.",
    )
    sub.add_argument(
        "--fail-on",
        choices=_SEVERITY_ORDER,
        default=None,
        metavar="LEVEL",
        help=(
            "Exit non-zero if the overall risk level is at or above LEVEL. "
            "Choices: %(choices)s. Risk level 'none' never triggers a "
            "non-zero exit. Useful in CI to gate on findings."
        ),
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="security-skill-scan",
        description=(
            "Scan a skill or a tool package directory and print the overall "
            "risk level plus per-finding details. The subcommand states the "
            "target kind explicitly: 'skill' runs the skill flow "
            "(default_flow.yaml), 'package' runs the package flow "
            "(package_flow.yaml). Nothing is auto-detected."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {_VERSION}",
    )
    sub = parser.add_subparsers(dest="target_kind", metavar="{skill,package}")
    sub.required = True
    for kind, help_text in _SUBCOMMANDS.items():
        _add_scan_arguments(sub.add_parser(kind, help=help_text, description=help_text))
    return parser


def _format_finding(finding: Finding) -> str:
    """Format one Finding for the pretty-text summary block."""
    location = ""
    if finding.file_path:
        location = f"  ({finding.file_path}"
        if finding.line_number is not None:
            location += f":{finding.line_number}"
        location += ")"
    text = f"  [{finding.severity:<8}] {finding.rule_id} ({finding.stage or 'unknown'}){location}"
    if finding.risk_point:
        text += f"\n      {finding.risk_point}"
    if finding.evidence:
        snippet = finding.evidence
        if len(snippet) > 240:
            snippet = snippet[:237] + "..."
        text += f"\n      evidence: {snippet}"
    return text


def _format_text(result: ScanResult) -> str:
    """Render ``ScanResult`` as concise, human-readable text."""
    by_severity = Counter(f.severity for f in result.risks)
    lines = [
        f"skill_dir        : {result.skill_dir}",
        f"status           : {result.status}",
        f"dir_hash         : {result.dir_hash}",
        f"target kind      : {result.target_kind}",
        f"overall_risk     : {result.overall_risk_level}",
        f"confidence       : {result.overall_confidence:.4f}",
        f"findings (total) : {len(result.risks)}",
    ]
    if result.error:
        lines.append(f"error            : {result.error}")
    for sev in _SEVERITY_ORDER:
        count = by_severity.get(sev)
        if count:
            lines.append(f"  {sev:<8} : {count}")
    lines.append(f"flow_used        : {result.flow_used}")
    if result.stage_backends:
        lines.append("stage_backends   :")
        for stage, backend in sorted(result.stage_backends.items()):
            lines.append(f"  {stage:<18} : {backend}")
    if result.stage_durations:
        lines.append("stage_durations  :")
        for stage, secs in sorted(result.stage_durations.items()):
            lines.append(f"  {stage:<18} : {secs:.3f}s")

    if result.risks:
        lines.append("")
        lines.append("Findings:")
        for finding in result.risks[:25]:
            lines.append(_format_finding(finding))
        if len(result.risks) > 25:
            lines.append(f"  ... and {len(result.risks) - 25} more (use --json for the full list)")

    return "\n".join(lines)


def _exit_code(result: ScanResult, fail_on: str | None) -> int:
    """Map overall risk level to a process exit code under ``--fail-on``.

    ``overall_risk_level == "none"`` is treated as safe regardless of threshold.
    A failed scan is an aborted scan, so it returns exit code 2 before any
    risk-threshold comparison.
    """
    if result.status == "failed":
        return 2
    if fail_on is None or result.overall_risk_level == "none":
        return 0
    threshold = _SEVERITY_ORDER.index(fail_on)
    observed = _SEVERITY_ORDER.index(result.overall_risk_level)
    return 1 if observed <= threshold else 0


def _to_jsonable(obj: Any) -> Any:
    """Recursively convert dataclasses / Paths to JSON-serialisable primitives."""
    # `is_dataclass` is True for both classes and instances; asdict() only
    # accepts instances, so filter out the class case explicitly.
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {k: _to_jsonable(v) for k, v in dataclasses.asdict(obj).items()}
    if isinstance(obj, dict):
        return {k: _to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_to_jsonable(v) for v in obj]
    if isinstance(obj, Path):
        return str(obj)
    return obj


async def _run(args: argparse.Namespace) -> ScanResult:
    """Dispatch to the scanner named by the subcommand."""
    scanner = scan_skill if args.target_kind == TARGET_KIND_SKILL else scan_package
    return await scanner(
        args.skill_dir,
        user_flow=args.user_flow,
        scan_id=args.scan_id,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Console-script entry. See module docstring for usage and exit codes."""
    args = _build_parser().parse_args(argv)
    # Keep stdout reserved for the scan payload (``--json`` is often parsed
    # by CI).  Stage warnings/structured logs must go to stderr.
    configure_logging()
    try:
        result = asyncio.run(_run(args))
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # CLI converts any failure into exit 2
        _write_stream(sys.stderr, f"error: {type(exc).__name__}: {exc}")
        return 2

    if args.json_output:
        _write_stream(sys.stdout, json.dumps(_to_jsonable(result), indent=2, default=str))
    else:
        _write_stream(sys.stdout, _format_text(result))

    return _exit_code(result, args.fail_on)


if __name__ == "__main__":
    sys.exit(main())

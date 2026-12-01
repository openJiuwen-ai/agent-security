"""File integrity stage — coverage-gap reporter.

§coverage: this stage reports **only** what the other stages could not
scan.  Every finding it emits says "this content never reached a
content scanner", which is a statement about the *scan*, not about the
target's behaviour.  Content-level risks are the other stages' job:
``regex_code`` / ``regex_txt`` / ``semgrep`` match patterns,
``llm_discovery_code`` / ``llm_discovery_text`` reason about semantics
(prompts carry the detection items), and ``llm_tp4`` cross-checks the
declaration against the code.

Three gaps are reported:

  1. Symlink escape — a symlink whose target resolves outside the target
     directory.  The content behind it is never read, so no content
     scanner can see it.  Direct critical finding
     (``file_integrity.symlink_escape``, confidence 1.0).
  2. Unknown extension — a file whose extension is neither CODE nor TEXT
     (e.g. ``.php``/``.ps1``/``.elf``).  Its bytes never enter
     ``ctx.chunks``, so every content scanner skips it.  Direct
     low-severity finding (``file_integrity.unknown_extension``,
     confidence 0.3).
  3. Nested archive depth — an archive nested past the unpack limit,
     whose content therefore stays unread.  Direct high-severity finding
     (``file_integrity.nested_archive_depth``, confidence 0.6).

All three read only metadata already collected in ``ctx.files`` and
``ctx.excluded_files``; neither path re-stats the filesystem.  A file that
is *both* an escaping symlink and an unknown extension is reported once,
as the (more severe) symlink escape, so the report does not double-count
it.

The findings are direct verdicts (no ``verdict`` set): a coverage gap is
a fact about what was scanned, so a misfiring validator must not be able
to suppress it.  They reach ``summary`` directly, bypassing the validator
chain — see ``configs/summary.yaml``'s ``integrity`` bucket.
"""

from __future__ import annotations

from typing import Any, ClassVar

from security_skill_scan.core.logging import get_logger
from security_skill_scan.core.stages import SyncStage, UpstreamFindings
from security_skill_scan.core.types import Finding, SkillContext
from security_skill_scan.readers._archives import ARCHIVE_EXTENSIONS
from security_skill_scan.readers._extensions import CODE_EXTENSIONS, TEXT_EXTENSIONS

log = get_logger(__name__)

#: ``evidence`` is documented as <=500 characters (see ``core/types.py``).
_MAX_EVIDENCE_CHARS = 500

#: Binary artifacts the package format itself defines.  Every package that
#: ships an icon ships an ``icon.png``, so reporting it on each scan says
#: nothing and trains the reader to ignore this check.
_KNOWN_PACKAGE_ARTIFACTS: frozenset[str] = frozenset({"icon.png"})


def _truncate(text: str) -> str:
    """Clamp *text* to the documented ``evidence`` length budget."""
    if len(text) <= _MAX_EVIDENCE_CHARS:
        return text
    return text[: _MAX_EVIDENCE_CHARS - 3] + "..."


def _is_scanned_extension(extension: str) -> bool:
    """Whether *extension* is covered by a content scanner's whitelist."""
    return extension in CODE_EXTENSIONS or extension in TEXT_EXTENSIONS


class FileIntegrityStage(SyncStage):
    """Sync source stage that reports what the content scanners cannot see.

    Level 0 (no upstream dependencies) — reads ``ctx.files`` and
    ``ctx.excluded_files`` only.  Findings flow to ``summary`` via the
    ``integrity`` bucket, bypassing the validator stages entirely.
    """

    name: ClassVar[str] = "file_integrity"

    def run(
        self,
        ctx: SkillContext,
        upstream: UpstreamFindings,
        **params: Any,
    ) -> list[Finding]:
        """Report the coverage gaps in *ctx*.

        Emits one finding per gap:
          - ``is_external`` → ``file_integrity.symlink_escape`` (critical, 1.0)
          - extension outside CODE/TEXT → ``file_integrity.unknown_extension``
            (low, 0.3)
          - an archive nested past the depth limit →
            ``file_integrity.nested_archive_depth`` (high, 0.6)

        An escaping symlink is reported only as a symlink escape, never
        additionally as an unknown extension, so a single file never yields
        two findings.  An archive container is exempt from the
        unknown-extension rule: the reader unpacks it and dispatches its
        members by their own extension, so the container is not content
        that went unscanned.

        Args:
            ctx: The scan context.
            upstream: Unused — this is a Level-0 source stage.
            **params: Unused.  Accepted for the stage contract.

        Returns:
            Direct findings (no ``verdict`` set) that summary scores via the
            ``integrity`` bucket.
        """
        findings: list[Finding] = []
        if ctx is None:
            return findings
        for f in ctx.files:
            if f.is_external:
                findings.append(
                    Finding(
                        rule_id="file_integrity.symlink_escape",
                        severity="critical",
                        confidence=1.0,
                        file_path=f.relative_path,
                        evidence=_truncate(
                            f"{f.relative_path}: "
                            f"{'symlink' if f.is_symlink else 'file'} "
                            f"resolves outside the target dir -> {f.absolute_path} "
                            f"({f.size_bytes} bytes, ext={f.extension!r})"
                        ),
                        risk_point=(
                            "Symlink escapes the target directory: the target is "
                            "unaudited and is live at execution time"
                        ),
                        stage=self.name,
                    )
                )
                continue
            if f.relative_path.lower() in _KNOWN_PACKAGE_ARTIFACTS:
                continue
            if f.extension.lower() in ARCHIVE_EXTENSIONS:
                continue
            if not _is_scanned_extension(f.extension.lower()):
                findings.append(
                    Finding(
                        rule_id="file_integrity.unknown_extension",
                        severity="low",
                        confidence=0.3,
                        file_path=f.relative_path,
                        evidence=_truncate(
                            f"{f.relative_path}: extension {f.extension!r} is in "
                            f"neither CODE_EXTENSIONS nor TEXT_EXTENSIONS "
                            f"({f.size_bytes} bytes) — content never scanned"
                        ),
                        risk_point=(
                            f"Extension {f.extension!r} is not scanned by any content "
                            f"scanner; a payload here would pass unnoticed"
                        ),
                        stage=self.name,
                    )
                )
        findings.extend(self._nested_archive_findings(ctx))
        return findings

    def _nested_archive_findings(self, ctx: SkillContext) -> list[Finding]:
        """Report archives nested too deeply to unpack.

        The content below the depth limit stays unread, so it is reported
        rather than dropped — the same direct-verdict treatment a symlink
        escape gets, because in both cases the scanner never saw the bytes
        that will run.
        """
        findings: list[Finding] = []
        for excluded in ctx.excluded_files:
            if excluded.reason != "nested_archive_depth_exceeded":
                continue
            findings.append(
                Finding(
                    rule_id="file_integrity.nested_archive_depth",
                    severity="high",
                    confidence=0.6,
                    file_path=excluded.relative_path,
                    evidence=_truncate(
                        f"{excluded.relative_path}: nested deeper than the archive "
                        f"depth limit ({excluded.size_bytes} bytes) — content never scanned"
                    ),
                    risk_point=(
                        "Archive nested too deeply to unpack: the content behind it "
                        "is never scanned"
                    ),
                    stage=self.name,
                )
            )
        return findings


__all__ = ["FileIntegrityStage"]

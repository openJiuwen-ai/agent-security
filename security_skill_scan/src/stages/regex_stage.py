# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Regex-based static analysis stage.

Scans skill file chunks against configurable regular expression rules
to detect common security risks (command injection, secret leakage, etc.).

Spec §9 — default stage, sync, source (no upstream).

Rules are loaded from ``configs/stages/regex.yaml`` (project-root config).
Invalid regex patterns are logged via structlog and surfaced via
``ctx.warnings`` → orchestrator ``stage_warning`` audit events. A missing
or unreadable rules file is a deployment error and raises
``FileNotFoundError`` / ``ValueError``.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import ClassVar

import yaml
from security_skill_scan.core.categories import category_for_rule
from security_skill_scan.core.logging import get_logger
from security_skill_scan.core.stages import UpstreamFindings
from security_skill_scan.core.types import FileChunk, Finding, SkillContext
from security_skill_scan.paths import CONFIG_DIR
from security_skill_scan.readers._extensions import extension_of

log = get_logger(__name__)


class RegexStage:
    """Sync stage that runs regex patterns on file chunks.

    This is the **legacy unsplit** stage — it scans **all** chunks (code +
    text) against the shared ``configs/stages/regex.yaml`` rules.  It is
    retained for backward compatibility (e.g. user flows that still
    reference ``name: regex``), but is **no longer registered** in the
    default registry or default flow.  New default stages are
    :class:`RegexCodeStage` and :class:`RegexTxtStage` (below), which split
    by ``chunk.is_code`` so code findings flow to ``code_validate`` while
    text/markdown findings flow to ``llm_validate`` (prompt-injection
    validator) — keeping the deep-verification rubric matched to the
    finding kind.
    """

    name: ClassVar[str] = "regex"

    _EXT_TO_LANG: ClassVar[dict[str, str]] = {
        ".py": "python",
        ".js": "javascript",
        ".jsx": "javascript",
        ".ts": "typescript",
        ".tsx": "typescript",
        ".mjs": "javascript",
        ".cjs": "javascript",
        ".sh": "shell",
        ".yaml": "yaml",
        ".yml": "yaml",
        ".json": "json",
        ".md": "markdown",
        ".txt": "text",
        # Remaining TEXT_EXTENSIONS members: without a mapping the regex
        # stages skipped them entirely even though the reader chunked them.
        ".env": "text",
        ".mcp": "text",
        ".ini": "text",
        ".cfg": "text",
        ".conf": "text",
        ".toml": "text",
        ".xml": "text",
        ".html": "text",
        ".htm": "text",
        ".css": "text",
        ".pth": "text",
    }

    #: Stage name written into each Finding's ``stage`` field.  Subclasses
    #: override this so findings carry their producing stage's name
    #: (``regex_code`` / ``regex_txt``) without reimplementing ``_check_chunk``.
    _stage_name: str = "regex"

    def __init__(self, rules_path: Path | None = None) -> None:
        self._rules: list[dict] = []
        self._compiled_patterns: dict[int, re.Pattern[str]] = {}
        self._invalid_rule_warnings: list[str] = []
        self._rules_path = rules_path
        self._evidence = _EvidencePolicy()
        self._load_rules()

    def _load_rules(self) -> None:
        if self._rules_path is None:
            self._rules_path = CONFIG_DIR / "stages" / "regex.yaml"
        try:
            with open(self._rules_path, encoding="utf-8") as f:
                rules_dict = yaml.safe_load(f) or {}
        except FileNotFoundError as e:
            raise FileNotFoundError(
                f"Rules file not found: {self._rules_path}"
            ) from e
        except yaml.YAMLError as e:
            raise ValueError(
                f"Failed to parse rules file {self._rules_path}: {e}"
            ) from e
        raw_rules = rules_dict.get("rules")
        if raw_rules is None:
            raw_rules = []
        if not isinstance(raw_rules, list):
            raise ValueError(
                f"Rules file {self._rules_path} must define a rules list"
            )
        self._rules = []
        self._compiled_patterns = {}
        self._invalid_rule_warnings = []
        for rule in raw_rules:
            if not isinstance(rule, dict):
                continue
            pattern = rule.get("pattern")
            if pattern:
                try:
                    self._compiled_patterns[id(rule)] = re.compile(
                        pattern, re.IGNORECASE | re.MULTILINE
                    )
                except re.error as exc:
                    msg = (
                        f"invalid regex pattern in rule "
                        f"'{rule.get('id', '?')}': {exc}"
                    )
                    self._invalid_rule_warnings.append(msg)
                    log.warning(
                        "regex_pattern_invalid",
                        rule_id=rule.get("id"),
                        error=str(exc),
                    )
                    continue
            self._rules.append(rule)
        self._evidence = _EvidencePolicy.from_settings(rules_dict.get("settings", {}))

    def run(
        self,
        ctx: SkillContext,
        upstream: UpstreamFindings,
        **params,
    ) -> list[Finding]:
        findings: list[Finding] = []
        if ctx is None:
            return findings

        for warning in self._invalid_rule_warnings:
            ctx.warnings.append(warning)
        self._collect_truncated_warnings(ctx, chunk_filter=None)
        for rel_path, chunks in ctx.chunks.items():
            ext = extension_of(rel_path)
            language = self._EXT_TO_LANG.get(ext)
            if language is None:
                continue
            for chunk in chunks:
                findings.extend(self._check_chunk(chunk, language, ctx))

        return findings

    def _collect_truncated_warnings(
        self,
        ctx: SkillContext,
        chunk_filter: bool | None,
    ) -> set[str]:
        """Emit per-file cross-chunk under-detection warnings; return the set of already-warned rel paths.

        §coverage: multi-line regex rules (e.g. regex-dl-exec-fetch-and-run,
        regex-rce-load-and-exec) match across lines; when a file is split into
        multiple chunks by line-count, a pattern whose prefix lands in chunk N
        and suffix in chunk N+1 is silently missed. We emit one warning per
        file per stage run so the operator knows cross-chunk multi-line
        patterns may have been under-detected (semgrep, which reconstructs
        whole files, is unaffected).

        Args:
            ctx: Scan context (for ``ctx.warnings``).
            chunk_filter: ``None`` = all chunks; ``True`` = only code chunks;
                ``False`` = only text chunks. Mirrors the subclass split.

        Returns:
            Set of rel_paths already warned this run (caller adds files it
            encounters as truncated to avoid duplicate warnings).
        """
        warned: set[str] = set()
        for rel_path, chunks in ctx.chunks.items():
            ext = extension_of(rel_path)
            if self._EXT_TO_LANG.get(ext) is None:
                continue
            for chunk in chunks:
                if chunk.is_truncated and rel_path not in warned:
                    if chunk_filter is None or chunk.is_code == chunk_filter:
                        ctx.warnings.append(
                            f"{self._stage_name}: file {rel_path!r} was split "
                            f"into multiple chunks; cross-chunk multi-line "
                            f"regex patterns may be under-detected"
                        )
                        warned.add(rel_path)
        return warned

    def _check_chunk(
        self, chunk: FileChunk, language: str, ctx: SkillContext
    ) -> list[Finding]:
        findings: list[Finding] = []
        for rule in self._rules:
            if language not in rule.get("languages", []):
                continue
            regex = self._compiled_patterns.get(id(rule))
            if regex is None:
                continue

            for match in regex.finditer(chunk.content):
                compressed_line = chunk.content[: match.start()].count("\n") + 1
                original_line = chunk.line_map.get(
                    compressed_line, chunk.start_line + compressed_line - 1
                )
                # Confidence = per-rule precision on SkillTrustBench. Sentinel -1.0
                # marks untested rules (never hit, no measurement data). Default 0.9.
                raw_conf = rule.get("confidence", 0.9)
                if isinstance(raw_conf, str):
                    try:
                        rule_conf = float(raw_conf)
                    except ValueError:
                        rule_conf = 0.9
                else:
                    rule_conf = raw_conf
                findings.append(
                    Finding(
                        rule_id=f"regex.{rule.get('id', '')}",
                        severity=rule.get("severity", "medium"),
                        confidence=rule_conf,
                        file_path=chunk.file_path,
                        line_number=original_line,
                        evidence=self._evidence.apply(match),
                        stage=self._stage_name,
                        risk_point=rule.get("message", ""),
                        category=category_for_rule(
                            str(rule.get("id", "")), rule.get("category")
                        ),
                    )
                )
        return findings


_DEFAULT_EVIDENCE_MAX_CHARS = 500
"""Fallback when ``settings.evidence`` is absent from the rules YAML."""


class _EvidencePolicy:
    """How much of a match becomes ``Finding.evidence``.

    The policy is deployment configuration (``settings.evidence`` in
    ``configs/stages/regex.yaml``), not a code constant: operators retune
    report noise without editing the stage.
    """

    __slots__ = ("collapse_multiline", "max_chars")

    def __init__(self, collapse_multiline: bool = True, max_chars: int = _DEFAULT_EVIDENCE_MAX_CHARS) -> None:
        self.collapse_multiline = collapse_multiline
        self.max_chars = max_chars

    @classmethod
    def from_settings(cls, settings: dict) -> "_EvidencePolicy":
        raw = settings.get("evidence") if isinstance(settings, dict) else None
        if not isinstance(raw, dict):
            return cls()
        collapse = raw.get("collapse_multiline", True)
        limit = raw.get("max_chars", _DEFAULT_EVIDENCE_MAX_CHARS)
        if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
            limit = _DEFAULT_EVIDENCE_MAX_CHARS
        return cls(collapse_multiline=bool(collapse), max_chars=limit)

    def apply(self, match: "re.Match[str]") -> str:
        """Return the evidence text for ``match`` under this policy.

        A single-line match is returned verbatim: it is short by construction
        and byte-exactness helps whoever triages the finding.  Only a
        multi-line match is rewritten, because a greedy pattern can swallow an
        entire file.
        """
        text = match.group(0)
        if "\n" not in text or not self.collapse_multiline:
            return text
        collapsed = " ".join(text.split())
        if len(collapsed) <= self.max_chars:
            return collapsed
        return collapsed[: self.max_chars - 1] + "…"


# ─── Split stages (default flow) ────────────────────────────────────────────


class RegexCodeStage(RegexStage):
    """Sync stage that runs regex patterns on **code** chunks only.

    Splits ``RegexStage`` by ``chunk.is_code`` so code findings flow to
    ``code_validate`` (LLM deep verification: reachability / data flow /
    net effect / benign counterexample), while text findings flow to
    ``llm_validate`` (prompt-injection validator) via :class:`RegexTxtStage`.

    Rule YAML and ``rule_id`` prefix are unchanged from :class:`RegexStage`
    (still ``regex.<id>``) — the split is purely on chunk kind, preserving
    scan content.  Only the ``Finding.stage`` field changes
    (``"regex_code"``) so downstream validators can distinguish provenance.
    """

    name: ClassVar[str] = "regex_code"
    _stage_name: str = "regex_code"

    def run(
        self,
        ctx: SkillContext,
        upstream: UpstreamFindings,
        **params,
    ) -> list[Finding]:
        findings: list[Finding] = []
        if ctx is None:
            return findings

        self._collect_truncated_warnings(ctx, chunk_filter=True)
        for rel_path, chunks in ctx.chunks.items():
            ext = extension_of(rel_path)
            language = self._EXT_TO_LANG.get(ext)
            if language is None:
                continue
            for chunk in chunks:
                if not chunk.is_code:
                    continue
                findings.extend(self._check_chunk(chunk, language, ctx))

        return findings


class RegexTxtStage(RegexStage):
    """Sync stage that runs regex patterns on **text** chunks only.

    Counterpart to :class:`RegexCodeStage` — scans text/markdown/yaml/json
    chunks.  Its findings flow to ``llm_validate`` (prompt-injection
    validator) per the default flow ``llm_validate.depends_on: [...,
    regex_txt]``.  Same rule YAML, same ``rule_id`` prefix; only
    ``Finding.stage = "regex_txt"``.
    """

    name: ClassVar[str] = "regex_txt"
    _stage_name: str = "regex_txt"

    def run(
        self,
        ctx: SkillContext,
        upstream: UpstreamFindings,
        **params,
    ) -> list[Finding]:
        findings: list[Finding] = []
        if ctx is None:
            return findings

        self._collect_truncated_warnings(ctx, chunk_filter=False)
        for rel_path, chunks in ctx.chunks.items():
            ext = extension_of(rel_path)
            language = self._EXT_TO_LANG.get(ext)
            if language is None:
                continue
            for chunk in chunks:
                if chunk.is_code:
                    continue
                findings.extend(self._check_chunk(chunk, language, ctx))

        return findings
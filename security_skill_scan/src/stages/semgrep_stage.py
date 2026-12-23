# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Semgrep-based static analysis stage with dual backend support.

Invokes the ``opengrep`` (or ``semgrep``) CLI on reconstructed code files
to perform AST-level pattern matching.  Falls back to ``ast-grep-py``
when the binary is not available.

Spec §9 — default stage, sync, source (no upstream).
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import ClassVar

import yaml
from security_skill_scan.core.categories import category_for_rule
from security_skill_scan.core.logging import get_logger
from security_skill_scan.core.stages import UpstreamFindings
from security_skill_scan.core.types import Finding, Severity, SkillContext
from security_skill_scan.paths import CONFIG_DIR

log = get_logger(__name__)


def _default_rules_path() -> Path:
    """Resolve the bundled semgrep rules YAML."""
    return CONFIG_DIR / "stages" / "semgrep.yaml"


_DEFAULT_EVIDENCE_MAX_CHARS = 500


def _evidence_max_chars(rules_path: Path) -> int:
    """Read ``settings.evidence.max_chars`` from the rules YAML.

    The cap is deployment configuration, like the rules themselves: an
    operator can trim report noise without editing the stage.
    """
    try:
        with open(rules_path, encoding="utf-8") as f:
            document = yaml.safe_load(f) or {}
    except (OSError, UnicodeError, yaml.YAMLError):
        return _DEFAULT_EVIDENCE_MAX_CHARS
    settings = document.get("settings") if isinstance(document, dict) else None
    evidence = settings.get("evidence") if isinstance(settings, dict) else None
    limit = evidence.get("max_chars") if isinstance(evidence, dict) else None
    if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
        return _DEFAULT_EVIDENCE_MAX_CHARS
    return limit


def _cli_config(rules_path: Path, directory: Path) -> Path:
    """Copy *rules_path* without the stage-only ``settings`` block.

    The same YAML doubles as the opengrep/semgrep configuration, and some
    backends reject unknown top-level keys, so the stage's own ``settings``
    must not reach the CLI.

    Args:
        rules_path: The rules file to sanitize.
        directory: Where the sanitized copy may be written.

    Returns:
        The sanitized copy, or *rules_path* when there is nothing to strip.
    """
    try:
        with open(rules_path, encoding="utf-8") as f:
            document = yaml.safe_load(f)
    except (OSError, UnicodeError, yaml.YAMLError):
        return rules_path
    if not isinstance(document, dict) or "settings" not in document:
        return rules_path
    stripped = {
        key: value
        for key, value in document.items()
        if key != "settings"
    }
    target = directory / "rules.yaml"
    target.write_text(
        yaml.safe_dump(stripped, sort_keys=False), encoding="utf-8"
    )
    return target


def _default_ast_grep_rules_path() -> Path:
    """Resolve the bundled ast-grep rules YAML."""
    return CONFIG_DIR / "stages" / "ast_grep.yaml"


def _severity_from_opengrep(extra: dict) -> Severity:
    """Map opengrep severity to Finding severity string.

    Opengrep returns ``"ERROR"``, ``"WARNING"``, or ``"INFO"``.
    """
    sev = (extra.get("severity") or "WARNING").lower()
    if sev in ("error", "critical"):
        return "critical"
    if sev == "warning":
        return "high"
    return "medium"


def _severity_from_ast_grep(sev_str: str) -> Severity:
    """Map ast-grep severity string to Finding severity.

    ast-grep config uses lowercase ``"error"``, ``"warning"``, ``"info"``.
    """
    sev = sev_str.lower()
    if sev in ("error", "critical"):
        return "critical"
    if sev == "warning":
        return "high"
    return "medium"


def _confidence_from_metadata(metadata: dict, default: float = 0.9) -> float:
    """Extract confidence from rule metadata, falling back to *default*.

    Opengrep metadata may store confidence as a string (``"0.95"``) or float.
    """
    raw = metadata.get("confidence")
    if raw is None:
        return default
    try:
        return float(raw)
    except (ValueError, TypeError):
        return default


def _rule_confidence(rule: dict, default: float = 0.9) -> float:
    """Top-level ``confidence:`` of a bundled ast-grep rule.

    The bundled YAML carries ``confidence`` at the rule level, not inside
    ``metadata``; ignoring it made every ast-grep finding fall back to 0.9.
    """
    raw = rule.get("confidence")
    if raw is None:
        return default
    try:
        return float(raw)
    except (ValueError, TypeError):
        return default


def _extract_rule_id(check_id: str) -> str:
    """Extract the short rule name from a fully-qualified opengrep check ID.

    Opengrep prefixes the rule ID with the config path as a dotted module,
    e.g. ``security_skill_scan.configs.stages.python-rce-run-shell``.
    We return the last component.
    """
    return check_id.split(".")[-1] if "." in check_id else check_id


class SemgrepStage:
    """Sync stage that wraps opengrep CLI with ast-grep fallback.

    Uses opengrep/semgrep CLI by default.  When neither binary is on ``$PATH``
    (or the explicit ``binary_path`` does not exist), degrades to ``ast-grep-py``
    if installed.  Returns an empty finding list with a ``ctx.warnings`` entry
    when no backend is available.

    The backend actually used is exposed via ``self._backend_used`` so the
    orchestrator can record it in ``ScanResult.stage_backends``.
    """

    name: ClassVar[str] = "semgrep"

    def __init__(
        self,
        rules_path: Path | None = None,
        binary_path: Path | None = None,
        ast_grep_rules_path: Path | None = None,
    ) -> None:
        self._rules_path = rules_path
        self._binary_path = binary_path
        self._ast_grep_rules_path = ast_grep_rules_path
        self._backend_used: str | None = None
        self._evidence_max_chars = _evidence_max_chars(
            self._rules_path or _default_rules_path()
        )

    # ─── Public API ────────────────────────────────────────────────────────

    def run(
        self,
        ctx: SkillContext,
        upstream: UpstreamFindings,
        **params,
    ) -> list[Finding]:
        """Run static analysis on code chunks.

        Args:
            ctx: Scan context with ``ctx.chunks`` (code files).
            upstream: Empty dict (source stage — no dependencies).
            **params: Optional overrides from flow YAML.
                Supported keys:
                - ``backend``: ``"auto"`` (default), ``"opengrep"``, or ``"ast_grep"``.

        Returns:
            List of findings (empty when no backend is available).
        """
        findings: list[Finding] = []
        if ctx is None:
            return findings

        backend = params.get("backend", "auto")
        chosen = self._select_backend(backend, ctx)
        self._backend_used = chosen

        if chosen is None:
            return []

        if chosen == "opengrep":
            return self._run_opengrep(ctx)
        if chosen == "ast_grep":
            return self._run_ast_grep(ctx)

        return findings

    # ─── Backend selection ─────────────────────────────────────────────────

    def _select_backend(self, requested: str, ctx: SkillContext) -> str | None:
        """Select the active analysis backend.

        Args:
            requested: ``"auto"`` (prefer opengrep, fall back to ast-grep),
                ``"opengrep"``, or ``"ast_grep"``.
            ctx: Skill context for warning emission.

        Returns:
            Backend name (``"opengrep"`` / ``"ast_grep"``), or ``None`` if
            the requested backend is unavailable.
        """
        if requested == "opengrep":
            binary = self._resolve_binary()
            if binary is None:
                ctx.warnings.append(
                    "opengrep/semgrep binary not found; "
                    "cannot use opengrep backend"
                )
                log.warning("semgrep_backend_unavailable", backend="opengrep")
                return None
            return "opengrep"

        if requested == "ast_grep":
            if not self._ast_grep_available():
                ctx.warnings.append(
                    "ast-grep-py not installed; "
                    "cannot use ast-grep backend"
                )
                log.warning("semgrep_backend_unavailable", backend="ast_grep")
                return None
            return "ast_grep"

        # Auto: prefer opengrep, fall back to ast-grep
        if requested == "auto":
            if self._resolve_binary() is not None:
                return "opengrep"
            if self._ast_grep_available():
                # §coverage: ast-grep cannot express pure pattern-regex rules
                # or metadata-only rules; ~14 of 77 semgrep rules are lost when
                # falling back (12 relaxed variants are subsumed, but 2 are
                # truly untranslatable: persistence-startup path regex +
                # hardcoded-api-key-relaxed metadata-only). Tell the operator
                # so they understand coverage shrinks and can install opengrep
                # for full coverage.
                ctx.warnings.append(
                    "semgrep: falling back to ast-grep backend; "
                    "~2 of 77 rules are untranslatable (pattern-regex / "
                    "metadata-only) and will be skipped. Install opengrep "
                    "for full rule coverage."
                )
                log.warning("semgrep_backend_fallback", backend="ast_grep")
                return "ast_grep"
            ctx.warnings.append(
                "no static-analysis backend available (opengrep or ast-grep-py). "
                "Install opengrep (https://github.com/opengrep/opengrep) or "
                "ast-grep-py (``pip install ast-grep-py``)"
            )
            log.warning("semgrep_no_backend")
            return None

        log.warning("semgrep_unknown_backend", requested=requested)
        return None

    # ─── Opengrep backend ──────────────────────────────────────────────────

    def _run_opengrep(self, ctx: SkillContext) -> list[Finding]:
        """Execute opengrep subprocess on reconstructed code chunks."""
        findings: list[Finding] = []
        binary = self._resolve_binary()
        if binary is None:
            return findings

        rules = self._rules_path or _default_rules_path()
        if not rules.exists():
            log.warning("semgrep_rules_not_found", path=str(rules))
            ctx.warnings.append(f"semgrep rules file not found: {rules}")
            return findings

        # The sanitized config goes in its own temporary directory: the other
        # one becomes the CLI's scan target, and a rules file inside it would
        # match its own yaml rules.
        with (
            tempfile.TemporaryDirectory() as tmp_str,
            tempfile.TemporaryDirectory() as config_str,
        ):
            tmp = Path(tmp_str)
            config_path = _cli_config(rules, Path(config_str))
            line_maps = self._write_chunks_to_temp(ctx, tmp)

            code_files = [f for f in tmp.rglob("*") if f.is_file()]
            if not code_files:
                return []

            try:
                proc = subprocess.run(
                    [
                        str(binary),
                        "--json",
                        "--quiet",
                        "--config",
                        str(config_path),
                        "--timeout",
                        "5",
                        tmp_str,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
            except subprocess.TimeoutExpired:
                log.warning("semgrep_timeout")
                ctx.warnings.append("opengrep/semgrep timed out after 120s")
                return []
            except OSError as exc:
                log.warning("semgrep_exec_error", error=str(exc))
                ctx.warnings.append(
                    f"opengrep/semgrep execution error: {exc}"
                )
                return []

            if not proc.stdout or not proc.stdout.strip():
                log.warning(
                    "semgrep_empty_output",
                    stderr=proc.stderr[:300] if proc.stderr else "",
                )
                stderr = proc.stderr or ""
                if proc.returncode != 0 or stderr.strip():
                    ctx.warnings.append(
                        "opengrep/semgrep returned no output "
                        f"(rc={proc.returncode}): {stderr[:300]}"
                    )
                return []

            try:
                data = json.loads(proc.stdout)
            except json.JSONDecodeError as exc:
                log.warning("semgrep_json_parse_error", error=str(exc))
                ctx.warnings.append(
                    f"opengrep/semgrep output parse error: {exc}"
                )
                return []

            results = data.get("results") or []
            errors = data.get("errors") or []
            if proc.returncode != 0 or errors:
                detail = "; ".join(
                    str(item.get("message") or item)
                    for item in errors
                    if isinstance(item, dict)
                )
                if not detail:
                    detail = (proc.stderr or "").strip()[:300]
                ctx.warnings.append(
                    "opengrep/semgrep reported an incomplete scan "
                    f"(rc={proc.returncode}): {detail or 'unknown error'}"
                )

            for result in results:
                finding = self._result_to_finding(result, tmp, line_maps)
                if finding is not None:
                    findings.append(finding)

        return findings

    # ─── Ast-grep backend ──────────────────────────────────────────────────

    def _run_ast_grep(self, ctx: SkillContext) -> list[Finding]:
        """Execute ast-grep-py on reconstructed code chunks.

        Imports ``ast_grep_py`` lazily (try/except).  This method is only
        called after ``_select_backend`` has verified the package is available,
        but we guard again in case something changed.
        """
        try:
            from ast_grep_py import SgRoot
        except ImportError:
            ctx.warnings.append(
                "ast-grep-py not installed; ast-grep backend disabled"
            )
            log.warning("ast_grep_import_error")
            return []

        # ── 1. Load rules ──────────────────────────────────────────────────
        rules_path = (
            self._ast_grep_rules_path or _default_ast_grep_rules_path()
        )
        if not rules_path.exists():
            log.warning("ast_grep_rules_not_found", path=str(rules_path))
            ctx.warnings.append(
                f"ast-grep rules file not found: {rules_path}"
            )
            return []

        try:
            with open(rules_path, encoding="utf-8") as f:
                rules_data = yaml.safe_load(f) or {}
        except (OSError, UnicodeError, yaml.YAMLError) as exc:
            log.warning("ast_grep_rules_parse_error", error=str(exc))
            ctx.warnings.append(f"Failed to load ast-grep rules: {exc}")
            return []

        rules = rules_data.get("rules", [])
        if not rules:
            return []

        # ── 2. Reconstruct files from chunks ───────────────────────────────
        findings: list[Finding] = []

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            line_maps = self._write_chunks_to_temp(ctx, tmp)

            code_files = [f for f in tmp.rglob("*") if f.is_file()]
            if not code_files:
                return []

            # ── 3. Scan each file against every matching rule ──────────────
            for code_file in code_files:
                try:
                    text = code_file.read_text(
                        encoding="utf-8", errors="replace"
                    )
                except OSError:
                    continue

                ext = code_file.suffix.lower()
                lang = self._ext_to_lang(ext)
                if lang is None:
                    continue

                try:
                    sg = SgRoot(text, lang)
                    root = sg.root()
                except Exception:
                    # Skip files that ast-grep cannot parse
                    continue

                for rule in rules:
                    rule_lang = rule.get("language", "")
                    # TypeScript/TSX share the JavaScript rule set: semgrep
                    # declares these rules for both languages, and the AST
                    # patterns are syntax-compatible. Without this, .ts/.tsx
                    # files silently get zero AST rules.
                    if rule_lang != lang and not (
                        lang in ("typescript", "tsx")
                        and rule_lang == "javascript"
                    ):
                        continue

                    rule_id = rule.get("id", "")
                    if not rule_id:
                        continue

                    severity = _severity_from_ast_grep(
                        rule.get("severity") or "WARNING"
                    )
                    message = rule.get("message", "")

                    rule_def = rule.get("rule", {})
                    if not rule_def:
                        continue

                    try:
                        matched_nodes = self._apply_rule(root, rule_def)
                    except Exception as exc:
                        log.warning(
                            "ast_grep_rule_failed",
                            rule_id=rule_id,
                            error=str(exc),
                        )
                        ctx.warnings.append(
                            f"ast-grep rule {rule_id} failed: {exc}"
                        )
                        continue

                    # ── 3a. Post-filter: metavariable_regex ────────────────
                    meta_cfg = rule.get("metavariable_regex")
                    if meta_cfg:
                        mv_name = meta_cfg.get("metavariable", "")
                        mv_pattern = meta_cfg.get("regex", "")
                        if mv_name and mv_pattern:
                            filtered: list = []
                            for n in matched_nodes:
                                try:
                                    mv_node = n.get_match(mv_name)
                                    if mv_node and re.search(
                                        mv_pattern, mv_node.text()
                                    ):
                                        filtered.append(n)
                                except Exception:
                                    filtered.append(n)
                            matched_nodes = filtered

                    # ── 3b. Convert to Findings ────────────────────────────
                    file_remap = line_maps.get(
                        str(Path(code_file).relative_to(tmp)), {}
                    )
                    for n in matched_nodes:
                        r = n.range()
                        evidence = n.text()[: self._evidence_max_chars]

                        # Make path relative
                        try:
                            rel_path = str(
                                Path(code_file).relative_to(tmp)
                            )
                        except ValueError:
                            rel_path = code_file.name

                        temp_line = r.start.line + 1
                        findings.append(
                            Finding(
                                rule_id=f"semgrep.{rule_id}",
                                severity=severity,
                                confidence=_confidence_from_metadata(
                                    rule.get("metadata", {}),
                                    default=_rule_confidence(rule),
                                ),
                                file_path=rel_path,
                                line_number=file_remap.get(temp_line, temp_line),
                                evidence=evidence,
                                stage="semgrep",
                                risk_point=message,
                                category=category_for_rule(
                                    rule_id,
                                    (rule.get("metadata") or {}).get("category")
                                    if isinstance(rule.get("metadata"), dict)
                                    else None,
                                ),
                            )
                        )

        return findings

    # ─── Helpers ───────────────────────────────────────────────────────────

    _EXT_TO_LANG: ClassVar[dict[str, str]] = {
        ".py": "python",
        ".js": "javascript",
        ".ts": "typescript",
        ".tsx": "tsx",
        ".mts": "typescript",
        ".cts": "typescript",
        ".jsx": "javascript",
        ".mjs": "javascript",
        ".cjs": "javascript",
        ".sh": "bash",
        ".yaml": "yaml",
        ".yml": "yaml",
        ".json": "json",
        ".txt": "text",
    }

    @classmethod
    def _ext_to_lang(cls, ext: str) -> str | None:
        """Map a file extension to an ast-grep-supported language name."""
        return cls._EXT_TO_LANG.get(ext)

    @staticmethod
    def _apply_rule(root, rule_def: dict) -> list:
        """Apply an ast-grep rule definition to a parsed syntax tree.

        Supports the following rule shapes (passed as keyword arguments
        to ``SgNode.find_all``):

        - ``{"pattern": "..."}`` — simple pattern
        - ``{"any": [...]}`` — match any sub-pattern (OR)
        - ``{"all": [...]}`` — match all sub-patterns (AND)

        Additional relational keys (``inside``, ``has``, ``follows``,
        ``precedes``) are forwarded when present alongside ``pattern``.

        Returns:
            A list of matching ``SgNode`` instances.
        """
        if "pattern" in rule_def:
            kwargs: dict = {"pattern": rule_def["pattern"]}
            for extra_key in ("inside", "has", "follows", "precedes"):
                if extra_key in rule_def:
                    kwargs[extra_key] = rule_def[extra_key]
            return root.find_all(**kwargs)

        if "any" in rule_def:
            return root.find_all(any=rule_def["any"])

        if "all" in rule_def:
            return root.find_all(all=rule_def["all"])

        return []

    def _resolve_binary(self) -> Path | None:
        """Resolve the opengrep/semgrep binary path.

        Checks ``self._binary_path`` first, then falls back to
        ``shutil.which("opengrep")`` / ``shutil.which("semgrep")``.
        Returns ``None`` when no binary is found.
        """
        binary: Path | None = self._binary_path
        if binary is None:
            found = shutil.which("opengrep") or shutil.which("semgrep")
            if found:
                binary = Path(found)
        if binary is None or not binary.exists():
            return None
        return binary

    @staticmethod
    def _ast_grep_available() -> bool:
        """Check whether ``ast-grep-py`` is importable."""
        try:
            import ast_grep_py  # noqa: F401

            return True
        except ImportError:
            return False

    @staticmethod
    def _write_chunks_to_temp(ctx: SkillContext, tmp: Path) -> dict[str, dict[int, int]]:
        """Write code chunks to a temporary directory.

        Reconstructs files from ``ctx.chunks`` preserving relative paths.
        Only ``is_code`` chunks are written (opengrep / ast-grep need a
        directory of source files).

        Returns a per-file line remap ``{file_line_in_temp: original_line}``.
        Oversized files are chunked *after* comment/blank-line stripping, so
        the reconstructed file's line numbers are compressed coordinates;
        without this map every finding on such a file would point at the wrong
        original line.
        """
        line_maps: dict[str, dict[int, int]] = {}
        for rel_path, chunks in ctx.chunks.items():
            if not chunks or not chunks[0].is_code:
                continue
            content = "\n".join(c.content for c in chunks)
            target = (tmp / rel_path).resolve()
            tmp_root = tmp.resolve()
            if not target.is_relative_to(tmp_root):
                log.warning("semgrep_chunk_path_escape", path=rel_path)
                ctx.warnings.append(
                    f"skipped chunk path outside temp dir: {rel_path}"
                )
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

            remap: dict[int, int] = {}
            cursor = 0
            for c in chunks:
                for local in range(1, c.content.count("\n") + 2):
                    if c.line_map:
                        remap[cursor + local] = c.line_map.get(
                            local, c.start_line + local - 1
                        )
                    else:
                        remap[cursor + local] = c.start_line + local - 1
                cursor += c.content.count("\n") + 1
            line_maps[rel_path] = remap
        return line_maps

    def _result_to_finding(
        self,
        result: dict,
        tmp: Path,
        line_maps: dict[str, dict[int, int]] | None = None,
    ) -> Finding | None:
        """Convert a single opengrep JSON result to a ``Finding``."""
        check_id = result.get("check_id", "")
        if not check_id:
            return None

        extra = result.get("extra", {}) or {}
        metadata = extra.get("metadata", {}) or {}
        if not isinstance(metadata, dict):
            metadata = {}

        rule_id = _extract_rule_id(check_id)
        severity = _severity_from_opengrep(extra)
        confidence = _confidence_from_metadata(metadata)
        evidence = (extra.get("lines") or "")[: self._evidence_max_chars]
        risk_point = extra.get("message", "")

        raw_path = result.get("path", "")
        if raw_path.startswith(str(tmp)):
            try:
                rel_path = str(Path(raw_path).relative_to(tmp))
            except ValueError:
                rel_path = raw_path
        else:
            rel_path = raw_path

        start = result.get("start") or {}
        line_number = start.get("line") or 0
        if line_maps:
            line_number = line_maps.get(rel_path, {}).get(line_number, line_number)

        return Finding(
            rule_id=f"semgrep.{rule_id}",
            severity=severity,
            confidence=confidence,
            file_path=rel_path,
            line_number=line_number,
            evidence=evidence,
            stage="semgrep",
            risk_point=risk_point,
            category=category_for_rule(
                rule_id,
                metadata.get("category") if isinstance(metadata, dict) else None,
            ),
        )

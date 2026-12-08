"""Summary stage - DAG sink (aggregator).

Receives verdict findings from validator stages (``code_validate`` and
``llm_validate`` per the default flow) and produces a single aggregate
``Finding`` whose severity drives ``ScanResult.overall_risk_level``.

All tunables — bucket classification, per-bucket risk caps, severity
weights, and risk-to-severity thresholds — live in
``configs/summary.yaml``.  This module has no Python-side defaults: the
yaml file is the single source of truth, and :func:`configure_summary`
rebuilds the runtime state from it on every call.  If the yaml file is
missing or unparseable, the module loads with empty state (no buckets,
no severity weights, no thresholds) so the scan still completes — but
the resulting summary severity will be ``"none"`` until the config is
fixed.

Spec section 9 - default stage, sync, aggregator.

Algorithm (port from jiuwenswarm V14 ``audit_skill.py:cmd_aggregate``):

    severity_weight = SEVERITY_WEIGHT[severity]   # critical=1.0, high=0.8, ...
    bucket_risk[b]  = min(cap[b], max(confidence * severity_weight))
                     over findings in bucket b
    risk_score      = max over all buckets of bucket_risk[b]

    score >= 0.95 -> critical
    score >= 0.70 -> high
    score >= 0.30 -> medium
    score <  0.30 -> low
    score == 0.0  -> none
"""
from __future__ import annotations

import logging
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any, ClassVar

import yaml
from security_skill_scan.core.stages import UpstreamFindings
from security_skill_scan.core.types import Finding, Severity, SkillContext
from security_skill_scan.paths import CONFIG_DIR

logger = logging.getLogger(__name__)

# ─── Default config location ────────────────────────────────────────────────

#: Project-bundled default config.  Used when :func:`configure_summary`
#: is called with no argument.  This is the ONLY source of default
#: values; the module ships no Python-side fallbacks.
_DEFAULT_SUMMARY_CONFIG: Path = CONFIG_DIR / "summary.yaml"

SKILL_SUMMARY_CONFIG: Path = _DEFAULT_SUMMARY_CONFIG
"""Public name for the skill flow's summary config.

The skill flow — a target that carries a ``SKILL.md`` — scores under this
config.  The orchestrator imports it (and :data:`PACKAGE_SUMMARY_CONFIG`) so
both bundled summary configs have exactly one definition.
"""

#: Config for package targets.  The package flow — a target with no
#: ``SKILL.md`` — has no ``llm_validate``, so ``llm_tp4`` scores under its
#: own capped bucket rather than through a validator; the skill flow keeps
#: the default config above.
PACKAGE_SUMMARY_CONFIG: Path = CONFIG_DIR / "summary_package.yaml"

# ─── Runtime state (rebuilt by ``configure_summary()``) ─────────────────────

#: Per-bucket caps loaded from YAML on the most recent
#: ``configure_summary()`` call.  Rebuilt (not mutated) on every reload.
_YAML_CAPS: dict[str, float] = {}

#: Per-severity weights loaded from YAML on the most recent
#: ``configure_summary()`` call.
_YAML_SEVERITY_WEIGHTS: dict[str, float] = {}

#: Risk-to-severity thresholds loaded from YAML on the most recent
#: ``configure_summary()`` call.
_YAML_RISK_THRESHOLDS: tuple[tuple[float, Severity], ...] | None = None

#: Effective bucket config (rebuilt by ``configure_summary()``).
_ACTIVE_BUCKETS: dict[str, list[str]] = {}

#: Effective per-bucket risk caps (rebuilt by ``configure_summary()``).
_ACTIVE_CAPS: dict[str, float] = {}

#: Stage → bucket mapping (rebuilt by ``configure_summary()``).
_STAGE_TO_BUCKET: dict[str, str] = {}

#: Default bucket name for stages not listed in any bucket.
_FALLBACK_BUCKET: str = ""


# Public aliases read by callers and tests.  They are rebound to the
# active dict/tuple inside ``configure_summary()`` so attribute access
# always sees the live config.
SEVERITY_WEIGHT: dict[str, float] = {}
"""Live severity-weight table (rebound by ``configure_summary()``)."""

_RISK_THRESHOLDS: tuple[tuple[float, Severity], ...] = ()
"""Live risk-to-severity thresholds (rebound by ``configure_summary()``)."""

_DEFAULT_RISK_THRESHOLDS: tuple[tuple[float, Severity], ...] = (
    (0.95, "critical"),
    (0.70, "high"),
    (0.35, "medium"),
)


@dataclass(frozen=True)
class _ActiveConfig:
    """Immutable view of the active summary config.

    ``configure_summary()`` replaces :data:`_ACTIVE` with a new instance in a
    single assignment, so a stage running in a worker thread that captured
    the previous instance keeps scoring under one consistent configuration
    even while another scan reconfigures the module.
    """

    buckets: dict[str, list[str]]
    caps: dict[str, float]
    stage_to_bucket: dict[str, str]
    fallback: str
    severity_weights: dict[str, float]
    thresholds: tuple[tuple[float, Severity], ...]


def _legacy_config() -> _ActiveConfig:
    """Build a config from the module-level names (used when no snapshot is passed)."""
    return _ActiveConfig(
        buckets=dict(_ACTIVE_BUCKETS),
        caps=dict(_ACTIVE_CAPS),
        stage_to_bucket=dict(_STAGE_TO_BUCKET),
        fallback=_FALLBACK_BUCKET,
        severity_weights=dict(SEVERITY_WEIGHT),
        thresholds=_RISK_THRESHOLDS,
    )


_ACTIVE: _ActiveConfig = _legacy_config()
_CONTEXT_CONFIG: ContextVar[_ActiveConfig | None] = ContextVar(
    "security_skill_scan_summary_config", default=None
)


# ─── YAML parsing helpers ───────────────────────────────────────────────────


def _parse_bucket_value(value: Any) -> tuple[list[str], float | None]:
    """Normalize a polymorphic YAML bucket value.

    Accepts either:
    - ``[stage1, stage2]`` — list of stage names, no cap.
    - ``{stages: [...], cap: 0.30}`` — stages plus an optional cap.

    Returns:
        ``(stages, cap)`` where ``cap`` is ``None`` for uncapped buckets.
    """
    if isinstance(value, str):
        return [value], None
    if isinstance(value, list):
        return [s for s in value if isinstance(s, str)], None
    if isinstance(value, dict):
        stages_raw = value.get("stages", [])
        if isinstance(stages_raw, str):
            stages_raw = [stages_raw]
        if not isinstance(stages_raw, (list, tuple)):
            stages_raw = []
        stages = [s for s in stages_raw if isinstance(s, str)]
        cap_raw = value.get("cap")
        if cap_raw is None:
            return stages, None
        try:
            return stages, float(cap_raw)
        except (TypeError, ValueError):
            return stages, None
    return [], None


def _parse_risk_thresholds(value: Any) -> tuple[tuple[float, Severity], ...] | None:
    """Normalize a YAML risk-thresholds value.

    Accepts a list of ``[score, severity]`` pairs (any order; will be
    sorted descending by score).  Returns ``None`` on any error so the
    caller can fall back to the built-in defaults.  Severity strings
    must be valid ``Severity`` literals.
    """
    if not isinstance(value, list) or not value:
        return None
    valid_severities = {"critical", "high", "medium", "low", "none"}
    out: list[tuple[float, Severity]] = []
    for entry in value:
        if not isinstance(entry, (list, tuple)) or len(entry) != 2:
            return None
        score_raw, severity_raw = entry
        if not isinstance(severity_raw, str) or severity_raw not in valid_severities:
            return None
        try:
            out.append((float(score_raw), severity_raw))  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return None
    out.sort(key=lambda pair: pair[0], reverse=True)
    return tuple(out)


def _apply_summary_config(
    buckets: dict[str, list[str]],
    caps: dict[str, float],
    severity_weights: dict[str, float],
    risk_thresholds: tuple[tuple[float, Severity], ...],
) -> None:
    """Install *buckets*, *caps*, *severity_weights*, and
    *risk_thresholds* as the active runtime config and rebind the public
    aliases (``SEVERITY_WEIGHT``, ``_RISK_THRESHOLDS``).

    The runtime state is published in two steps: a fresh :class:`_ActiveConfig`
    is first stored in :data:`_ACTIVE` with a single assignment (the read path
    used by stages), then the legacy module-level names are refreshed in place
    for back-compat.  A stage that captured ``_ACTIVE`` keeps a consistent
    config for its whole run.
    """
    stage_to_bucket: dict[str, str] = {}
    for bucket_name, stages in buckets.items():
        for stage_name in stages:
            if isinstance(stage_name, str):
                stage_to_bucket[stage_name] = bucket_name
    global _ACTIVE  # noqa: PLW0603
    _ACTIVE = _ActiveConfig(
        buckets=buckets,
        caps=caps,
        stage_to_bucket=stage_to_bucket,
        fallback=_FALLBACK_BUCKET,
        severity_weights=dict(severity_weights),
        thresholds=risk_thresholds,
    )
    # Publish the snapshot to the current scan's context so concurrent
    # skill/package scans do not read each other's global configuration.
    _CONTEXT_CONFIG.set(_ACTIVE)
    _ACTIVE_BUCKETS.clear()
    _ACTIVE_BUCKETS.update(buckets)
    _ACTIVE_CAPS.clear()
    _ACTIVE_CAPS.update(caps)
    _STAGE_TO_BUCKET.clear()
    _STAGE_TO_BUCKET.update(stage_to_bucket)
    SEVERITY_WEIGHT.clear()
    SEVERITY_WEIGHT.update(severity_weights)
    global _RISK_THRESHOLDS  # noqa: PLW0603
    _RISK_THRESHOLDS = risk_thresholds


def _parse_buckets_section(
    raw: object,
) -> tuple[dict[str, list[str]], dict[str, float]]:
    """Parse the ``buckets`` section, returning ``(new_buckets, new_caps)``.

    Caps come from the optional inline ``cap:`` field on each bucket
    dict value, OR from the project yaml's top-level ``caps:`` section
    (already merged into ``_YAML_CAPS`` by
    :func:`_parse_caps_section` when called earlier).  Buckets with
    no cap anywhere are uncapped (``inf``).
    """
    new_buckets: dict[str, list[str]] = {}
    inline_caps: dict[str, float] = {}
    if isinstance(raw, dict):
        for bucket_name, value in raw.items():
            if not isinstance(bucket_name, str):
                continue
            stages, cap = _parse_bucket_value(value)
            new_buckets[bucket_name] = stages
            if cap is not None:
                inline_caps[bucket_name] = cap
    new_caps: dict[str, float] = {}
    for name in new_buckets:
        if name in inline_caps:
            new_caps[name] = inline_caps[name]
        elif name in _YAML_CAPS:
            new_caps[name] = _YAML_CAPS[name]
        else:
            new_caps[name] = float("inf")
    return new_buckets, new_caps


def _parse_caps_section(raw: object) -> dict[str, float]:
    """Parse the top-level ``caps`` section into ``bucket_name -> cap``.

    Populates ``_YAML_CAPS`` (cleared first) and returns a copy.
    """
    yaml_caps: dict[str, float] = {}
    if isinstance(raw, dict):
        for bucket_name, cap in raw.items():
            if not isinstance(bucket_name, str):
                continue
            try:
                yaml_caps[bucket_name] = float(cap)
            except (TypeError, ValueError):
                continue
    _YAML_CAPS.clear()
    _YAML_CAPS.update(yaml_caps)
    return dict(yaml_caps)


def _parse_severity_weights_section(raw: object) -> dict[str, float]:
    """Parse the ``severity_weights`` section, returning yaml values verbatim.

    No Python-side defaults are merged in — yaml is the only source.
    Severities missing from the yaml (or invalid floats) are simply
    absent from the result, so :func:`_severity_weight` returns 0.0
    for them.
    """
    yaml_severity_weights: dict[str, float] = {}
    if isinstance(raw, dict):
        for sev, weight in raw.items():
            if not isinstance(sev, str):
                continue
            try:
                yaml_severity_weights[sev] = float(weight)
            except (TypeError, ValueError):
                continue
    _YAML_SEVERITY_WEIGHTS.clear()
    _YAML_SEVERITY_WEIGHTS.update(yaml_severity_weights)
    return yaml_severity_weights


def _parse_fallback_section(raw: object) -> str:
    """Parse the ``fallback`` section (missing/invalid -> "" = excluded)."""
    if isinstance(raw, str):
        return raw
    return ""


def _parse_summary_yaml(
    data: dict,
) -> tuple[
    dict[str, list[str]],
    dict[str, float],
    dict[str, float],
    tuple[tuple[float, Severity], ...] | None,
    str,
]:
    """Parse all summary tunables from a raw YAML mapping.

    Returns ``(new_buckets, new_caps, severity_weights, yaml_thresholds, fallback)``.
    Per-section errors are swallowed and that section loads as empty so a
    partially-valid config still completes.
    """
    # Caps must be parsed BEFORE buckets because _parse_buckets_section
    # reads _YAML_CAPS to look up per-bucket caps.
    _parse_caps_section(data.get("caps", {}))
    new_buckets, new_caps = _parse_buckets_section(data.get("buckets", {}))
    severity_weights = _parse_severity_weights_section(
        data.get("severity_weights", {})
    )
    fallback = _parse_fallback_section(data.get("fallback"))
    yaml_thresholds = _parse_risk_thresholds(data.get("risk_thresholds"))
    return new_buckets, new_caps, severity_weights, yaml_thresholds, fallback


def configure_summary(config_path: Path | None = None) -> None:
    """Load all summary tunables from YAML config.

    On missing / unreadable / unparseable yaml, logs a warning and
    installs empty runtime state (no buckets, no severity weights, no
    thresholds) so the scan still completes — but the resulting
    summary severity will be ``"none"`` until the config is fixed.
    This is called at module import time with the default path; the
    orchestrator may call it again with a custom path before running
    the scan.

    YAML schema (all sections optional):

        severity_weights:   {severity: weight}
        risk_thresholds:    [[score, severity], ...]   (any order)
        buckets:            {bucket_name: [stage, ...]}
                            or {bucket_name: {stages: [...], cap: 0.30}}
        caps:               {bucket_name: max_risk}
        fallback:           bucket name for unmapped stages ("" = excluded)

    Args:
        config_path: Path to a ``summary.yaml`` file.  ``None`` uses the
            project-default path.
    """
    global _FALLBACK_BUCKET  # noqa: PLW0603
    path = config_path or _DEFAULT_SUMMARY_CONFIG
    try:
        if not path.exists():
            logger.warning(
                "summary config not found at %s; using empty state", path
            )
            _apply_empty()
            return
        with open(path, encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        if not isinstance(data, dict):
            logger.warning(
                "summary config at %s is not a mapping; using empty state",
                path,
            )
            _apply_empty()
            return

        (
            new_buckets,
            new_caps,
            severity_weights,
            yaml_thresholds,
            fallback,
        ) = _parse_summary_yaml(data)
        _FALLBACK_BUCKET = fallback
        if yaml_thresholds is None:
            logger.warning(
                "summary config at %s has missing or invalid risk_thresholds; "
                "using built-in defaults",
                path,
            )
            yaml_thresholds = _DEFAULT_RISK_THRESHOLDS
        _apply_summary_config(
            new_buckets,
            new_caps,
            severity_weights,
            yaml_thresholds,
        )
    except Exception as exc:
        logger.warning(
            "summary config at %s failed to load (%s); using empty state",
            path,
            exc,
        )
        _apply_empty()


def _apply_empty() -> None:
    _YAML_CAPS.clear()
    _YAML_SEVERITY_WEIGHTS.clear()
    global _FALLBACK_BUCKET, _YAML_RISK_THRESHOLDS  # noqa: PLW0603
    _FALLBACK_BUCKET = ""
    _YAML_RISK_THRESHOLDS = None
    _apply_summary_config({}, {}, {}, ())


# ─── Public lookup helpers ──────────────────────────────────────────────────


def _get_bucket_name(stage_name: str) -> str:
    """Return the bucket for *stage_name* (or the fallback if unmapped)."""
    return _STAGE_TO_BUCKET.get(stage_name, _FALLBACK_BUCKET)


def _bucket_cap(bucket_name: str) -> float:
    """Return the risk cap for *bucket_name* (``inf`` when uncapped)."""
    return _ACTIVE_CAPS.get(bucket_name, float("inf"))


def _severity_weight(severity: str) -> float:
    return SEVERITY_WEIGHT.get(severity, 0.0)


# Initialize at module import time.
configure_summary()


# ─── Algorithm ──────────────────────────────────────────────────────────────


def _is_counted(f: Finding) -> bool:
    """Whether this finding contributes to the score (severity != 'none')."""
    return f.severity != "none"


def _scored_findings(
    findings: list[Finding],
    config: _ActiveConfig | None = None,
) -> list[Finding]:
    """Findings that contribute to the score and the summary confidence."""
    cfg = config or _legacy_config()
    scored: list[Finding] = []
    for f in findings:
        if not _is_counted(f) or f.verdict == "disagree":
            continue
        bucket = cfg.stage_to_bucket.get(f.stage, cfg.fallback)
        if bucket in cfg.buckets:
            scored.append(f)
    return scored


def _compute_risk_score(
    findings: list[Finding],
    config: _ActiveConfig | None = None,
) -> tuple[float, dict[str, float]]:
    """Compute one risk component per active bucket and return ``(max, components)``.

    Bucket names, member stages, per-bucket caps, severity weights, and
    risk thresholds are all read from the active YAML config (see
    :func:`configure_summary`) — there are no hardcoded values here.
    Adding a new bucket to ``summary.yaml`` automatically extends
    ``components`` and the overall score.

    Each component is the max over eligible findings of
    ``confidence * SEVERITY_WEIGHT[severity]``, capped at the bucket's
    configured ``cap`` (uncapped buckets use ``inf``).

    Only findings with ``verdict in (None, 'agree')`` count: AGREE
    findings from validators and all static-detector findings
    (``verdict=None``).  ``disagree`` findings are dropped.
    """
    cfg = config or _legacy_config()
    risks_by_bucket: dict[str, list[float]] = {b: [] for b in cfg.buckets}

    for f in _scored_findings(findings, cfg):
        weight = cfg.severity_weights.get(f.severity, 0.0)
        risk = f.confidence * weight
        bucket = cfg.stage_to_bucket.get(f.stage, cfg.fallback)
        risks_by_bucket[bucket].append(risk)

    components: dict[str, float] = {}
    overall = 0.0
    for bucket_name, risks in risks_by_bucket.items():
        cap = cfg.caps.get(bucket_name, float("inf"))
        comp = min(cap, max(risks)) if risks else 0.0
        components[bucket_name] = comp
        overall = max(overall, comp)
    return overall, components


def _map_severity(
    risk_score: float,
    config: _ActiveConfig | None = None,
) -> Severity:
    """Map risk_score to severity tier (descending thresholds).

    A risk_score of exactly 0.0 (no findings or all FP/uncertain) maps to
    ``"none"``.  Scores in (0.0, lowest_threshold) map to ``"low"``.
    """
    if risk_score <= 0.0:
        return "none"
    thresholds = (config or _legacy_config()).thresholds
    for threshold, severity in thresholds:
        if risk_score >= threshold:
            return severity
    return "low"


def _average_confidence(findings: list[Finding]) -> float:
    if not findings:
        return 0.0
    return round(sum(f.confidence for f in findings) / len(findings), 4)


class SummaryStage:
    """Sync aggregator stage (DAG sink).

    Receives upstream findings, applies the V14 risk-score formula, and
    emits a single ``Finding`` whose ``severity`` and ``confidence``
    drive ``ScanResult.overall_risk_level``.
    """

    name: ClassVar[str] = "summary"

    @staticmethod
    def _collect_upstream(upstream: UpstreamFindings) -> list[Finding]:
        """Flatten all upstream findings into a single list.

        Sorts by stage key for deterministic order.

        Args:
            upstream: Findings from dependent stages.

        Returns:
            Concatenated list ordered by stage key (sorted for stability).
        """
        all_findings: list[Finding] = []
        for stage_key in sorted(upstream.keys()):
            all_findings.extend(upstream[stage_key])
        return all_findings

    def run(
        self,
        ctx: SkillContext,
        upstream: UpstreamFindings,
        **params,
    ) -> list[Finding]:
        all_findings = self._collect_upstream(upstream)

        # Capture the active config once: another scan running concurrently
        # may reconfigure the module mid-run; this stage then keeps scoring
        # under the config that was active when it started.
        cfg = _CONTEXT_CONFIG.get() or _ACTIVE
        risk_score, components = _compute_risk_score(all_findings, cfg)
        severity = _map_severity(risk_score, cfg)
        scored = _scored_findings(all_findings, cfg)
        avg_confidence = _average_confidence(scored)
        total = len(scored)

        component_parts = ", ".join(
            f"{name}={value:.3f}" for name, value in sorted(components.items())
        )
        evidence = (
            f"V14 risk_score={risk_score:.4f} "
            f"({component_parts}); "
            f"{total} counted finding(s); avg_confidence={avg_confidence:.3f}"
        )

        return [
            Finding(
                rule_id="summary.overall",
                severity=severity,
                confidence=avg_confidence,
                evidence=evidence,
                stage="summary",
                category="other",
            )
        ]

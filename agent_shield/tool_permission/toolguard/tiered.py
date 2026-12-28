# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Layered command permission policy (R06-R12).

The engine expands candidates (original / unwrapped / subcommands).  This
component judges **one** candidate:

    approval → rules → tool baseline → defaults → ASK

Migrations from the develop engine (all component-internal, no new public
surface):
- M1: a rule with neither explicit ``action`` nor ``severity`` does not
  participate in judgement (develop skips it; the table below only maps
  non-empty severities).
- M2: a pipeline whose right-hand side is an interpreter from the develop
  ``_INTERPRETER_SINK_NAMES`` list lifts the candidate to the configured
  ``guard_actions.interpreter_sink`` level (default ASK), label
  ``tiered_policy:shell_guard:interpreter_sink``.
- M3: literal-command fast path (``match_literal_policy``) driven by
  ``skill_authorization.enabled``; it can only allow or hand back.
- d1: ``categories.shell`` injection resolves the shell tool set and expands
  the ``"shell"`` rule-tools shorthand at configure time.
"""

from __future__ import annotations

import inspect
import logging
import re
import sys
from collections.abc import Mapping
from fnmatch import translate
from functools import cached_property
from typing import Any

from ..fileguard.tool_categories import shell_tools_from_config
from ..fileguard.unix_bash_literal import (
    literal_shell_enabled,
    match_literal_pattern,
    parse_literal_shell,
    pattern_binds_command,
)
from ..models import PermissionLevel, PermissionResult
from ..routing import CandidateKind, RouteContext, supports_ast_subcommand_split
from . import shell_ast as _shell_ast
from .builtin_rules import SHELL_TOOLS, package_command_rules

logger = logging.getLogger(__name__)

_PREFIX = "tiered_policy"
_STRICTNESS = {
    PermissionLevel.DENY: 0,
    PermissionLevel.ASK: 1,
    PermissionLevel.UNDETERMINED: 2,
    PermissionLevel.ALLOW: 3,
}
_DEFAULT_SHELL_TOOLS = frozenset(SHELL_TOOLS)
_FALSE_STRINGS = frozenset({"false", "0", "no", "off"})
_PIPE_OPS = frozenset({"|", "|&"})
_SHELL_CATEGORY = "shell"

# M2: develop ``_INTERPRETER_SINK_NAMES`` — a pipeline whose RHS is one of
# these interpreters is an execution sink regardless of stdin / -c form.
_INTERPRETER_SINK_NAMES = frozenset({
    "bash", "sh", "zsh", "dash", "ash", "fish",
    "python", "python3", "pythonw", "py",
    "node", "nodejs",
    "ruby", "perl",
    "pwsh", "powershell",
    "cmd",
    "iex", "invoke-expression", "invoke-command",
})

_INTERPRETER_SINK_LABEL = f"{_PREFIX}:shell_guard:interpreter_sink"


def _as_rules(value: object) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [dict(item) for item in value if isinstance(item, Mapping)]


def _level(value: object) -> PermissionLevel | None:
    if not isinstance(value, str):
        return None
    try:
        return PermissionLevel(value.strip().lower())
    except ValueError:
        return None


def _rule_participates(rule: Mapping[str, Any]) -> bool:
    """M1: drop rules that carry neither an explicit action nor a severity.

    develop skips such rules in ``_collect_param_rule_hits`` (missing action),
    so a silent rule must not lift the decision to ASK.
    """
    if _level(rule.get("action")) is not None:
        return True
    return bool(str(rule.get("severity") or "").strip())


def _tools(rule: Mapping[str, Any], shell_tools: frozenset[str]) -> tuple[str, ...]:
    raw = rule.get("tools", ())
    values = (raw,) if isinstance(raw, str) else raw
    if not isinstance(values, (list, tuple, set, frozenset)):
        return ()
    expanded: list[str] = []
    for value in values:
        if not isinstance(value, str) or not value.strip():
            continue
        name = value.strip()
        if name == _SHELL_CATEGORY:
            # d1: the former unsupported "shell" shorthand now expands to the
            # configured (or default) shell tool set at configure time.
            expanded.extend(sorted(shell_tools))
        else:
            expanded.append(name)
    return tuple(expanded)


def _rule_targets_tool(
    rule: Mapping[str, Any], tool_name: str, shell_tools: frozenset[str],
) -> bool:
    names = rule["_tools"]
    return tool_name in names and all(name in shell_tools for name in names)


def _command_text(args: Mapping[str, Any]) -> str:
    return str(args.get("command", "") or args.get("cmd", "") or "").strip()


def _strictest(*levels: PermissionLevel) -> PermissionLevel:
    return min(levels, key=_STRICTNESS.__getitem__)


def _package_rules_enabled(value: object) -> bool:
    if isinstance(value, bool):
        return value
    return not (isinstance(value, str) and value.strip().lower() in _FALSE_STRINGS)


def _interpreter_sink_action(config: Mapping[str, Any]) -> PermissionLevel:
    """M2 response for the interpreter-sink check; mirrors the structure layer."""
    legacy = config.get("shell_guard")
    if isinstance(legacy, Mapping) and legacy.get("interpreter_sink") is False:
        return PermissionLevel.ALLOW
    configured = config.get("guard_actions")
    if isinstance(configured, Mapping):
        level = _level(configured.get("interpreter_sink"))
        if level is not None:
            return level
    return PermissionLevel.ASK


def _categories_shell_configured(config: Mapping[str, Any]) -> bool:
    raw = config.get("categories")
    names = raw.get("shell") if isinstance(raw, Mapping) else None
    return isinstance(names, list) and any(
        isinstance(name, str) and name.strip() for name in names
    )


def _compile_wildcard(pattern: str) -> re.Pattern[str] | None:
    """Prepare the original restricted wildcard matcher once at configuration."""
    # Exclude only shell metacharacters, newlines and NUL to prevent command
    # splicing; everything else (including non-ASCII) is allowed.
    chars = r"[^;|&`$()<>\\\n\r\x00]"
    normalized_pattern = pattern.replace("\\", "/")
    to_escape = set(".+^${}()|[]\\")
    escaped = "".join("\\" + char if char in to_escape else char for char in normalized_pattern)
    escaped = escaped.replace("?", chars)
    # A trailing " *" also matches the bare prefix (``git *`` matches ``git``),
    # so that tail becomes optional. Every other star still has to turn into a
    # character class: leaving one as a raw "*" makes it a regex quantifier on
    # the preceding character and silently breaks the glob (``python * -c *``
    # used to match ``python -c x`` but not ``python a.py -c x``).
    trailing_optional = escaped.endswith(" *")
    if trailing_optional:
        escaped = escaped[:-2]
    escaped = escaped.replace("*", chars + "*")
    if trailing_optional:
        escaped += "( " + chars + "*)?"
    flags = re.IGNORECASE if sys.platform == "win32" else 0
    try:
        return re.compile(escaped, flags)
    except re.error:
        return None


def _compile_restriction(pattern: str) -> re.Pattern[str]:
    # fnmatch uses atomic groups for repeated stars. Only * and ? are wildcards.
    glob = pattern.replace("\\", "/").replace("[", "[[]")
    expression = translate(glob)
    if glob.endswith(" *"):
        expression = f"(?:{expression}|{translate(glob[:-2])})"
    return re.compile(expression, re.IGNORECASE if sys.platform == "win32" else 0)


def _rule_matches(
    rule: Mapping[str, Any], command: str, decision: PermissionLevel = PermissionLevel.ALLOW,
) -> bool:
    if not command or not rule["_is_command"]:
        return False
    kind = rule["_kind"]
    if kind == "regex":
        return any(
            pattern.search(text)
            for pattern in rule["_patterns"]
            for text in (command, command.replace("\\", "/"))
        )
    if kind == "wildcard":
        restrictive = decision in {PermissionLevel.ASK, PermissionLevel.DENY}
        pattern = rule["_restriction"] if restrictive else rule["_wildcard"]
        return pattern is not None and pattern.fullmatch(command.replace("\\", "/")) is not None
    return command == rule["_exact"]


def _literal_rule_matches(rule: Mapping[str, Any], command: str) -> bool:
    """Fast-path matching: wildcard patterns use literal-pattern semantics."""
    if not command or not rule["_is_command"]:
        return False
    kind = rule["_kind"]
    if kind == "regex":
        return any(
            pattern.search(text)
            for pattern in rule["_patterns"]
            for text in (command, command.replace("\\", "/"))
        )
    if kind == "wildcard":
        pattern = rule.get("_pattern_raw")
        return bool(pattern) and match_literal_pattern(command, pattern)
    return command == rule["_exact"]


def _pattern(rule: Mapping[str, Any]) -> str | None:
    pattern = rule.get("pattern")
    return pattern.strip() if isinstance(pattern, str) and pattern.strip() else None


def _rule_level(rule: Mapping[str, Any], permission_mode: str) -> PermissionLevel:
    action = _level(rule.get("action"))
    if action is not None:
        return action
    severity = str(rule.get("severity") or "").strip().upper()
    if not severity:
        # Unreachable for configured rules (M1 filters them); stay fail-closed.
        return PermissionLevel.ASK
    if severity == "LOW":
        return PermissionLevel.ALLOW
    if severity == "MEDIUM":
        return PermissionLevel.ASK if permission_mode == "strict" else PermissionLevel.ALLOW
    if severity == "HIGH":
        return PermissionLevel.ASK
    if severity == "CRITICAL":
        return PermissionLevel.DENY if permission_mode == "strict" else PermissionLevel.ASK
    return PermissionLevel.ASK


def _rule_label(namespace: str, rule: Mapping[str, Any]) -> str:
    rid = rule.get("id")
    return f"{namespace}[{rid}]" if isinstance(rid, str) and rid else f"{namespace}[?]"


def _sink_basename(sub: Any) -> str:
    argv = getattr(sub, "argv", ()) or ()
    if argv:
        token = str(argv[0])
    else:
        text = str(getattr(sub, "text", "") or "").strip()
        token = text.split()[0] if text.split() else ""
    base = token.strip("\"'").replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base[:-4] if base.endswith(".exe") else base


class TieredPolicyComponent:
    """Judge one candidate: approvals, rules, tool baselines and defaults."""

    def __init__(self) -> None:
        self._config: dict[str, Any] = {}
        self._shell_tools: frozenset[str] = _DEFAULT_SHELL_TOOLS
        self._categories_shell_explicit = False
        self._sink_action = PermissionLevel.ASK
        self._tools: dict[str, tuple[PermissionLevel, str]] = {}
        self._default: PermissionLevel | None = None
        self._builtin_rules: list[dict[str, Any]] = []
        self._user_rules: list[dict[str, Any]] = []
        self._approval_overrides: list[dict[str, Any]] = []

    def configure(self, config: Mapping[str, object]) -> None:
        """Prepare this component's rule state from the complete engine config."""
        if not isinstance(config, Mapping):
            raise TypeError("config must be a mapping")
        prepared = dict(config)
        self._config = prepared
        self._shell_tools = shell_tools_from_config(prepared)
        self._categories_shell_explicit = _categories_shell_configured(prepared)
        self._sink_action = _interpreter_sink_action(prepared)
        tools = prepared.get("tools")
        defaults = prepared.get("defaults")
        all_rules = [rule for rule in _as_rules(prepared.get("rules")) if _rule_participates(rule)]
        overrides = _as_rules(prepared.get("approval_overrides"))
        mode = str(prepared.get("permission_mode", "normal")).strip().lower()
        if mode not in {"normal", "strict"}:
            mode = "normal"

        builtins = [rule for rule in all_rules if rule.get("layer") == "builtin"]
        users = [rule for rule in all_rules if rule.get("layer") != "builtin"]
        if not _package_rules_enabled(prepared.get("package_builtin_rules")):
            builtins = []
        elif not builtins:
            builtins = package_command_rules()
            if self._categories_shell_explicit:
                # d1: package detectors follow the injected shell tool set.
                builtins = [{**rule, "tools": sorted(self._shell_tools)} for rule in builtins]

        # A user action override is addressed by one tool name plus the pattern, never a
        # rule id.  It replaces the action of that builtin detector for that tool only.
        builtin_pairs: set[tuple[str, str]] = set()
        for rule in builtins:
            pattern = _pattern(rule)
            if pattern is None:
                continue
            for tool in _tools(rule, self._shell_tools):
                builtin_pairs.add((tool, pattern))
        action_overrides: dict[tuple[str, str], PermissionLevel] = {}
        configured_users: list[dict[str, Any]] = []
        for rule in users:
            pattern = _pattern(rule)
            action = _level(rule.get("action"))
            covered: set[str] = set()
            if pattern is not None and action is not None:
                covered = {tool for tool in _tools(rule, self._shell_tools) if (tool, pattern) in builtin_pairs}
                action_overrides.update({(tool, pattern): action for tool in covered})
            remaining = [tool for tool in _tools(rule, self._shell_tools) if tool not in covered]
            if covered and not remaining:
                continue
            configured_users.append(
                self._prepare_rule(
                    {**rule, "tools": remaining} if covered else rule, mode, self._shell_tools,
                )
            )
        configured_builtins: list[dict[str, Any]] = []
        for rule in builtins:
            prepared_rule = self._prepare_rule(dict(rule), mode, self._shell_tools)
            pattern = _pattern(rule)
            prepared_rule["_by_tool"] = {
                tool: action_overrides[(tool, pattern)]
                for tool in prepared_rule["_tools"]
                if pattern is not None and (tool, pattern) in action_overrides
            }
            configured_builtins.append(prepared_rule)
        prepared_overrides = [
            self._prepare_rule(rule, mode, self._shell_tools) for rule in overrides
        ]
        baselines: dict[str, tuple[PermissionLevel, str]] = {}
        for name, raw in (tools.items() if isinstance(tools, Mapping) else ()):
            suffix = ".*" if isinstance(raw, Mapping) else ""
            level = _level(raw.get("*") if isinstance(raw, Mapping) else raw)
            if level is not None:
                baselines[name] = (level, f"tools.{name}{suffix}")

        self._tools = baselines
        self._default = _level(defaults.get("*")) if isinstance(defaults, Mapping) else None
        self._builtin_rules = configured_builtins
        self._user_rules = configured_users
        self._approval_overrides = prepared_overrides

    @cached_property
    def _supports_approval_audit(self) -> bool:
        return all(
            "_audit" in inspect.signature(hook).parameters
            for hook in (self.match_approval, self._approval)
        )

    def without_approvals(self):
        if not self._approval_overrides:
            return self
        fresh = type(self)()
        fresh.configure({**self._config, "approval_overrides": []})
        return fresh

    def match_approval(
        self, tool_name: str, command: str, *, _audit: dict | None = None
    ) -> PermissionResult | None:
        """Return ALLOW when ``command`` hits an approval override; else ``None``.

        Used by the engine for whole-call / per-candidate short-circuits.
        """

        if _audit is None:
            hit = self._approval(tool_name, command)
        else:
            hit = self._approval(tool_name, command, _audit=_audit)
        if hit is None:
            return None
        return self._result(*hit)

    async def evaluate(
        self,
        tool_name: str,
        tool_args: Mapping[str, object],
        *,
        route: RouteContext | None = None,
    ) -> PermissionResult | None:
        """Judge one candidate (approval / rules / baseline / defaults)."""

        baseline = self._tools.get(tool_name)
        command = _command_text(tool_args)
        is_shell = bool(route is not None and route.is_shell) or tool_name in self._shell_tools
        sink = self._interpreter_sink_hit(command, route, is_shell)
        judged = self._judge(tool_name, command, baseline, is_shell=is_shell)
        if sink is None:
            return None if judged is None else self._result(*judged)
        sink_result = self._result(*sink)
        if judged is None:
            return sink_result
        judged_result = self._result(*judged)
        if _STRICTNESS[judged_result.permission] < _STRICTNESS[sink_result.permission]:
            return judged_result
        # Equal or stricter sink: the interpreter-sink label wins the tie so
        # hosts can attribute the lift to the structure口径 (develop parity).
        return sink_result

    def _interpreter_sink_hit(
        self,
        command: str,
        route: RouteContext | None,
        is_shell: bool,
    ) -> tuple[PermissionLevel, str] | None:
        """M2: pipeline whose RHS basename is a known interpreter → configured level."""
        if not is_shell or self._sink_action is PermissionLevel.ALLOW:
            return None
        if not command or "|" not in command:
            return None
        # Subcommand candidates have no pipeline context; the structure floor
        # owns parse failures.
        if route is not None and route.kind is CandidateKind.SUBCOMMAND:
            return None
        dialect = route.command_dialect if route is not None else None
        if not supports_ast_subcommand_split(dialect):
            return None
        # Module-attribute access keeps the parse patchable in tests, in line
        # with the structure layer.
        parse = _shell_ast.parse_shell_for_permission(command, dialect=dialect)
        if parse.kind != "ok":
            return None
        leaves = parse.subcommands
        for _left, op, right in parse.edges:
            if op in _PIPE_OPS and 0 <= right < len(leaves):
                if _sink_basename(leaves[right]) in _INTERPRETER_SINK_NAMES:
                    return self._sink_action, _INTERPRETER_SINK_LABEL
        # Compat when stubs omit edges: parent_operators on non-first leaves.
        for sub in leaves[1:]:
            ops = sub.parent_operators or ()
            if not any(op in _PIPE_OPS for op in ops):
                continue
            if _sink_basename(sub) in _INTERPRETER_SINK_NAMES:
                return self._sink_action, _INTERPRETER_SINK_LABEL
        return None

    def match_literal_policy(
        self,
        tool_name: str,
        tool_args: Mapping[str, object],
        *,
        _audit: list[dict] | None = None,
    ) -> PermissionResult | None:
        """M3 literal fast path: explicit allow, inherited deny, or hand back.

        Active only when the host wrote ``skill_authorization.enabled`` and the
        invocation can run as POSIX. The whole command (heredoc body included)
        must parse as literal commands. Whole-command restrictions decide
        first (DENY short-circuits, ASK blocks the fast path); every literal
        call is then judged on its own and the strictest wins. Without
        per-call binding evidence the fast path returns ``None`` so the regular
        pipeline keeps shell_guard / HITL behaviour. Windows never enables it
        (``parse_literal_shell`` returns ``None`` on ``nt``).
        """

        if not literal_shell_enabled(self._config, tool_name, tool_args):
            return None
        if tool_name not in self._shell_tools:
            return None
        command = _command_text(tool_args)
        plan = parse_literal_shell(command)
        if plan is None:
            return None
        baseline = self._tools.get(tool_name)
        if baseline is not None and baseline[0] is PermissionLevel.DENY:
            return self._result(*baseline)
        explicit = True
        hit = self._rules_only(tool_name, command)
        if hit is not None:
            level, label = hit
            if level is PermissionLevel.DENY:
                return self._result(PermissionLevel.DENY, f"{_PREFIX}:full_command:{label}")
            if level is not PermissionLevel.ALLOW:
                explicit = False
        decisions: list[tuple[str, PermissionLevel, str]] = []
        receipts = [{} for _ in plan.commands] if _audit is not None else None
        for index, call in enumerate(plan.commands):
            receipt = receipts[index] if receipts is not None else None
            permission, matched = self._literal_single_invocation(
                tool_name, call.text, baseline, _audit=receipt
            )
            decisions.append((call.text, permission, matched))
            explicit = explicit and self._literal_explicit_allow(tool_name, call)
        permission, matched = self._aggregate_literal(decisions)
        if permission is PermissionLevel.DENY or explicit:
            if _audit is not None and receipts is not None:
                for index, (_, level, label) in enumerate(decisions):
                    if level == permission and (len(decisions) > 1 or receipts[index]):
                        _audit.append({
                            "subcommand": index, "legacy_rule": label, **receipts[index],
                        })
            return self._result(permission, matched)
        return None

    def _literal_param_hits(
        self,
        rules: list[dict[str, Any]],
        namespace: str,
        tool_name: str,
        command: str,
    ) -> list[tuple[PermissionLevel, str]]:
        hits: list[tuple[PermissionLevel, str]] = []
        for rule in rules:
            decision = rule["_by_tool"].get(tool_name, rule["_decision"])
            if not _rule_targets_tool(rule, tool_name, self._shell_tools):
                continue
            if not _literal_rule_matches(rule, command):
                continue
            hits.append((decision, _rule_label(namespace, rule)))
        return hits

    def _literal_override_hits(
        self,
        tool_name: str,
        command: str,
        rules: list[dict[str, Any]] | None = None,
        *, _audit: dict | None = None,
    ) -> list[str]:
        labels: list[str] = []
        for rule in (self._approval_overrides if rules is None else rules):
            if rule["_explicit_action"] is not PermissionLevel.ALLOW:
                continue
            if not _rule_targets_tool(rule, tool_name, self._shell_tools):
                continue
            if not _literal_rule_matches(rule, command):
                continue
            labels.append(_rule_label("approval_overrides", rule))
            if _audit is not None:
                _audit.setdefault("approval_ids", []).append(rule.get("id"))
        return labels

    @staticmethod
    def _finalize_literal(
        hits: list[tuple[PermissionLevel, str]], namespace: str,
    ) -> tuple[PermissionLevel, str]:
        if any(level is PermissionLevel.DENY for level, _ in hits):
            labels = sorted({label for level, label in hits if level is PermissionLevel.DENY})
            return PermissionLevel.DENY, f"{_PREFIX}:{namespace}:deny:" + "+".join(labels)
        level = _strictest(*(level for level, _ in hits))
        labels = sorted({label for hit_level, label in hits if hit_level is level})
        return level, f"{_PREFIX}:{namespace}:" + "+".join(labels)

    def _literal_single_invocation(
        self,
        tool_name: str,
        command: str,
        baseline: tuple[PermissionLevel, str] | None,
        *, _audit: dict | None = None,
    ) -> tuple[PermissionLevel, str]:
        """develop ordering: builtin deny → user deny → overrides → hits → baseline."""
        builtin_hits = self._literal_param_hits(self._builtin_rules, "builtin", tool_name, command)
        if any(level is PermissionLevel.DENY for level, _ in builtin_hits):
            return self._finalize_literal(builtin_hits, "builtin")
        user_hits = self._literal_param_hits(self._user_rules, "rules", tool_name, command)
        if any(level is PermissionLevel.DENY for level, _ in user_hits):
            return self._finalize_literal(user_hits, "rules")
        override_labels = self._literal_override_hits(tool_name, command, _audit=_audit)
        if override_labels:
            return (
                PermissionLevel.ALLOW,
                f"{_PREFIX}:approval_overrides:" + "+".join(sorted(set(override_labels))),
            )
        if builtin_hits:
            return self._finalize_literal(builtin_hits, "builtin")
        if user_hits:
            return self._finalize_literal(user_hits, "rules")
        if baseline is not None:
            return baseline
        if self._default is not None:
            return self._default, f"{_PREFIX}:defaults.*"
        return PermissionLevel.ASK, f"{_PREFIX}:fallback(no_config)"

    def _literal_explicit_allow(self, tool_name: str, call: Any) -> bool:
        """Explicit evidence: an override / user allow rule bound to this call."""
        for override in self._approval_overrides:
            pattern = override.get("_pattern_raw")
            if not (isinstance(pattern, str) and pattern and pattern_binds_command(pattern, call)):
                continue
            if self._literal_override_hits(tool_name, call.text, rules=[override]):
                return True
        if self._literal_param_hits(self._builtin_rules, "builtin", tool_name, call.text):
            return False
        for rule in self._user_rules:
            pattern = rule.get("_pattern_raw")
            if not (isinstance(pattern, str) and pattern and pattern_binds_command(pattern, call)):
                continue
            hits = self._literal_param_hits([rule], "rules", tool_name, call.text)
            if hits and all(level is PermissionLevel.ALLOW for level, _ in hits):
                return True
        return False

    @staticmethod
    def _aggregate_literal(
        decisions: list[tuple[str, PermissionLevel, str]],
    ) -> tuple[PermissionLevel, str]:
        if not decisions:
            return PermissionLevel.ASK, f"{_PREFIX}:shell_subcommands:fallback"
        if len(decisions) == 1:
            _text, permission, matched = decisions[0]
            return permission, matched
        final = _strictest(*(permission for _, permission, _ in decisions))
        contributing = sorted({
            f"{command}=>{matched_rule}"
            for command, permission, matched_rule in decisions
            if permission is final
        })
        if not contributing:
            return final, f"{_PREFIX}:shell_subcommands"
        return final, f"{_PREFIX}:shell_subcommands:" + "+".join(contributing)

    def _judge(
        self,
        tool_name: str,
        command: str,
        baseline: tuple[PermissionLevel, str] | None,
        *,
        is_shell: bool,
    ) -> tuple[PermissionLevel, str] | None:
        """One judgement: overrides, rules, tool baseline, defaults; shell ASK fallback."""
        approval = self._approval(tool_name, command)
        if approval is not None:
            return approval
        hit = self._rules_only(tool_name, command)
        if hit is not None:
            return hit
        if baseline is not None:
            return baseline
        if self._default is not None:
            return self._default, f"{_PREFIX}:defaults.*"
        # Shell stays fail-closed; non-shell abstains so Net/File can speak alone.
        if is_shell:
            return PermissionLevel.ASK, f"{_PREFIX}:fallback(no_config)"
        return None

    def _approval(
        self, tool_name: str, command: str, *, _audit: dict | None = None
    ) -> tuple[PermissionLevel, str] | None:
        labels = []
        for rule in self._approval_overrides:
            if rule["_explicit_action"] is not PermissionLevel.ALLOW:
                continue
            if not _rule_targets_tool(rule, tool_name, self._shell_tools):
                continue
            if not _rule_matches(rule, command):
                continue
            labels.append(_rule_label("approval_overrides", rule))
            if _audit is not None:
                _audit.setdefault("approval_ids", []).append(rule.get("id"))
        labels = sorted(set(labels))
        if not labels:
            return None
        return PermissionLevel.ALLOW, f"{_PREFIX}:approval_overrides:" + "+".join(labels)

    def _rules_only(
        self,
        tool_name: str,
        command: str,
    ) -> tuple[PermissionLevel, str] | None:
        hits: list[tuple[PermissionLevel, str, str]] = []
        for namespace, rules in (("builtin", self._builtin_rules), ("rules", self._user_rules)):
            for rule in rules:
                decision = rule["_by_tool"].get(tool_name, rule["_decision"])
                if _rule_targets_tool(rule, tool_name, self._shell_tools) and _rule_matches(
                    rule, command, decision,
                ):
                    hits.append((decision, namespace, _rule_label(namespace, rule)))
        if not hits:
            return None
        level = _strictest(*(hit[0] for hit in hits))
        selected = sorted({label for hit_level, _, label in hits if hit_level is level})
        namespaces = {ns for hit_level, ns, _ in hits if hit_level is level}
        namespace = "builtin" if namespaces == {"builtin"} else "rules"
        severity_label = ":deny" if level is PermissionLevel.DENY else ""
        return level, f"{_PREFIX}:{namespace}{severity_label}:" + "+".join(selected)

    @staticmethod
    def _prepare_rule(
        rule: dict[str, Any], mode: str, shell_tools: frozenset[str],
    ) -> dict[str, Any]:
        """Compile regex rules once during configuration, not per evaluation."""
        rule["_tools"] = _tools(rule, shell_tools)
        rule["_is_command"] = str(rule.get("match_type") or "command").strip().lower() == "command"
        rule["_decision"] = _rule_level(rule, mode)
        rule["_by_tool"] = {}
        rule["_explicit_action"] = _level(rule.get("action"))
        raw = rule.get("pattern")
        pattern = raw.strip() if isinstance(raw, str) else ""
        rule["_pattern_raw"] = pattern
        if pattern.lower().startswith("re:"):
            rule["_kind"] = "regex"
            patterns = []
            expression = pattern[3:].strip()
            flags = re.IGNORECASE if sys.platform == "win32" else 0
            try:
                patterns.append(re.compile(expression, flags))
            except re.error:
                if "|" in expression:
                    for part in expression.split("|"):
                        if not part.strip():
                            continue
                        try:
                            patterns.append(re.compile(part.strip(), flags))
                        except re.error:
                            continue
                logger.warning("Invalid command rule regex")
            rule["_patterns"] = tuple(patterns)
        elif any(char in pattern for char in "*?["):
            rule["_kind"] = "wildcard"
            rule["_wildcard"] = _compile_wildcard(pattern)
            rule["_restriction"] = _compile_restriction(pattern)
        else:
            rule["_kind"] = "exact"
            rule["_exact"] = pattern
        return rule

    @staticmethod
    def _result(level: PermissionLevel, matched_rule: str) -> PermissionResult:
        if level is PermissionLevel.DENY:
            reason = f"Denied by rule: {matched_rule}"
        elif level is PermissionLevel.ASK:
            reason = f"Requires approval: {matched_rule}"
        else:
            reason = matched_rule
        return PermissionResult(permission=level, matched_rule=matched_rule, reason=reason)


__all__ = ["TieredPolicyComponent"]

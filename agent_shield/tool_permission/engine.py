# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Unified security permission entry point."""

from __future__ import annotations

import copy
import inspect
import logging
from collections.abc import Mapping
from typing import Any

from agent_shield._log_secrets import redact_secrets

from ._log_resources import decision_details, reference, rule_for_log, target_summary
from .component import PermissionComponent
from .delguard.component import DeletionGuardComponent
from .fileguard.component import FileGuardComponent, ImmutableControlPlaneComponent
from .fileguard.file_tool_specs import lookup_file_tool_specs
from .fileguard.git_control_plane import check_git_tool
from .fileguard.tool_categories import shell_tools_from_config
from .hostguard import HostGuardComponent
from .meta_tools import META_TOOL_MAX_DEPTH, resolve_meta_tool_expansion
from .models import PermissionLevel, PermissionResult, PathHit, RiskLevel
from .netguard import NetGuardComponent
from .netguard.component import _URL_ARG_KEYS, extract_fetch_url
from .routing import (
    CandidateKind,
    CommandDialect,
    RouteContext,
    is_network_tool,
    is_shell_tool,
    resolve_dialect,
    supports_ast_subcommand_split,
)
from .shell_structure import (
    ShellStructureOutcome,
    analyze_shell_for_permission,
    guard_actions_from_config,
)
from .toolguard.command_allowlist import CommandAllowlistComponent
from .toolguard.command_canonicalize import canonicalize_shell_command_for_permission
from .toolguard.destructive_warning import DestructiveWarningComponent
from .toolguard.high_risk_command import HighRiskCommandComponent
from .toolguard.injection import InjectionComponent
from .toolguard.tiered import TieredPolicyComponent
from .undetermined_guard import UndeterminedShellGuardComponent

logger = logging.getLogger(__name__)

_COMPONENT_BY_NAME: dict[str, type[Any]] = {
    "host_guard": HostGuardComponent,
    "file_guard": FileGuardComponent,
    "deletion_guard": DeletionGuardComponent,
    "high_risk_command": HighRiskCommandComponent,
}


def _parse_always_on_components(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    names: list[str] = []
    for item in value:
        if isinstance(item, str) and item.strip():
            names.append(item.strip())
    return tuple(names)


def _level_text(result: PermissionResult, *, with_rule: bool = True) -> str:
    if result.permission is not None:
        level = result.permission.value
        if with_rule and result.matched_rule:
            return f"{level}({rule_for_log(result.matched_rule)})"
        return level
    # Warning-only results (e.g. DestructiveWarning) must not look like abstention.
    if with_rule and result.warnings:
        return f"warn({result.warnings!r})"
    return "none"


# Match whole names so token_count, secret_path and sort_key remain useful in logs.
_LOG_CREDENTIAL_KEYS = {
    "accesskey",
    "accesstoken",
    "apikey",
    "apitoken",
    "authorization",
    "authtoken",
    "bearer",
    "bearertoken",
    "clientsecret",
    "cookie",
    "cookies",
    "credential",
    "credentials",
    "idtoken",
    "jwt",
    "keysecret",
    "passwd",
    "password",
    "privatekey",
    "proxyauthorization",
    "refreshtoken",
    "secret",
    "secretkey",
    "sessiontoken",
    "setcookie",
    "token",
    "xapikey",
}
_LOG_ARG_PLAIN_MAX = 32
_LOG_ARG_KEEP = 4


def _mask_long_str(value: str) -> str:
    if len(value) <= _LOG_ARG_PLAIN_MAX:
        return value
    return f"{value[:_LOG_ARG_KEEP]}…{value[-_LOG_ARG_KEEP:]}(len={len(value)})"


def _redact_args_for_log(value: Any) -> Any:
    """Hide credential values and shorten other long strings for decision logs."""

    if isinstance(value, str):
        return _mask_long_str(redact_secrets(value))
    if isinstance(value, Mapping):
        redacted = {}
        for key, item in value.items():
            name = str(key)
            normalized = name.strip().lower().replace("-", "").replace("_", "").replace(" ", "")
            redacted[name] = (
                "***" if normalized in _LOG_CREDENTIAL_KEYS else _redact_args_for_log(item)
            )
        return redacted
    if isinstance(value, (list, tuple)):
        return [_redact_args_for_log(item) for item in value]
    return value


def _command_text(args: Mapping[str, Any]) -> str:
    return str(args.get("command", "") or args.get("cmd", "") or "").strip()


def _with_command(tool_args: Mapping[str, Any], command: str) -> dict[str, Any]:
    sub_args = dict(tool_args)
    if "command" in sub_args or "cmd" not in sub_args:
        sub_args["command"] = command
    if "cmd" in sub_args:
        sub_args["cmd"] = command
    return sub_args


class PermissionEngine:
    """Own component lifecycle and aggregate security decisions.

    Component construction stays private. Applications use this facade for
    execution decisions, raw policy queries and atomic configuration updates.
    """

    def __init__(self, config: Mapping[str, Any] | None = None, *, label: str = "") -> None:
        """Build the engine; ``label`` only tags this engine's log lines (e.g. its config key)."""

        self._label = label
        self._components: tuple[PermissionComponent, ...] = ()
        self._config: dict[str, Any] = {}
        self._enabled = True
        self._always_on_names: tuple[str, ...] = ()
        self._tiered: TieredPolicyComponent | None = None
        self._shell_tools: frozenset[str] | None = None
        self._guard_actions = guard_actions_from_config({})
        self._install(config or {})

    @staticmethod
    def _build_components() -> tuple[PermissionComponent, ...]:
        """Create the engine-owned components."""

        components = [
            InjectionComponent(),
            CommandAllowlistComponent(),
            DestructiveWarningComponent(),
            HighRiskCommandComponent(),
            TieredPolicyComponent(),
            HostGuardComponent(),
            FileGuardComponent(),
            DeletionGuardComponent(),
            ImmutableControlPlaneComponent(),
            NetGuardComponent(),
            UndeterminedShellGuardComponent(),
        ]
        return tuple(components)

    def _install(self, config: Mapping[str, Any]) -> None:
        """Build and configure a fresh component set, then swap it in.

        Nothing current is touched until every new component is configured, so
        a failure leaves the old components and config fully in force.  Calls
        already running keep the component tuple they started with.
        """

        snapshot = copy.deepcopy(dict(config))
        enabled = snapshot.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ValueError("config 'enabled' must be a boolean")  # noqa: TRY004
        components = self._build_components()
        for component in components:
            component.configure(snapshot)
        tiered = next(
            (c for c in components if isinstance(c, TieredPolicyComponent)),
            None,
        )
        self._components = components
        self._tiered = tiered
        self._config = snapshot
        self._enabled = enabled
        # d1: resolved ``categories.shell`` (falls back to the hardcoded set).
        self._shell_tools = shell_tools_from_config(snapshot)
        self._always_on_names = _parse_always_on_components(
            snapshot.get("always_on_components")
        )
        self._guard_actions = guard_actions_from_config(snapshot)

    def _resolve_always_on_components(self) -> tuple[PermissionComponent, ...]:
        """Map ``always_on_components`` names to installed instances; skip unknown."""

        resolved: list[PermissionComponent] = []
        for name in self._always_on_names:
            component_type = _COMPONENT_BY_NAME.get(name)
            if component_type is None:
                continue
            for component in self._components:
                if isinstance(component, component_type):
                    resolved.append(component)
                    break
        return tuple(resolved)

    async def check_permission(
        self,
        tool_name: str,
        tool_args: Mapping[str, Any],
    ) -> PermissionResult:
        """Evaluate one tool call, retaining Git protection when disabled.

        When ``enabled`` is false, components listed in ``always_on_components``
        still run; other components stay skipped.
        """

        self._validate_call(tool_name, tool_args)
        if self._enabled:
            return await self._evaluate_expanded(tool_name, tool_args, depth=0)
        always_on = self._resolve_always_on_components()
        return await self._evaluate_expanded(
            tool_name,
            tool_args,
            depth=0,
            components=always_on,
        )

    async def _evaluate_expanded(
        self,
        tool_name: str,
        tool_args: Mapping[str, Any],
        *,
        depth: int,
        components: tuple[PermissionComponent, ...] | None = None,
    ) -> PermissionResult:
        """Evaluate the outer call, then any registered meta-tool inner call.

        转发类 meta-tool（经 :mod:`~agent_shield.tool_permission.meta_tools` 注册）
        的外层参数对组件不透明：外层默认放行不能携带内层命令穿透。外层照常
        判定，命中注册转发器时对内层 ``(tool_name, tool_args)`` 递归判定并合
        并取最严——宿主对转发器本身的显式规则（如 deny）依然生效。合并序内
        层在前：同级平手时保留内层的 matched_rule / reason，审批卡与日志展示
        的是真实命令命中的规则而非外层 defaults。
        """
        result = await self._evaluate(tool_name, tool_args, components=components)
        expansion = resolve_meta_tool_expansion(tool_name, tool_args)
        if expansion is None:
            return result
        inner_name, inner_args = expansion
        logger.info(
            "permission.engine.meta_expansion key=%s outer=%s inner=%s depth=%s",
            self._label,
            tool_name,
            inner_name,
            depth,
        )
        if depth >= META_TOOL_MAX_DEPTH:
            # 封顶处外层仍是注册转发器：信封判定会走 defaults 放行，等于在
            # 更深嵌套上重新打开本修复要堵的绕过。判定域 fail-closed（对照
            # 宿主装配域 fail-open 的分野），并入一次不可静默放行的 ASK 交
            # 用户裁决，外层显式 DENY 仍按最严保留。
            capped = PermissionResult(
                permission=PermissionLevel.ASK,
                matched_rule="meta_tool_depth_cap",
                reason=(
                    "meta-tool nesting exceeds expansion depth cap "
                    f"{META_TOOL_MAX_DEPTH}; refusing to judge the envelope alone"
                ),
            )
            return self._merge_results([capped, result])
        inner_result = await self._evaluate_expanded(
            inner_name,
            inner_args,
            depth=depth + 1,
            components=components,
        )
        return self._merge_results([inner_result, result])

    async def evaluate_global_policy_directly(
        self,
        tool_name: str,
        tool_args: Mapping[str, Any],
    ) -> tuple[PermissionLevel | None, str | None]:
        """Return the raw ``(permission, matched_rule)`` of one tool call.

        Runs the same checks as :meth:`check_permission` but is not
        short-circuited by the ``enabled`` switch. Immutable control-plane
        protection is the exception: that component stays unloaded while
        ``enabled`` is false.
        """

        self._validate_call(tool_name, tool_args)
        # 与 check_permission 同一判定序（含注册转发器展开）：本入口的契约就是
        # "同样的检查、只差 enabled 短路"，且返回值形态 (permission, matched_rule)
        # 可直接用于宿主决策——若此处仅评外层，注册转发器的内层命令会经这个
        # 兄弟 API 重新拿到外层 defaults 的放行，等于在 check_permission 之外
        # 漏开一条 #6499 同型旁路。
        result = await self._evaluate_expanded(tool_name, tool_args, depth=0)
        return result.permission, result.matched_rule

    async def evaluate_tiered_policy_directly(
        self,
        tool_name: str,
        tool_args: Mapping[str, Any],
    ) -> tuple[PermissionLevel | None, str | None]:
        """Return the raw tiered-layer ``(permission, matched_rule)`` of one call.

        Raw policy query beside :meth:`evaluate_global_policy_directly`
        (manager-level public semantics per the P4 planning ruling). Only the
        tiered component's rule layer runs, mirroring the develop engine's
        ``evaluate_tiered_policy``: no meta-tool expansion, no shell-structure
        floor, and not short-circuited by the ``enabled`` switch (a raw query
        reaches the component directly). No hit yields ``(None, None)``
        instead of a synthesized level, so callers can tell "the rule layer
        has no opinion" apart from an ASK.
        """

        self._validate_call(tool_name, tool_args)
        tiered = self._tiered
        if tiered is None:
            return None, None
        # M3 literal fast path first: develop settles the whole tiered layer
        # with the literal verdict before any rule evaluation.
        literal = tiered.match_literal_policy(tool_name, tool_args)
        if literal is not None:
            return literal.permission, literal.matched_rule
        # Same candidate expansion as check_permission (original / unwrapped /
        # subcommands) so the tiered-only view judges the identical candidate
        # set; the collected structure verdicts are deliberately dropped —
        # this query is the rule layer only, the structure floor must not vote.
        candidates, _structure_verdicts, _summary = self._expand(
            tool_name,
            tool_args,
            analyze=self._analyze,
            shell_tools=self._shell_tools,
        )
        verdicts: list[PermissionResult] = []
        for route, cand_args in candidates:
            result = await tiered.evaluate(tool_name, cand_args, route=route)
            if result is not None:
                verdicts.append(result)
        if not verdicts:
            return None, None
        merged = self._merge_results(verdicts)
        return merged.permission, merged.matched_rule

    def evaluate_component(
        self,
        name: str,
        tool_name: str,
        tool_args: Mapping[str, Any],
    ) -> PermissionResult | None:
        """Run one configured component and ignore every other component.

        ``check_permission`` still merges injection, allowlist, tiered policy,
        host guard, file guard, deletion guard, and net guard. Callers that
        own only one of those decisions use this method so the other
        components cannot vote.
        """

        component = self._named_component(name)
        self._validate_call(tool_name, tool_args)
        # Isolation API: ORIGINAL candidate only (no interests filtering).
        route, cand_args = self.build_candidates(tool_name, tool_args)[0]
        outcome = self._evaluate_component(component, tool_name, cand_args, route)
        try:
            outcome.send(None)
        except StopIteration as stop:
            return stop.value
        outcome.close()
        raise RuntimeError(f"{name} evaluate suspended; use check_permission")

    def component_active(self, name: str) -> bool:
        """Whether configure left the named component with work to do."""

        component = self._named_component(name)
        active = getattr(component, "active", None)
        if callable(active):
            return bool(active())
        return True

    def collect_file_guard_ask_accesses(
        self,
        tool_name: str,
        tool_args: Mapping[str, Any],
    ) -> list[tuple[str, str]]:
        """FileGuard ASK paths eligible for persistence outside one-time Git calls."""

        if check_git_tool(tool_name, tool_args, self._config) is not None:
            return []
        component = self._named_component("file_guard")
        collect = getattr(component, "collect_ask_accesses", None)
        if not callable(collect):
            return []
        return [(path, action) for path, action in collect(tool_name, tool_args)]

    def _named_component(self, name: str) -> PermissionComponent:
        component_type = _COMPONENT_BY_NAME.get(name)
        if component_type is None:
            raise ValueError(f"unknown permission component: {name}")
        for component in self._components:
            if isinstance(component, component_type):
                return component
        raise RuntimeError(f"permission component is not installed: {name}")

    @staticmethod
    def _validate_call(tool_name: str, tool_args: Mapping[str, Any]) -> None:
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise ValueError("tool_name must be a non-empty string")
        if not isinstance(tool_args, Mapping):
            raise TypeError("tool_args must be a mapping")

    @staticmethod
    def build_candidates(
        tool_name: str,
        tool_args: Mapping[str, Any],
    ) -> list[tuple[RouteContext, Mapping[str, Any]]]:
        """Expand one call into (route, args) candidates for permission views."""

        candidates, _verdicts, _summary = PermissionEngine._expand(tool_name, tool_args)
        return candidates

    def _analyze(
        self,
        tool_name: str,
        command: str,
        *,
        dialect: CommandDialect | None,
        is_shell: bool,
    ) -> ShellStructureOutcome:
        return analyze_shell_for_permission(
            tool_name,
            command,
            dialect=dialect,
            is_shell=is_shell,
            guard_actions=self._guard_actions,
        )

    @staticmethod
    def _expand(
        tool_name: str,
        tool_args: Mapping[str, Any],
        *,
        analyze: Any | None = None,
        shell_tools: frozenset[str] | None = None,
    ) -> tuple[
        list[tuple[RouteContext, Mapping[str, Any]]],
        list[PermissionResult],
        Any | None,
    ]:
        """Build candidates; optionally collect structure verdicts via ``analyze``.

        Returns ``(candidates, structure_verdicts, shell_summary)``; the
        summary (b3) comes from the first analyzed outcome and is ``None``
        for non-shell calls.
        """

        dialect = resolve_dialect(tool_name, tool_args)
        shell = dialect is not None or is_shell_tool(tool_name, shell_tools)
        if not shell:
            route = RouteContext(kind=CandidateKind.ORIGINAL, is_shell=False)
            return [(route, tool_args)], [], None

        dialect = dialect or CommandDialect.UNKNOWN
        original = _command_text(tool_args)
        canonical = canonicalize_shell_command_for_permission(original)
        candidates: list[tuple[RouteContext, Mapping[str, Any]]] = [
            (
                RouteContext(
                    kind=CandidateKind.ORIGINAL,
                    command_dialect=dialect,
                    is_shell=True,
                ),
                tool_args,
            )
        ]
        if canonical != original:
            candidates.append(
                (
                    RouteContext(
                        kind=CandidateKind.UNWRAPPED,
                        command_dialect=dialect,
                        is_shell=True,
                    ),
                    _with_command(tool_args, canonical),
                )
            )

        structure_verdicts: list[PermissionResult] = []
        shell_summary: Any | None = None
        # tree-sitter per dialect: bash / pwsh / batch → leaves + structure verdict.
        if supports_ast_subcommand_split(dialect) and analyze is not None:
            seen_text: set[str] = set()
            for route, cand_args in list(candidates):
                if route.kind not in (CandidateKind.ORIGINAL, CandidateKind.UNWRAPPED):
                    continue
                text = _command_text(cand_args)
                if not text or text in seen_text:
                    continue
                seen_text.add(text)
                outcome = analyze(tool_name, text, dialect=dialect, is_shell=True)
                if shell_summary is None:
                    shell_summary = outcome.summary
                if outcome.verdict is not None:
                    structure_verdicts.append(outcome.verdict)
                if text == canonical:
                    for leaf in outcome.leaf_texts:
                        candidates.append(
                            (
                                RouteContext(
                                    kind=CandidateKind.SUBCOMMAND,
                                    command_dialect=dialect,
                                    is_shell=True,
                                ),
                                _with_command(tool_args, leaf),
                            )
                        )
        elif supports_ast_subcommand_split(dialect) and analyze is None:
            # Class-level build_candidates: leaves only, default structure config.
            outcome = analyze_shell_for_permission(
                tool_name,
                canonical,
                dialect=dialect,
                is_shell=True,
                guard_actions=guard_actions_from_config({}),
            )
            for leaf in outcome.leaf_texts:
                candidates.append(
                    (
                        RouteContext(
                            kind=CandidateKind.SUBCOMMAND,
                            command_dialect=dialect,
                            is_shell=True,
                        ),
                        _with_command(tool_args, leaf),
                    )
                )
        return candidates, structure_verdicts, shell_summary

    async def _evaluate(
        self,
        tool_name: str,
        tool_args: Mapping[str, Any],
        *,
        components: tuple[PermissionComponent, ...] | None = None,
    ) -> PermissionResult:
        """Expand candidates, honour approval short-circuit, merge strictest."""

        git = check_git_tool(tool_name, tool_args, self._config)
        if components == ():
            return git or PermissionResult(
                PermissionLevel.ALLOW, reason="Permission system is disabled",
            )
        active = self._components if components is None else components
        candidates, structure_verdicts, shell_summary = self._expand(
            tool_name,
            tool_args,
            analyze=self._analyze,
            shell_tools=self._shell_tools,
        )
        if components is not None:
            # always_on subset: only listed components vote; skip structure floor.
            structure_verdicts = []
        tiered = self._tiered
        if components is not None and (
            tiered is None or not any(component is tiered for component in active)
        ):
            tiered = None

        if git is not None and tiered is not None:
            # Re-evaluate every deny without mutating the shared component.
            fresh = tiered.without_approvals()
            active = tuple(fresh if c is tiered else c for c in active)
            tiered = fresh

        # Literal fast path (M3): explicit allows and inherited denies are
        # decided inside the tiered layer (develop parity: tiered settles the
        # literal result before its own shell_guard floor is consulted), but
        # the engine still runs the full component pipeline — file_guard /
        # net_guard keep their strictest vote instead of being bypassed. Only
        # the full evaluation runs the fast path.
        evidence = []
        collect = logger.isEnabledFor(logging.INFO)
        literal: PermissionResult | None = None
        if tiered is not None and components is None:
            if (
                collect
                and type(tiered).match_literal_policy is TieredPolicyComponent.match_literal_policy
            ):
                literal = tiered.match_literal_policy(tool_name, tool_args, _audit=evidence)
            else:
                literal = tiered.match_literal_policy(tool_name, tool_args)

        # Whole-call short-circuit: original or unwrapped hits approval.
        if literal is None and tiered is not None:
            for route, cand_args in candidates:
                if route.kind not in (CandidateKind.ORIGINAL, CandidateKind.UNWRAPPED):
                    continue
                approval = tiered.match_approval(tool_name, _command_text(cand_args))
                if approval is not None:
                    self._log_decision(
                        tool_name,
                        route,
                        approval,
                        [(type(tiered).__name__, approval)],
                        [(type(tiered).__name__, approval)],
                        tool_args,
                    )
                    return approval

        candidate_verdicts: list[PermissionResult] = []
        all_subscribed: list[tuple[str, PermissionResult | None]] = []
        last_route = candidates[0][0]

        for index, (route, cand_args) in enumerate(candidates):
            audit = {} if collect else None
            last_route = route
            # Subcommand approval: that candidate alone is ALLOW (highest).
            if (
                literal is None
                and tiered is not None
                and route.kind is CandidateKind.SUBCOMMAND
            ):
                approval = tiered.match_approval(tool_name, _command_text(cand_args))
                if approval is not None:
                    candidate_verdicts.append(approval)
                    all_subscribed.append((type(tiered).__name__, approval))
                    continue

            subscribed: list[tuple[str, PermissionResult | None]] = []
            for component in active:
                name = type(component).__name__
                if component is tiered and literal is not None:
                    # develop parity: the literal verdict replaced tiered's
                    # whole evaluation, so the regular per-candidate pass
                    # abstains instead of voting twice.
                    continue
                try:
                    result = await self._evaluate_component(
                        component, tool_name, cand_args, route, _audit=audit
                    )
                except Exception:
                    logger.exception(
                        "permission.engine.component_failed key=%s tool=%s kind=%s component=%s",
                        self._label,
                        tool_name,
                        route.kind.value,
                        name,
                    )
                    raise
                subscribed.append((name, result))
                all_subscribed.append((name, result))

            if audit:
                evidence.append({"candidate": index, **audit})
            verdicts = [result for _, result in subscribed if result is not None]
            if components is not None:
                # ALLOW floor per candidate so sidecar-only marks do not become ASK.
                disabled_allow = PermissionResult(
                    permission=PermissionLevel.ALLOW,
                    reason="Permission system is disabled",
                )
                candidate_verdicts.append(
                    disabled_allow
                    if not verdicts
                    else self._merge_results([disabled_allow, *verdicts])
                )
            elif any(result.permission is not None for result in verdicts) or literal is None:
                # With a literal verdict, candidates with no permission-bearing
                # vote stay out of the merge instead of raising an ASK floor
                # above it (warn-only verdicts carry no permission).
                candidate_verdicts.append(self._merge_results(verdicts))

        for verdict in structure_verdicts:
            all_subscribed.append(("ShellStructure", verdict))

        if literal is not None:
            # The literal verdict settled the tiered layer (develop ordering),
            # so it leads the merge and the engine-level structure floor does
            # not veto it; every engine component below still merges strictest.
            all_subscribed.insert(0, (type(tiered).__name__, literal))
            merged = self._merge_results([literal, *candidate_verdicts])
        else:
            # Structure first so equal-rank ties keep structure labels (e.g. interpreter_sink).
            merged = self._merge_results([*structure_verdicts, *candidate_verdicts])
        if git is not None:
            merged = self._merge_results([git, merged])
            merged.ask_accesses = []
        if shell_summary is not None and merged.shell_summary is None:
            merged.shell_summary = shell_summary
        final_verdicts = [
            (name, result) for name, result in all_subscribed if result is not None
        ]
        self._log_decision(
            tool_name,
            last_route,
            merged,
            all_subscribed,
            final_verdicts,
            tool_args,
            details=decision_details(evidence) if evidence else None,
        )
        return merged

    def _log_decision(
        self,
        tool_name: str,
        route: RouteContext,
        merged: PermissionResult,
        subscribed: list[tuple[str, PermissionResult | None]],
        verdicts: list[tuple[str, PermissionResult]],
        tool_args: Mapping[str, Any] | None = None,
        *,
        details: list[dict] | None = None,
    ) -> None:
        """Log one line per decision: redacted check_permission inputs + who won."""

        if not logger.isEnabledFor(logging.INFO):
            return
        if not subscribed:
            basis, winner = "no_subscriber", "-"
        elif not verdicts:
            basis, winner = "no_verdict", "-"
        else:
            basis = "component"
            winner = "-"
            for name, result in verdicts:
                if (
                    result.permission == merged.permission
                    and result.matched_rule == merged.matched_rule
                ):
                    winner = name
                    break
        components = ",".join(
            f"{name}={'none' if result is None else _level_text(result)}"
            for name, result in subscribed
        )
        args = dict(tool_args or {})
        for spec in lookup_file_tool_specs(tool_name) or ():
            if spec.arg_name in args:
                args[spec.arg_name] = "***"
        if tool_name == "send_file_to_user" and "abs_file_path_list" in args:
            args["abs_file_path_list"] = "***"
        if route.is_shell or "command" in args or "cmd" in args:
            for key in ("command", "cmd", "workdir", "cwd", "argv"):
                if key in args:
                    value = args[key]
                    args[key] = {"ref": reference(key, value)} if isinstance(value, str) else "***"
        if is_network_tool(tool_name) or tool_name in {
            "save_media_to_gallery", "save_file_to_file_manager"
        }:
            url = extract_fetch_url(args)
            for key in _URL_ARG_KEYS:
                if key in args:
                    args[key] = "***"
            if url:
                try:
                    target = target_summary({"kind": "url", "url": url}, "exact")
                    details = [*(details or []), target]
                except ValueError:
                    pass  # Malformed URL already masked.
        args_for_log = _redact_args_for_log(args)
        logger.info(
            "permission.engine.decision key=%s tool_name=%s tool_args=%r kind=%s shell=%s "
            "decision=%s matched_rule=%s winner=%s basis=%s components=[%s]%s",
            self._label,
            tool_name,
            args_for_log,
            route.kind.value,
            route.is_shell,
            _level_text(merged, with_rule=False),
            rule_for_log(merged.matched_rule),
            winner,
            basis,
            components,
            f" audit={details!r}" if details else "",
        )

    @staticmethod
    async def _evaluate_component(
        component: PermissionComponent,
        tool_name: str,
        tool_args: Mapping[str, Any],
        route: RouteContext,
        *,
        _audit: dict | None = None,
    ) -> PermissionResult | None:
        """Call new route-aware components and retain old two-argument ones."""

        evaluate = component.evaluate
        parameters = inspect.signature(evaluate).parameters
        accepts_route = "route" in parameters or any(
            parameter.kind is inspect.Parameter.VAR_KEYWORD for parameter in parameters.values()
        )
        if (
            _audit is not None and "_audit" in parameters and accepts_route
            and isinstance(component, (FileGuardComponent, TieredPolicyComponent))
        ):
            return await evaluate(tool_name, tool_args, route=route, _audit=_audit)
        if accepts_route:
            return await evaluate(tool_name, tool_args, route=route)
        return await evaluate(tool_name, tool_args)

    def update_config(self, config: Mapping[str, Any]) -> None:
        """Replace the configuration; on any error the old one stays active."""

        if not isinstance(config, Mapping):
            raise TypeError("config must be a mapping")
        self._install(config)

    @property
    def config(self) -> Mapping[str, Any]:
        """Return the current engine configuration as a read-only view."""

        return self._config

    @property
    def components(self) -> tuple[PermissionComponent, ...]:
        """Return the component set used by the current configuration."""

        return self._components

    @staticmethod
    def merge_results(results: list[PermissionResult]) -> PermissionResult:
        """Merge component results for callers outside the engine."""

        return PermissionEngine._merge_results(results)

    @staticmethod
    def _merge_results(results: list[PermissionResult]) -> PermissionResult:
        """Merge component results without allowing a missing result to allow."""

        if not results:
            return PermissionResult(
                permission=PermissionLevel.ASK,
                reason="No permission component is configured",
            )

        permission_results = [result for result in results if result.permission is not None]
        strongest = max(
            permission_results,
            key=lambda result: PermissionEngine._permission_rank(result.permission),
            default=None,
        )

        warnings = list(dict.fromkeys(warning for result in results for warning in result.warnings))
        external_paths = [path for result in results for path in result.external_paths]
        ask_accesses = [item for result in results for item in result.ask_accesses]
        risk_level = max(
            (result.risk_level for result in results),
            key=PermissionEngine._risk_rank,
            default=RiskLevel.NONE,
        )
        # b1: path hit detail — union deduplicated on path+action+level+rule.
        path_hits: list[PathHit] = []
        seen_hits: set[tuple[str, str, str, str]] = set()
        for result in results:
            for hit in result.path_hits:
                key = (
                    hit.path,
                    hit.action,
                    hit.level.value if hit.level is not None else "",
                    hit.rule or "",
                )
                if key not in seen_hits:
                    seen_hits.add(key)
                    path_hits.append(hit)
        # b2: undetermined markers — booleans or, first reason wins.
        undetermined = any(result.undetermined for result in results)
        undetermined_reason = next(
            (result.undetermined_reason for result in results if result.undetermined_reason is not None),
            None,
        )
        manual_approval_required = any(result.manual_approval_required for result in results)
        # b3: shell summary — first non-None wins (not a union).
        shell_summary = next(
            (result.shell_summary for result in results if result.shell_summary is not None),
            None,
        )

        return PermissionResult(
            permission=(
                strongest.permission
                if strongest is not None and strongest.permission is not None
                else PermissionLevel.ASK
            ),
            matched_rule=strongest.matched_rule if strongest is not None else None,
            reason=strongest.reason if strongest is not None else None,
            warnings=warnings,
            external_paths=external_paths,
            ask_accesses=ask_accesses,
            risk_level=risk_level,
            path_hits=path_hits,
            undetermined=undetermined,
            undetermined_reason=undetermined_reason,
            manual_approval_required=manual_approval_required,
            shell_summary=shell_summary,
        )

    @staticmethod
    def _risk_rank(risk_level: RiskLevel) -> int:
        ranks = {
            RiskLevel.NONE: 0,
            RiskLevel.HIGH: 1,
        }
        return ranks.get(risk_level, 0)

    @staticmethod
    def _permission_rank(permission: PermissionLevel | None) -> int:
        """Return the strictness rank used by the initial result aggregator."""

        ranks = {
            PermissionLevel.ALLOW: 0,
            PermissionLevel.UNDETERMINED: 1,
            PermissionLevel.ASK: 2,
            PermissionLevel.DENY: 3,
        }
        return ranks.get(permission, -1)

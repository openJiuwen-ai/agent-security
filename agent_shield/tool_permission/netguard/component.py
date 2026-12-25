# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Network component: tool baseline, URL policy and connection address checks."""

# ruff: noqa: TRY004

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from itertools import chain
from types import MappingProxyType

from ..config_access import builtin_section
from ..models import PathHit, PermissionLevel, PermissionResult
from ..routing import RouteContext, is_network_tool
from .address_policy import (
    ConnectionPolicy,
    build_connection_policy,
    connection_rejection_reason,
    literal_address_rejection_reason,
)
from .builtin_rules import package_rules_enabled
from .net_urls import NetUrlRule, build_net_urls, parse_action
from .tool_policy import NetworkToolPolicy, build_tool_policy
from .url_safety import MAX_URL_CHARS, UrlTarget, has_secret_query, parse_url, rule_label

_FETCH_TOOLS = frozenset({"mcp_fetch_webpage", "fetch_webpage", "web_fetch_webpage"})
_URL_ARG_KEYS = ("url", "uri", "href", "webpage", "page_url", "target_url")
_RANK = {
    PermissionLevel.ALLOW: 0,
    PermissionLevel.UNDETERMINED: 1,
    PermissionLevel.ASK: 2,
    PermissionLevel.DENY: 3,
}


@dataclass(frozen=True, slots=True)
class _State:
    enabled: bool
    default: PermissionLevel
    exact_hosts: Mapping[str, tuple[NetUrlRule, ...]]
    wildcard_prefixes: Mapping[str, tuple[NetUrlRule, ...]]
    wildcard_suffixes: Mapping[str, tuple[NetUrlRule, ...]]
    connection: ConnectionPolicy
    tool_policy: NetworkToolPolicy


def extract_fetch_url(args: Mapping[str, object]) -> str | None:
    for key in _URL_ARG_KEYS:
        value = args.get(key)
        if isinstance(value, str) and len(value) > MAX_URL_CHARS:
            return value  # Preserve raw length for the policy's DENY result.
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _check_rules(target: UrlTarget, state: _State) -> tuple[PermissionLevel, str]:
    """Return the strictest matching rule, with a separate defaults marker."""
    strongest = None
    hits = []
    # Every glob has a necessary literal prefix/suffix. Index the longer one;
    # checking all host substrings here also preserves globs within DNS labels.
    candidates = chain(
        state.exact_hosts.get(target.host, ()),
        *(state.wildcard_prefixes.get(target.host[:i], ()) for i in range(len(target.host) + 1)),
        *(state.wildcard_suffixes.get(target.host[i:], ()) for i in range(len(target.host) + 1)),
    )
    for rule in candidates:
        if not rule.matches(target):
            continue
        if strongest is None or _RANK[rule.action] > _RANK[strongest]:
            strongest = rule.action
            hits = [rule_label(rule.pattern, query=rule.target.query if rule.target else "")]
        elif rule.action == strongest:
            hits.append(rule_label(rule.pattern, query=rule.target.query if rule.target else ""))
    if strongest is None:
        return state.default, "net_guard:defaults"
    return strongest, "|".join("net_guard:url:" + hit for hit in sorted(hits))


def _hit_path(url: str, query: str | None) -> str:
    """Redact secret query values so path_hits never carry them (audit parity)."""
    if query is not None:
        if not has_secret_query(query):
            return url
    elif "?" not in url:
        return url
    # Splitting on the first ``?`` keeps working when no scheme/path boundary
    # exists (``https://host?token=..`` or scheme-less input), where skipping
    # the redaction would leak the secret query verbatim into audit results.
    head, sep, _rest = url.partition("?")
    if not sep:
        return url
    return head + "?<redacted>"


class NetGuardComponent:
    """Internal component; applications keep using the PermissionEngine facade.

    Network tool baselines and URL/address checks are internal steps. Non-network
    tools abstain (``None``); bash command-text URL extraction is out of scope
    for this routing change. Two-argument component adapters remain supported.
    """

    def __init__(self) -> None:
        self._state: _State | None = None

    def configure(self, config: Mapping[str, object]) -> None:
        if not isinstance(config, Mapping):
            raise ValueError("Engine configuration must be a mapping")
        section = config.get("net_guard", {})
        if not isinstance(section, Mapping):
            raise ValueError("net_guard must be a mapping")
        enabled = section.get("enabled", False)
        include_package = package_rules_enabled(config.get("package_builtin_rules"))
        if not isinstance(enabled, bool):
            raise ValueError("net_guard.enabled must be a boolean")
        default = parse_action(section.get("defaults", "allow"))
        connection = build_connection_policy(section.get("connection", {}))
        tool_policy = build_tool_policy(config)
        builtin_urls = builtin_section(config).get("net_urls")
        rules = build_net_urls(
            section.get("urls", {}),
            builtin_urls,
            include_package=include_package,
        )
        exact: dict[str, list[NetUrlRule]] = {}
        prefixes: dict[str, list[NetUrlRule]] = {}
        suffixes: dict[str, list[NetUrlRule]] = {}
        for rule in rules:
            if rule.host_glob is None:
                exact.setdefault(rule.host, []).append(rule)
            else:
                positions = [i for i, char in enumerate(rule.host) if char in "*?"]
                prefix, suffix = rule.host[:positions[0]], rule.host[positions[-1] + 1:]
                index, key = (prefixes, prefix) if len(prefix) > len(suffix) else (suffixes, suffix)
                index.setdefault(key, []).append(rule)
        # No state is mutated until every field and rule has been validated.
        self._state = _State(
            enabled,
            default,
            MappingProxyType({host: tuple(items) for host, items in exact.items()}),
            MappingProxyType({key: tuple(items) for key, items in prefixes.items()}),
            MappingProxyType({key: tuple(items) for key, items in suffixes.items()}),
            connection,
            tool_policy,
        )

    async def evaluate(
        self,
        tool_name: str,
        tool_args: Mapping[str, object],
        *,
        route: RouteContext | None = None,
    ) -> PermissionResult | None:
        """Judge a network tool; host connection actions skip its tool baseline."""
        del route
        state = self._configured_state()
        name = tool_name.strip() if isinstance(tool_name, str) else ""
        # Without category routing, abstain on non-network tools so bash is not
        # raised to ASK by the network defaults fallback.
        if not is_network_tool(name):
            return None
        url_result = self._evaluate_url_policy(name, tool_args)
        if name == "network_connect":
            return url_result
        baseline = state.tool_policy.evaluate(name)
        if baseline is None:
            baseline = PermissionResult(
                PermissionLevel.ASK,
                "tiered_policy:fallback(no_config)",
                "No network tool policy; requires approval",
            )
        if url_result is None:
            return baseline
        winner = max((baseline, url_result), key=lambda result: _RANK[result.permission])
        return PermissionResult(
            winner.permission,
            winner.matched_rule,
            winner.reason,
            warnings=url_result.warnings,
        )

    def _configured_state(self) -> _State:
        if self._state is None:
            raise RuntimeError("NetGuardComponent must be configured before evaluation")
        return self._state

    def evaluate_url_policy(
        self,
        tool_name: str,
        tool_args: Mapping[str, object],
    ) -> PermissionResult | None:
        """Evaluate URL policy for callers outside this component."""

        return self._evaluate_url_policy(tool_name, tool_args)

    def _evaluate_url_policy(
        self,
        tool_name: str,
        tool_args: Mapping[str, object],
    ) -> PermissionResult | None:
        state = self._configured_state()
        # Keep legacy whitespace normalization without broadening tool aliases.
        if isinstance(tool_name, str):
            tool_name = tool_name.strip()
        if not state.enabled or tool_name not in _FETCH_TOOLS | {"network_connect"}:
            return None
        if not isinstance(tool_args, Mapping):
            raise ValueError("Network tool arguments must be a mapping")
        if tool_name == "network_connect":
            url = tool_args.get("url")
        else:
            url = extract_fetch_url(tool_args)
        if isinstance(url, str) and len(url) > MAX_URL_CHARS:
            return PermissionResult(
                PermissionLevel.DENY,
                "net_guard:url_too_long",
                "URL exceeds 8192 characters",
                path_hits=[PathHit(path=_hit_path(url, None), action="fetch",
                                   level=PermissionLevel.DENY,
                                   rule="net_guard:url_too_long", source="net_guard")],
            )
        url = url.strip() if isinstance(url, str) else None
        if not url:
            return PermissionResult(
                state.default, "net_guard:defaults", "Network URL absent; using defaults"
            )
        try:
            target = parse_url(url)
        except ValueError:
            # An unparseable URL cannot be matched against rules reliably, so
            # it fails closed to ASK instead of trusting the (often ALLOW)
            # defaults. The engine's strictest-wins aggregation keeps DENY
            # baselines from being downgraded by this ASK.
            return PermissionResult(
                PermissionLevel.ASK,
                "net_guard:url_unparseable",
                "Unparseable URL fails closed to ask",
                path_hits=[PathHit(path=_hit_path(url, None), action="fetch",
                                   level=PermissionLevel.ASK,
                                   rule="net_guard:url_unparseable", source="net_guard")],
            )
        permission, matched = _check_rules(target, state)
        if tool_name == "network_connect":
            rejection = connection_rejection_reason(target, tool_args, state.connection)
            if rejection is not None:
                permission = PermissionLevel.DENY
                matched = matched + "|net_guard:connection:" + rejection
        else:
            literal_rejection = literal_address_rejection_reason(target.host, state.connection)
            # Explicit URL rules (user or upstream builtin) keep their contract;
            # only the unconfigured/default path used to silently allow literals.
            if (
                literal_rejection is not None
                and matched == "net_guard:defaults"
                and permission is PermissionLevel.ALLOW
            ):
                permission = PermissionLevel.DENY
                matched = "net_guard:literal_ip:" + literal_rejection
        warnings = ["network_secret_query"] if has_secret_query(target.query) else []
        return PermissionResult(
            permission,
            matched,
            "Network policy result: " + permission.value,
            warnings=warnings,
            path_hits=[PathHit(path=_hit_path(url, target.query), action="fetch",
                               level=permission, rule=matched, source="net_guard")],
        )

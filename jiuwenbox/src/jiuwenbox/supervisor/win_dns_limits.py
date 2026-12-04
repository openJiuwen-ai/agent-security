# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Admission limits for sandbox-controlled query names, before DNS resolution."""

import logging
import math
import re
import threading
import time
from collections import Counter
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)

WINDOW_SECONDS = 60
MAX_NAMES = 64
MAX_NAME_BYTES = 4096
_LABEL = re.compile(r"[a-z0-9_-]{1,63}")


def canonical_name(host: str) -> str | None:
    if not host or len(host) > 253:
        return None
    try:
        name = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if len(name) > 253 or not all(_LABEL.fullmatch(label) for label in name.split(".")):
        return None
    return name


def matching_domain_rule(patterns, host: str) -> str | None:
    """Prefer an exact rule, otherwise the most specific matching wildcard."""
    wildcard = None
    for pattern in patterns:
        rule = pattern.strip().lower()
        if not rule.isascii():
            try:
                rule = rule.encode("idna").decode("ascii").lower()
            except UnicodeError:
                continue
        if rule == host:
            return rule
        if not rule.startswith("*."):
            continue
        matches = host == rule[2:] or host.endswith(rule[1:])
        if matches and (wildcard is None or len(rule) > len(wildcard)):
            wildcard = rule
    return wildcard


@dataclass
class _Window:
    names: set[str] = field(default_factory=set)
    size: int = 0
    reported: set[str] = field(default_factory=set)


def _suspicious_label(label: str) -> bool:
    if len(label) < 32:
        return False
    frequencies = (count / len(label) for count in Counter(label).values())
    entropy = -sum(p * math.log2(p) for p in frequencies)
    return entropy >= 3.5


class DnsQueryLimits:
    """One guard or shared proxy. Only configured rules can create buckets."""

    def __init__(self, scope: str) -> None:
        self.scope = scope
        self._lock = threading.Lock()
        self._deadline = 0.0
        self._windows: dict[str, _Window] = {}

    def rejection(self, host: str, rule: str | None) -> str | None:
        """Charge distinct subdomains admitted by a configured wildcard rule."""
        if not rule or not rule.startswith("*.") or host == rule[2:]:
            return None
        with self._lock:
            now = time.monotonic()
            if now >= self._deadline:
                self._windows.clear()
                self._deadline = now + WINDOW_SECONDS
            if rule not in self._windows:
                self._windows[rule] = _Window()
            window = self._windows[rule]
            if host in window.names:
                return None
            dynamic = host.removesuffix(rule[1:])
            if any(_suspicious_label(label) for label in dynamic.split(".")):
                reason = "high-entropy DNS label"
            elif len(window.names) >= MAX_NAMES:
                reason = "distinct DNS name limit"
            elif window.size + len(host) > MAX_NAME_BYTES:
                reason = "DNS query byte limit"
            else:
                window.names.add(host)
                window.size += len(host)
                return None
            if reason not in window.reported:
                window.reported.add(reason)
                logger.warning("DNS denied scope=%s rule=%s reason=%s distinct=%d bytes=%d",
                               self.scope, rule, reason, len(window.names), window.size)
            return reason

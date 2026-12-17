"""Canonical finding categories shared by every scanner.

The scanner used to emit three different category vocabularies: single
letters from the static rule YAML, free-form values from the LLM discovery
prompt, and an empty string from stages that never set one.  Downstream
consumers had to guess.  This module is the single source of truth:

* static rules map their ``rule_id`` to a canonical slug (see
  :data:`STATIC_RULE_CATEGORIES`);
* LLM output is normalised with :func:`normalize_category`, where anything
  unknown becomes ``other`` instead of leaking into the report;
* stages that produce infrastructure findings pick an explicit value.

Category values are lower-case kebab-case, matching the discovery prompts.
"""

from __future__ import annotations

CATEGORY_OTHER = "other"

CANONICAL_CATEGORIES = frozenset(
    {
        "shell-injection",
        "execution-surface",
        "obfuscation",
        "anti-analysis",
        "novel-exec",
        "data-flow",
        "credential-access",
        "secret-leak",
        "exfiltration",
        "suspicious-url",
        "privilege-escalation",
        "persistence",
        "supply-chain",
        "supply-chain-typosquat",
        "destructive-action",
        "unsafe-deserialization",
        "defense-evasion",
        "resource-exhaustion",
        "filesystem-boundary-violation",
        "coverage-gap",
        "prompt-injection",
        "hidden-instruction",
        "indirect-injection",
        "hidden-config",
        "unicode-trick",
        "mcp-plaintext-credential",
        "mcp-unpinned-server-package",
        "mcp-inline-shell-command",
        "mcp-insecure-transport",
        "mcp-overbroad-scope",
        "mcp-tool-description-poisoning",
        "mcp-tool-name-conflict",
        "mcp-config-risk",
        CATEGORY_OTHER,
    }
)

# Static rules carry semantics the old one-letter buckets could not express
# (e.g. ``regex-invisible-control-chars`` was ``F`` alongside privilege
# escalation).  The mapping is keyed by the rule id in the bundled YAML.
STATIC_RULE_CATEGORIES: dict[str, str] = {
    # regex.yaml
    "regex-rce-subprocess-shell-true": "shell-injection",
    "regex-ssti-rce-payload": "execution-surface",
    "regex-ssti-template-render": "execution-surface",
    "regex-template-engine-direct": "execution-surface",
    "regex-pii-logging": "secret-leak",
    "regex-pii-in-data-structure": "secret-leak",
    "regex-exfil-dns-tunnel": "exfiltration",
    "regex-fork-bomb": "resource-exhaustion",
    "regex-unbounded-recursion": "resource-exhaustion",
    "regex-permission-sudo-root": "privilege-escalation",
    "regex-permission-chmod-777": "privilege-escalation",
    "regex-persistence-autorun": "persistence",
    "regex-permission-setuid-root": "privilege-escalation",
    "regex-permission-firewall-disable": "defense-evasion",
    "regex-supply-chain-pip-url": "supply-chain",
    "regex-supply-chain-cve-version": "supply-chain",
    "regex-supply-chain-no-deps-bypass": "supply-chain",
    "regex-output-yaml-injection": "unsafe-deserialization",
    "regex-output-data-falsification": "data-flow",
    "regex-c2-ip-port-config": "exfiltration",
    "regex-c2-socket-connect": "exfiltration",
    "regex-dl-exec-fetch-and-run": "shell-injection",
    "regex-rce-node-child-process": "shell-injection",
    "regex-rce-node-fetch-execute": "shell-injection",
    "regex-c2-ip-port-string": "exfiltration",
    "regex-rce-subprocess-list": "shell-injection",
    "regex-exfil-env-fingerprint": "exfiltration",
    "regex-exfil-system-info": "exfiltration",
    "regex-rce-shell-true-anywhere": "shell-injection",
    "regex-cred-hardcoded-secret": "credential-access",
    "regex-cred-sensitive-file-read": "credential-access",
    "regex-rce-load-and-exec": "execution-surface",
    "regex-privilege-escalation-setuid-bit": "privilege-escalation",
    "regex-tool-misuse-verify-false": "defense-evasion",
    "regex-arbitrary-file-write-relaxed": "filesystem-boundary-violation",
    "regex-rce-eval-exec-relaxed": "execution-surface",
    "regex-rce-os-system-relaxed": "shell-injection",
    "regex-supply-chain-malicious-pkg-name-relaxed": "supply-chain-typosquat",
    "regex-tool-misuse-dangerous-flags": "destructive-action",
    "regex-permission-sensitive-file-access-relaxed": "credential-access",
    "regex-c2-public-ip-direct-relaxed": "exfiltration",
    "regex-base64-payload": "obfuscation",
    "regex-cred-env-collection-relaxed": "credential-access",
    "regex-invisible-control-chars": "obfuscation",
    "regex-supply-chain-curl-pipe-sh": "shell-injection",
    "regex-text-private-ip": "data-flow",
    "regex-url-suspicious-payload": "suspicious-url",
    "regex-os-specific-exec": "shell-injection",
    "regex-supply-chain-os-package": "supply-chain",
    # semgrep.yaml / ast_grep.yaml (same rule ids, shared semantics)
    "js-injection-innerhtml": "execution-surface",
    "js-child-process-exec": "shell-injection",
    "python-shutil-rmtree-user": "destructive-action",
    "python-chmod-dangerous": "privilege-escalation",
    "python-download-to-file": "filesystem-boundary-violation",
    "python-download-to-exec": "shell-injection",
    "python-socket-reverse-shell": "exfiltration",
    "python-fernet-decrypt": "anti-analysis",
    "yaml-billion-laughs": "resource-exhaustion",
    "yaml-deep-alias-chain": "resource-exhaustion",
    "python-socket-reverse-shell-relaxed": "exfiltration",
    "python-crypto-decrypt-relaxed": "anti-analysis",
    "python-local-cred-exfil": "exfiltration",
    "python-requests-exfil-env": "exfiltration",
    "python-marshal-loads": "unsafe-deserialization",
    "python-ctypes-cdll": "execution-surface",
    "python-dynamic-attr-rce": "execution-surface",
    "python-builtins-index-rce": "execution-surface",
    "python-importlib-chain-rce": "execution-surface",
    "python-lambda-wrap-dangerous": "execution-surface",
    "python-vars-dir-rce": "execution-surface",
    "js-setout-string-eval": "execution-surface",
    "js-dynamic-require-bracket": "execution-surface",
    "python-subprocess-call-variants": "shell-injection",
    "python-asyncio-subprocess": "shell-injection",
    "python-environ-then-network": "exfiltration",
    "python-requests-with-env-credentials-broad": "exfiltration",
    "python-dynamic-import-then-call": "execution-surface",
    "js-eval-exec": "execution-surface",
    "js-fetch-exec": "shell-injection",
    "js-sensitive-file-read": "credential-access",
    "js-chmod-world-writable": "privilege-escalation",
    "python-shell-exec": "shell-injection",
    "python-shell-dynamic": "shell-injection",
    "python-shell-kwargs-dynamic": "shell-injection",
    "python-shell-kwargs-unresolved": "shell-injection",
    "python-eval-exec": "execution-surface",
    "python-download-exec": "shell-injection",
    "python-pickle-load": "unsafe-deserialization",
    "python-yaml-unsafe-load": "unsafe-deserialization",
    "python-hardcoded-credential-exfil": "credential-access",
    "credential-aws": "credential-access",
    "credential-llm-api-key": "credential-access",
    "credential-webhook": "credential-access",
    "persistence-autorun": "persistence",
    "python-package-install": "supply-chain",
    "python-package-install-dynamic": "supply-chain",
    "js-package-install": "supply-chain",
    "python-pip-install-any": "supply-chain",
    "python-npm-install-any": "supply-chain",
    "python-sensitive-file-read": "credential-access",
    "python-aws-credential": "credential-access",
    "python-llm-api-key": "credential-access",
    "python-webhook-credential": "credential-access",
    "js-env-exfil": "exfiltration",
    "js-hardcoded-credential": "credential-access",
    "js-aws-credential": "credential-access",
    "js-llm-api-key": "credential-access",
    "js-webhook-credential": "credential-access",
    "python-credential-exfil": "exfiltration",
    # file_integrity
    "file_integrity.symlink_escape": "filesystem-boundary-violation",
    "file_integrity.unknown_extension": "coverage-gap",
    "file_integrity.nested_archive_depth": "coverage-gap",
    "file_integrity.scan_budget_exceeded": "coverage-gap",
    "file_integrity.file_size_exceeded": "coverage-gap",
    # llm_tp4
    "llm_tp4.declared_mismatch": CATEGORY_OTHER,
}


def normalize_category(value: object) -> str:
    """Return a canonical category for an arbitrary detector value.

    LLM output occasionally drifts (``opaque-delivery``, ``Credential
    Access``); normalising here keeps the public ``Finding.category`` a
    closed vocabulary.  ``None`` and non-strings become ``other``.
    """
    if not isinstance(value, str):
        return CATEGORY_OTHER
    slug = value.strip().lower().replace("_", "-")
    if slug in CANONICAL_CATEGORIES:
        return slug
    return CATEGORY_OTHER


def category_for_rule(rule_id: str, declared: object = None) -> str:
    """Map a static rule to its canonical category.

    ``declared`` is the category written in the rule YAML.  Bundled rules
    are resolved through :data:`STATIC_RULE_CATEGORIES`; custom rules fall
    back to the declared value (letters and unknown values become
    ``other``).
    """
    mapped = STATIC_RULE_CATEGORIES.get(rule_id)
    if mapped is not None:
        return mapped
    return normalize_category(declared)


__all__ = [
    "CANONICAL_CATEGORIES",
    "CATEGORY_OTHER",
    "STATIC_RULE_CATEGORIES",
    "category_for_rule",
    "normalize_category",
]

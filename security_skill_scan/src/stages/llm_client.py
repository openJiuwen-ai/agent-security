"""Shared LLM HTTP client with retry, concurrency limit, and config loading.

All LLM stages (llm_tp4, llm_discovery, llm_validate) share this client.

Usage:
    config = load_config()
    async with LLMClient(**config) as llm:
        reply = await llm.chat("system prompt", "user message")
        compressed = await llm.compress("long text ...", target_tokens=800)
"""
from __future__ import annotations

import asyncio
import os
import re
from pathlib import Path
from typing import Any

import httpx
import yaml
from tenacity import retry, retry_if_exception, stop_after_attempt, wait_exponential

from security_skill_scan.paths import llm_config_path

# ---------------------------------------------------------------------------
# Config loading
# ---------------------------------------------------------------------------

_COMPRESS_SYSTEM_PROMPT = (
    "You are a code/text compressor. Compress the following text to at most "
    "{target_tokens} tokens while preserving ALL semantically important "
    "information: function signatures, class definitions, configuration keys, "
    "API endpoints, dangerous calls, variable names, control flow structure, "
    "comments, and documentation. Remove only repetitive whitespace, very long "
    "comment blocks, or verbose logging. Output ONLY the compressed text."
)

_ENV_VAR_RE = re.compile(r"\$\{([^:-]+):-([^}]*)\}")

#: Suffix required by OpenAI-compatible chat-completion endpoints.  When a
#: caller supplies a bare API base without this suffix (e.g.
#: ``http://host:8080/v1/``), :func:`_normalize_base_url` appends it.
_CHAT_COMPLETIONS_SUFFIX = "/chat/completions"


def _normalize_base_url(url: str) -> str:
    """Return a chat-completion endpoint URL.

    Strips trailing slashes; if the result does not already end with
    ``/chat/completions`` (the OpenAI-compatible chat-completions path),
    appends it.  This lets operators set a bare ``API_BASE`` without
    remembering the exact suffix.
    """
    stripped = url.rstrip("/")
    if not stripped.endswith(_CHAT_COMPLETIONS_SUFFIX):
        return stripped + _CHAT_COMPLETIONS_SUFFIX
    return stripped


def _expand_env_vars(value: Any) -> Any:
    """Recursively expand ${VAR:-default} patterns in strings loaded from YAML.

    Example:
        ``${LLM_BASE_URL:-http://localhost:8000/v1}``
        resolves to the environment variable ``LLM_BASE_URL``, or the literal
        default if the variable is unset.
    """
    if isinstance(value, str):
        def _replace(m: re.Match) -> str:
            var = m.group(1)
            default = m.group(2) if (m.lastindex is not None and m.lastindex >= 2) else ""
            return os.environ.get(var, default)
        return _ENV_VAR_RE.sub(_replace, value)
    if isinstance(value, dict):
        return {k: _expand_env_vars(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand_env_vars(v) for v in value]
    return value


def load_config(config_path: str | Path | None = None) -> dict[str, Any]:
    """Load LLM configuration from YAML and expand environment-variable placeholders.

    After expansion, ``base_url`` is normalised through
    :func:`_normalize_base_url` so a bare ``API_BASE=http://host:8080/v1/``
    still reaches ``/chat/completions``.

    Args:
        config_path: Path to the YAML config file.
            Defaults to ``configs/llm/llm_config.yaml`` relative to the project root.

    Returns:
        A dict with keys ``base_url``, ``api_key``, ``model``,
        ``max_concurrency``, and ``timeout_seconds``.
    """
    if config_path is None:
        config_path = llm_config_path()
    with open(config_path, encoding="utf-8") as f:
        raw = yaml.safe_load(f)
    if not isinstance(raw, dict):
        raise ValueError(
            f"LLM config at {config_path} must be a mapping, "
            f"got {type(raw).__name__}"
        )
    config = _expand_env_vars(raw)
    if not isinstance(config, dict):
        raise ValueError(f"LLM config at {config_path} must be a mapping")
    base_url = config.get("base_url")
    if not isinstance(base_url, str) or not base_url.strip():
        raise ValueError(
            f"LLM config at {config_path} is missing a valid base_url"
        )
    config["base_url"] = _normalize_base_url(base_url)
    return config


# ---------------------------------------------------------------------------
# Retry predicate — only transient / server-side failures
# ---------------------------------------------------------------------------

def _is_retryable(exc: BaseException) -> bool:
    """Return True if the exception warrants a retry.

    Retries on:
    - Network / connection errors (``httpx.TimeoutException``, ``httpx.NetworkError``)
    - Server-side HTTP errors (5xx)
    - Rate-limit errors (HTTP 429) — common with BigModel / OpenAI free tier
      quota windows; we back off exponentially to wait out the window.
    """
    if isinstance(exc, (httpx.TimeoutException, httpx.NetworkError)):
        return True
    if isinstance(exc, httpx.HTTPStatusError):
        return exc.response.status_code >= 500 or exc.response.status_code == 429
    return False


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


class LLMClient:
    """Async HTTP client for OpenAI-compatible chat completion endpoints.

    Attributes are read-only; use the constructor or :func:`load_config` to
    configure the client before first use.

    Usage::

        config = load_config()
        async with LLMClient(**config) as llm:
            reply = await llm.chat("system prompt", "user message")
    """

    def __init__(
        self,
        base_url: str,
        api_key: str,
        model: str,
        max_concurrency: int = 2,
        timeout_seconds: int = 180,
    ):
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._model = model
        self._timeout = timeout_seconds

        self._client = httpx.AsyncClient(timeout=httpx.Timeout(timeout_seconds))
        self._sem = asyncio.Semaphore(max(1, max_concurrency))

    # -- context manager ---------------------------------------------------

    async def __aenter__(self) -> LLMClient:
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self._client.aclose()

    # -- public API --------------------------------------------------------

    @retry(
        stop=stop_after_attempt(10),
        wait=wait_exponential(min=2, max=120),
        retry=retry_if_exception(_is_retryable),
        reraise=True,
    )
    async def chat(self, system: str, user: str) -> str:
        """Send a chat completion request with automatic retry and concurrency
        limiting.

        Args:
            system: System-prompt content.
            user: User-message content.

        Returns:
            The assistant's response text.

        Raises:
            httpx.HTTPStatusError:
                If the endpoint returns a 4xx error (not retried) or a 5xx
                error that persists after all retry attempts.
            httpx.TimeoutException:
                If the request times out after all retry attempts.
        """
        async with self._sem:
            payload = {
                "model": self._model,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                "temperature": 0.1,
            }
            resp = await self._client.post(
                self._base_url,
                json=payload,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {self._api_key}",
                },
            )
            resp.raise_for_status()
            try:
                data = resp.json()
                content = data["choices"][0]["message"]["content"]
            except (ValueError, KeyError, IndexError, TypeError) as exc:
                raise ValueError(
                    f"Invalid LLM response from {self._base_url}: {exc}"
                ) from exc
            if not isinstance(content, str):
                raise ValueError(
                    f"Invalid LLM response from {self._base_url}: "
                    "message content is not a string"
                )
            return content

    async def compress(
        self,
        text: str,
        *,
        target_tokens: int = 800,
    ) -> str | None:
        """Compress *text* via LLM, targeting a token budget.

        This is a convenience wrapper around :meth:`chat` using the built-in
        compression system prompt.  Failures are silently swallowed and the
        method returns ``None`` so callers can fall back to truncation.

        Args:
            text: The text to compress.
            target_tokens: Desired maximum token count for the compressed
                output.  Defaults to 800.

        Returns:
            Compressed text string, or ``None`` on any failure.
        """
        if not text.strip():
            return None

        system = _COMPRESS_SYSTEM_PROMPT.format(target_tokens=target_tokens)
        user = (
            f"Compress the following text to at most {target_tokens} tokens.\n"
            "---\n"
            f"{text}\n"
            "---\n"
            "Output ONLY the compressed version."
        )
        try:
            return await self.chat(system=system, user=user)
        except Exception:
            return None

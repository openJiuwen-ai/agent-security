"""Tests for stages/llm_client.py — LLMClient, config loading, and prompts.

Uses ``respx`` to mock ``httpx`` requests so tests are hermetic and fast.
"""
from __future__ import annotations

import asyncio
import time
from pathlib import Path

import httpx
import pytest
import respx

from security_skill_scan.stages.llm_client import (
    LLMClient,
    _expand_env_vars,
    load_config,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_FAKE_BASE = "https://llm-test.example"
_FAKE_CHAT_URL = f"{_FAKE_BASE}/v1/chat/completions"
_FAKE_KEY = "test-key-12345"
_FAKE_MODEL = "test-model"


def _fake_response(text: str = "Hello, world!") -> dict:
    """Return a valid OpenAI-style chat-completion response body."""
    return {
        "choices": [{"message": {"content": text, "role": "assistant"}}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
    }


@pytest.fixture
def mock_llm():
    """Start a mocked HTTP router and yield a respx.MockRouter."""
    with respx.mock(base_url=_FAKE_BASE) as respx_mock:
        yield respx_mock


@pytest.fixture
async def client():
    """Provide a clean LLMClient with deterministic config."""
    async with LLMClient(
        base_url=_FAKE_CHAT_URL,
        api_key=_FAKE_KEY,
        model=_FAKE_MODEL,
        max_concurrency=2,
        timeout_seconds=30,
    ) as c:
        yield c


@pytest.fixture
def no_retry_backoff_sleep(monkeypatch):
    """Replace tenacity's retry backoff with an instant no-op sleep.

    ``LLMClient.chat`` is decorated with ``@retry(stop=stop_after_attempt(10),
    wait=wait_exponential(min=2, max=120))`` — see
    ``src/stages/llm_client.py``.  That budget exists to ride
    out BigModel/GLM HTTP 429 quota windows, so a test that exhausts it would
    otherwise sleep ~486 s of real wall-clock time (2+4+8+16+32+64+120*4).

    tenacity's ``AsyncRetrying`` binds ``sleep=_portable_async_sleep`` as a
    *default argument* at class-definition time, so ``tenacity.asyncio.sleep``
    cannot be patched.  However ``_portable_async_sleep`` resolves
    ``asyncio.sleep(seconds)`` at *call* time, so patching ``asyncio.sleep``
    does reach it.

    This only removes the wall-clock delay: the retry loop, the attempt count,
    the backoff *computation* and the raised exception are all unchanged, so
    the retry behaviour under test is still exercised exactly as in production.
    Request it explicitly — never autouse — so the blast radius stays visible.
    """

    async def _instant_sleep(_seconds):
        return None

    monkeypatch.setattr(asyncio, "sleep", _instant_sleep)


# ---------------------------------------------------------------------------
# _expand_env_vars
# ---------------------------------------------------------------------------


class TestExpandEnvVars:
    @staticmethod
    def test_literal_value_no_placeholder():
        """Plain strings without placeholders pass through unchanged."""
        assert _expand_env_vars("hello") == "hello"

    @staticmethod
    def test_env_var_expanded(monkeypatch):
        """${VAR:-default} resolves to the env-var value when set."""
        monkeypatch.setenv("MY_VAR", "resolved")
        result = _expand_env_vars("${MY_VAR:-fallback}")
        assert result == "resolved"

    @staticmethod
    def test_default_used_when_env_unset():
        """${VAR:-default} resolves to the default when the variable is unset."""
        result = _expand_env_vars("${UNSET_VAR_XYZ:-fallback}")
        assert result == "fallback"

    @staticmethod
    def test_nested_in_longer_string(monkeypatch):
        """Placeholders embedded in longer strings are replaced correctly."""
        monkeypatch.setenv("HOST", "myhost")
        result = _expand_env_vars("http://${HOST:-localhost}:8080")
        assert result == "http://myhost:8080"

    @staticmethod
    def test_dict_recursive(monkeypatch):
        """dict values are recursively expanded."""
        monkeypatch.setenv("KEY", "resolved-key")
        monkeypatch.setenv("URL", "http://resolved")
        data = {"api_key": "${KEY:-dev}", "base_url": "${URL:-http://default}"}
        assert _expand_env_vars(data) == {
            "api_key": "resolved-key",
            "base_url": "http://resolved",
        }

    @staticmethod
    def test_list_recursive(monkeypatch):
        """list values are recursively expanded."""
        monkeypatch.setenv("ITEM", "expanded")
        data = ["${ITEM:-fallback}", "literal"]
        assert _expand_env_vars(data) == ["expanded", "literal"]


# ---------------------------------------------------------------------------
# load_config
# ---------------------------------------------------------------------------


class TestLoadConfig:
    @staticmethod
    def test_loads_default_file(monkeypatch, tmp_path):
        """load_config() reads the configured default file."""
        cfg = tmp_path / "llm.yaml"
        cfg.write_text(
            "base_url: http://localhost:8000/v1\n"
            "api_key: test-key\n"
            "model: test-model\n"
            "max_concurrency: 1\n"
            "timeout_seconds: 30\n"
        )
        monkeypatch.setenv("SECURITY_SKILL_SCAN_LLM_CONFIG", str(cfg))
        config = load_config()
        assert "base_url" in config
        assert "api_key" in config
        assert "model" in config
        assert "max_concurrency" in config
        assert "timeout_seconds" in config

    @staticmethod
    def test_env_vars_expanded(monkeypatch, tmp_path):
        """Environment variables in the YAML are expanded."""
        cfg = tmp_path / "test_llm.yaml"
        cfg.write_text(
            "base_url: ${TEST_BASE:-http://default}\n"
            "api_key: test-key\n"
            "model: test-model\n"
            "max_concurrency: 2\n"
            "timeout_seconds: 30\n"
        )
        monkeypatch.setenv("TEST_BASE", "http://custom-url")
        config = load_config(cfg)
        # _normalize_base_url auto-appends /chat/completions to a bare base
        assert config["base_url"] == "http://custom-url/chat/completions"

    @staticmethod
    def test_default_used_when_env_unset(tmp_path):
        """Default values from YAML placeholders are used when env is unset."""
        cfg = tmp_path / "test_llm.yaml"
        cfg.write_text(
            "base_url: ${MISSING:-http://fallback}\n"
            "api_key: test-key\n"
            "model: test-model\n"
            "max_concurrency: 1\n"
            "timeout_seconds: 30\n"
        )
        config = load_config(cfg)
        assert config["base_url"] == "http://fallback/chat/completions"


# ---------------------------------------------------------------------------
# LLMClient.chat
# ---------------------------------------------------------------------------


class TestChat:
    async def test_success(self, mock_llm, client):
        """Happy path: a valid response returns the assistant's message."""
        route = mock_llm.post("/v1/chat/completions").respond(
            200, json=_fake_response("Hello from LLM"),
        )
        result = await client.chat(system="You are helpful.", user="Hi")
        assert result == "Hello from LLM"
        assert route.called

    async def test_retry_on_500_then_succeeds(
        self, mock_llm, client, no_retry_backoff_sleep
    ):
        """A 500 error triggers retry; the client recovers on attempt 2."""
        route = mock_llm.post("/v1/chat/completions").mock(
            side_effect=[
                httpx.Response(500),
                httpx.Response(200, json=_fake_response("Recovered")),
            ],
        )
        result = await client.chat(system="s", user="u")
        assert result == "Recovered"
        assert route.call_count == 2

    async def test_retry_on_timeout_then_succeeds(
        self, mock_llm, client, no_retry_backoff_sleep
    ):
        """A timeout triggers retry; the client recovers on attempt 2."""
        route = mock_llm.post("/v1/chat/completions").mock(
            side_effect=[
                httpx.TimeoutException("timeout", request=None),
                httpx.Response(200, json=_fake_response("Back")),
            ],
        )
        result = await client.chat(system="s", user="u")
        assert result == "Back"
        assert route.call_count == 2

    async def test_raises_after_retry_budget_exhausted(
        self, mock_llm, client, no_retry_backoff_sleep
    ):
        """Consecutive 500s exhaust the retry budget and the error propagates.

        Asserting the exact attempt count is what proves the budget is honoured;
        ``reraise=True`` is what makes the original ``httpx.HTTPStatusError``
        surface rather than a ``tenacity.RetryError``.
        """
        route = mock_llm.post("/v1/chat/completions").respond(500)
        with pytest.raises(httpx.HTTPStatusError):
            await client.chat(system="s", user="u")
        # 10 == llm_client.py's @retry(stop=stop_after_attempt(10), ...).
        # Update here if that budget ever changes.
        assert route.call_count == 10

    async def test_does_not_retry_4xx(self, mock_llm, client):
        """A 400 error (client-side) is NOT retried."""
        route = mock_llm.post("/v1/chat/completions").respond(
            400, json={"error": "bad request"},
        )
        with pytest.raises(httpx.HTTPStatusError):
            await client.chat(system="s", user="u")
        assert route.call_count == 1

    async def test_sends_correct_payload(self, mock_llm, client):
        """The client sends the expected JSON payload."""
        route = mock_llm.post("/v1/chat/completions").respond(
            200, json=_fake_response("ok"),
        )
        await client.chat(system="sys-msg", user="usr-msg")
        assert route.called
        sent = route.calls.last.request.content
        assert b"sys-msg" in sent
        assert b"usr-msg" in sent
        assert _FAKE_MODEL.encode() in sent


# ---------------------------------------------------------------------------
# LLMClient.compress
# ---------------------------------------------------------------------------


class TestCompress:
    async def test_success(self, mock_llm, client):
        """compress() delegates to chat() and returns compressed text."""
        mock_llm.post("/v1/chat/completions").respond(
            200, json=_fake_response("compressed output"),
        )
        result = await client.compress("some long text " * 100, target_tokens=300)
        assert result == "compressed output"

    async def test_returns_none_on_failure(
        self, mock_llm, client, no_retry_backoff_sleep
    ):
        """compress() returns None when the underlying chat() raises."""
        mock_llm.post("/v1/chat/completions").respond(500)
        result = await client.compress("some text", target_tokens=100)
        assert result is None

    async def test_returns_none_on_empty_input(self, client):
        """compress() short-circuits on empty or whitespace-only input."""
        assert await client.compress("") is None
        assert await client.compress("   ") is None


# ---------------------------------------------------------------------------
# Concurrency limit
# ---------------------------------------------------------------------------


class TestConcurrency:
    async def test_semaphore_limits_concurrent_calls(self, mock_llm):
        """With concurrency=1, two serial calls execute serially.

        We measure wall time to prove the semaphore doesn't deadlock: with
        respx mocks each call returns instantly, so two serial calls must
        still finish well under a second.
        """

        async with LLMClient(
            base_url=_FAKE_CHAT_URL,
            api_key=_FAKE_KEY,
            model=_FAKE_MODEL,
            max_concurrency=1,
        ) as lim_client:

            mock_llm.post("/v1/chat/completions").mock(
                side_effect=[
                    httpx.Response(200, json=_fake_response("a")),
                    httpx.Response(200, json=_fake_response("b")),
                ],
            )

            async def slow_chat(msg: str) -> str:
                """Simulate a slow LLM call."""
                return await lim_client.chat(system="s", user=msg)

            t0 = time.monotonic()
            results = await asyncio.gather(slow_chat("a"), slow_chat("b"))
            elapsed = time.monotonic() - t0

            # With concurrency=1, two serial calls each taking ~0s locally
            # should still take < 1s (they're instant with mock).
            # This test verifies the semaphore doesn't deadlock.
            assert results == ["a", "b"]
            assert elapsed < 5  # sanity — no deadlock


# ---------------------------------------------------------------------------
# Prompts directory exists
# ---------------------------------------------------------------------------


class TestPromptsExist:
    @staticmethod
    def test_prompt_files_exist():
        """The three stub prompt files must be present in stages/prompts/."""
        prompt_dir = Path(__file__).parents[2] / "src" / "stages" / "prompts"
        for name in ("code_discovery.txt", "text_discovery.txt", "tp4.txt",
                      "tp4_package.txt", "code_validate.txt", "llm_validate.txt"):
            f = prompt_dir / name
            assert f.is_file(), f"Missing prompt file: {f}"
            content = f.read_text()
            assert len(content) > 20, f"Prompt file {name} is too short"
            # Each file should contain at least one {placeholder}
            assert "{" in content, f"Prompt file {name} has no placeholder"


# ---------------------------------------------------------------------------
# Smoke test — mock chat completion, verify response
# ---------------------------------------------------------------------------


class TestSmoke:
    """End-to-end smoke test: mock httpx, verify the client works end to end."""

    async def test_smoke_mock_chat_completion(self):
        """Construct LLMClient, send a mocked chat request, verify response."""
        async with LLMClient(
            base_url=_FAKE_CHAT_URL,
            api_key=_FAKE_KEY,
            model=_FAKE_MODEL,
            max_concurrency=1,
        ) as sm_client:
            with respx.mock(base_url=_FAKE_BASE) as router:
                router.post("/v1/chat/completions").respond(
                    200,
                    json={
                        "choices": [
                            {
                                "message": {
                                    "content": "I am a security audit assistant.",
                                    "role": "assistant",
                                },
                            },
                        ],
                    },
                )
                reply = await sm_client.chat(
                    system="You are a security auditor.",
                    user="Check this code for risks.",
                )
                assert "security audit assistant" in reply


# ---------------------------------------------------------------------------
# base_url normalisation
# ---------------------------------------------------------------------------


from security_skill_scan.stages.llm_client import _normalize_base_url  # noqa: E402 — appended block


class TestNormalizeBaseUrl:
    @staticmethod
    def test_appends_chat_completions_when_missing():
        """A bare API base gets /chat/completions appended."""
        assert _normalize_base_url("http://h:8080/v1/") == "http://h:8080/v1/chat/completions"

    @staticmethod
    def test_preserves_when_already_present():
        """An already-complete URL is returned unchanged (modulo trailing slash)."""
        assert _normalize_base_url("http://h:8080/v1/chat/completions") == "http://h:8080/v1/chat/completions"
        assert _normalize_base_url("http://h:8080/v1/chat/completions/") == "http://h:8080/v1/chat/completions"

    @staticmethod
    def test_idempotent():
        """Repeated normalisation does not double-append."""
        once = _normalize_base_url("http://h:8080/v1/")
        twice = _normalize_base_url(once)
        assert once == twice

"""Tests for multi-provider LLM routing (OpenAI, Anthropic/Claude, Gemini, OpenRouter, Ollama)."""

from __future__ import annotations

import io
import json
import urllib.error
from unittest.mock import patch

import pytest

from codegraph_cli.context.prompts import PromptPayload
from codegraph_cli.core.config import (
    DEFAULT_ANTHROPIC_BASE_URL,
    DEFAULT_GEMINI_BASE_URL,
    DEFAULT_OPENAI_BASE_URL,
    load_settings,
)
from codegraph_cli.core.exceptions import ConfigError, LLMError
from codegraph_cli.llm import (
    AnthropicClient,
    OpenAICompatibleClient,
    create_llm_client,
)
from codegraph_cli.llm.anthropic_client import ANTHROPIC_API_VERSION, _messages_url

_ENV_KEYS_TO_CLEAR = (
    "LLM_PROVIDER",
    "LLM_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "LLM_BASE_URL",
    "LLM_MODEL",
)


@pytest.fixture(autouse=True)
def _clean_llm_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in _ENV_KEYS_TO_CLEAR:
        monkeypatch.delenv(key, raising=False)


class _FakeHTTPResponse:
    def __init__(self, payload: dict[str, object]) -> None:
        self._data = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._data

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def _http_error(url: str, code: int, body: dict[str, object]) -> urllib.error.HTTPError:
    raw = json.dumps(body).encode("utf-8")
    return urllib.error.HTTPError(
        url=url,
        code=code,
        msg="Error",
        hdrs=None,  # type: ignore[arg-type]
        fp=io.BytesIO(raw),
    )


def test_messages_url_normalization() -> None:
    assert _messages_url("https://api.anthropic.com") == "https://api.anthropic.com/v1/messages"
    assert _messages_url("https://api.anthropic.com/v1") == "https://api.anthropic.com/v1/messages"
    assert (
        _messages_url("https://api.anthropic.com/v1/messages/")
        == "https://api.anthropic.com/v1/messages"
    )


def test_auto_detects_anthropic_and_gemini_from_keys_and_models() -> None:
    # Dedicated ANTHROPIC_API_KEY
    s_anth = load_settings(env_file=None, ANTHROPIC_API_KEY="sk-ant-test")
    assert s_anth.resolved_llm_provider() == "anthropic"
    assert s_anth.resolved_llm_model() == "claude-sonnet-5-6"
    assert s_anth.resolved_llm_base_url() == DEFAULT_ANTHROPIC_BASE_URL
    assert s_anth.has_llm_configured() is True
    client_anth = create_llm_client(s_anth)
    assert isinstance(client_anth, AnthropicClient)
    assert client_anth.api_key == "sk-ant-test"

    # Generic LLM_API_KEY with sk-ant- prefix
    s_anth_generic = load_settings(env_file=None, LLM_API_KEY="sk-ant-generic")
    assert s_anth_generic.resolved_llm_provider() == "anthropic"
    assert isinstance(create_llm_client(s_anth_generic), AnthropicClient)

    # Dedicated GEMINI_API_KEY
    s_gem = load_settings(env_file=None, GEMINI_API_KEY="AIza-test-key")
    assert s_gem.resolved_llm_provider() == "gemini"
    assert s_gem.resolved_llm_model() == "gemini-4-hydrogen"
    assert s_gem.resolved_llm_base_url() == DEFAULT_GEMINI_BASE_URL
    assert s_gem.has_llm_configured() is True
    client_gem = create_llm_client(s_gem)
    assert isinstance(client_gem, OpenAICompatibleClient)
    assert client_gem.base_url == DEFAULT_GEMINI_BASE_URL
    assert client_gem.api_key == "AIza-test-key"

    # GOOGLE_API_KEY alias
    s_google = load_settings(env_file=None, GOOGLE_API_KEY="AIza-google-alias")
    assert s_google.resolved_llm_provider() == "gemini"
    assert s_google.require_llm_api_key() == "AIza-google-alias"

    # Generic LLM_API_KEY with AIza prefix
    s_gem_generic = load_settings(env_file=None, LLM_API_KEY="AIza-generic")
    assert s_gem_generic.resolved_llm_provider() == "gemini"
    assert isinstance(create_llm_client(s_gem_generic), OpenAICompatibleClient)

    # Explicit alias 'claude' and 'google'
    s_claude_alias = load_settings(
        env_file=None,
        LLM_PROVIDER="claude",
        ANTHROPIC_API_KEY="sk-ant-123",
        LLM_MODEL="claude-opus-5-6",
    )
    assert s_claude_alias.resolved_llm_provider() == "anthropic"
    assert s_claude_alias.resolved_llm_model() == "claude-opus-5-6"

    s_google_alias = load_settings(
        env_file=None,
        LLM_PROVIDER="google",
        GEMINI_API_KEY="AIza-123",
        LLM_MODEL="gemini-3.5-flash-lite",
    )
    assert s_google_alias.resolved_llm_provider() == "gemini"
    assert s_google_alias.resolved_llm_model() == "gemini-3.5-flash-lite"


def test_openrouter_stays_openrouter_even_with_claude_model_name() -> None:
    settings = load_settings(
        env_file=None,
        LLM_API_KEY="sk-or-test",
        LLM_BASE_URL="https://openrouter.ai/api/v1",
        LLM_MODEL="anthropic/claude-sonnet-5-6",
    )
    assert settings.resolved_llm_provider() == "openrouter"
    client = create_llm_client(settings)
    assert isinstance(client, OpenAICompatibleClient)
    assert client.base_url == "https://openrouter.ai/api/v1"


def test_provider_isolation_and_invalid_provider() -> None:
    # Setting OPENAI_API_KEY must NOT satisfy explicit anthropic provider.
    s_mismatch = load_settings(
        env_file=None,
        LLM_PROVIDER="anthropic",
        OPENAI_API_KEY="sk-openai-only",
    )
    assert s_mismatch.has_llm_configured() is False
    with pytest.raises(ConfigError, match="ANTHROPIC_API_KEY"):
        s_mismatch.require_llm_api_key()

    # Unknown provider fails loudly.
    s_bad = load_settings(env_file=None, LLM_PROVIDER="unknown-ai")
    with pytest.raises(ConfigError, match="Unsupported LLM_PROVIDER"):
        s_bad.resolved_llm_provider()

    # configured_providers returns booleans only (no secret values).
    s_multi = load_settings(
        env_file=None,
        OPENAI_API_KEY="sk-secret-openai",
        ANTHROPIC_API_KEY="sk-ant-secret",
        GEMINI_API_KEY="AIza-secret",
    )
    flags = s_multi.configured_providers()
    assert flags["openai"] is True
    assert flags["anthropic"] is True
    assert flags["gemini"] is True
    assert s_multi.resolved_llm_base_url() == DEFAULT_OPENAI_BASE_URL
    for val in flags.values():
        assert isinstance(val, bool)


def test_anthropic_client_request_and_response() -> None:
    payload = PromptPayload(
        system_prompt="You explain code.",
        user_prompt="How does build work?",
        estimated_tokens=12,
    )
    captured: dict[str, object] = {}

    def fake_urlopen(req, timeout: float):
        captured["url"] = req.full_url
        captured["timeout"] = timeout
        captured["headers"] = {k.lower(): v for k, v in req.header_items()}
        captured["body"] = json.loads(req.data.decode("utf-8"))
        return _FakeHTTPResponse(
            {
                "content": [
                    {"type": "text", "text": "## Build"},
                    {"type": "text", "text": "Calls `GraphRunner.build`."},
                ]
            }
        )

    client = AnthropicClient(
        api_key="sk-ant-unit-test",
        model="claude-sonnet-5-6",
        temperature=1.8,  # clamped to 1.0 for Anthropic
        max_tokens=512,
    )
    with patch("urllib.request.urlopen", side_effect=fake_urlopen):
        result = client.generate(payload)

    assert result == "## Build\n\nCalls `GraphRunner.build`."
    assert captured["url"] == "https://api.anthropic.com/v1/messages"
    headers = captured["headers"]
    assert isinstance(headers, dict)
    assert headers["x-api-key"] == "sk-ant-unit-test"
    assert headers["anthropic-version"] == ANTHROPIC_API_VERSION
    body = captured["body"]
    assert isinstance(body, dict)
    assert body["model"] == "claude-sonnet-5-6"
    assert body["system"] == "You explain code."
    assert body["max_tokens"] == 512
    assert body["temperature"] == 1.0
    assert body["messages"] == [{"role": "user", "content": "How does build work?"}]


def test_anthropic_client_retries_without_temperature_on_400() -> None:
    payload = PromptPayload(system_prompt="sys", user_prompt="usr", estimated_tokens=2)
    bodies: list[dict[str, object]] = []

    def fake_urlopen(req, timeout: float):
        bodies.append(json.loads(req.data.decode("utf-8")))
        if len(bodies) == 1:
            raise _http_error(
                req.full_url,
                400,
                {"error": {"message": "temperature is not supported for this model"}},
            )
        return _FakeHTTPResponse({"content": [{"type": "text", "text": "OK without temp"}]})

    client = AnthropicClient(api_key="sk-ant-test", model="claude-opus-5-6", temperature=0.2)
    with patch("urllib.request.urlopen", side_effect=fake_urlopen):
        assert client.generate(payload) == "OK without temp"

    assert len(bodies) == 2
    assert "temperature" in bodies[0]
    assert "temperature" not in bodies[1]


def test_anthropic_client_wraps_errors_and_empty_content() -> None:
    payload = PromptPayload(system_prompt="sys", user_prompt="usr", estimated_tokens=2)
    client = AnthropicClient(api_key="sk-ant-secret-key", model="claude-sonnet-5-6")

    with patch(
        "urllib.request.urlopen",
        side_effect=_http_error(
            "https://api.anthropic.com/v1/messages",
            401,
            {"error": {"message": "invalid x-api-key"}},
        ),
    ):
        with pytest.raises(LLMError, match="HTTP 401") as exc_info:
            client.generate(payload)
        assert "sk-ant-secret-key" not in str(exc_info.value)

    with patch(
        "urllib.request.urlopen",
        return_value=_FakeHTTPResponse({"content": []}),
    ):
        with pytest.raises(LLMError, match="empty response"):
            client.generate(payload)

    empty_key_client = AnthropicClient(api_key="   ")
    with pytest.raises(LLMError, match="must not be empty"):
        empty_key_client.generate(payload)

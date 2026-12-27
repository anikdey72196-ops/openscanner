"""Provider factory creating the appropriate :class:`LLMClient` from :class:`Settings`."""

from __future__ import annotations

from codegraph_cli.core.config import Settings
from codegraph_cli.llm.anthropic_client import AnthropicClient
from codegraph_cli.llm.base import LLMClient
from codegraph_cli.llm.openai_client import OpenAICompatibleClient


def create_llm_client(settings: Settings) -> LLMClient:
    """Instantiate the configured backend (OpenAI, Anthropic/Claude, Gemini, OpenRouter, Ollama)."""
    provider = settings.resolved_llm_provider()
    api_key = settings.require_llm_api_key()
    model = settings.resolved_llm_model()
    base_url = settings.resolved_llm_base_url()

    if provider == "anthropic":
        return AnthropicClient(
            api_key=api_key,
            base_url=base_url,
            model=model,
            temperature=settings.llm_temperature,
            max_tokens=settings.llm_max_tokens,
        )

    return OpenAICompatibleClient(
        api_key=api_key,
        base_url=base_url,
        model=model,
        temperature=settings.llm_temperature,
        max_tokens=settings.llm_max_tokens,
    )

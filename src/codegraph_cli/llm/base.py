"""Abstract interface for provider-agnostic LLM clients."""

from __future__ import annotations

from abc import ABC, abstractmethod

from codegraph_cli.context.prompts import PromptPayload


class LLMClient(ABC):
    """Contract implemented by all LLM backends (OpenAI, OpenRouter, Ollama, etc.)."""

    @abstractmethod
    def generate(self, payload: PromptPayload) -> str:
        """Send ``payload`` to the model provider and return a Markdown response."""

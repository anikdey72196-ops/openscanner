"""High-level explanation service consuming :class:`PromptPayload`."""

from __future__ import annotations

from codegraph_cli.context.prompts import PromptPayload
from codegraph_cli.core.exceptions import LLMError
from codegraph_cli.llm.base import LLMClient


class ExplainerService:
    """Translates token-bounded graph prompts into clean Markdown explanations."""

    def __init__(self, client: LLMClient) -> None:
        self.client = client

    def explain(self, payload: PromptPayload) -> str:
        """Send ``payload`` through the configured :class:`LLMClient`."""
        try:
            markdown = self.client.generate(payload)
        except LLMError:
            raise
        except Exception as exc:
            raise LLMError(f"Failed to generate explanation: {exc}") from exc

        cleaned = markdown.strip()
        if not cleaned:
            raise LLMError("LLM returned an empty explanation.")
        return cleaned

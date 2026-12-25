"""OpenAI-compatible LLM client (OpenAI, OpenRouter, Ollama via ``base_url``)."""

from __future__ import annotations

from openai import OpenAI, OpenAIError

from codegraph_cli.context.prompts import PromptPayload
from codegraph_cli.core.exceptions import LLMError
from codegraph_cli.llm.base import LLMClient


class OpenAICompatibleClient(LLMClient):
    """Implements :class:`LLMClient` against any OpenAI-compatible chat endpoint."""

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str = "https://api.openai.com/v1",
        model: str = "gpt-4o-mini",
        temperature: float = 0.2,
        max_tokens: int = 1024,
        client: OpenAI | None = None,
    ) -> None:
        self.api_key = api_key
        self.base_url = base_url
        self.model = model
        self.temperature = temperature
        self.max_tokens = max_tokens
        self._client = client

    def _get_client(self) -> OpenAI:
        if self._client is None:
            if not self.api_key.strip():
                raise LLMError("LLM API key must not be empty.")
            self._client = OpenAI(api_key=self.api_key, base_url=self.base_url)
        return self._client

    def generate(self, payload: PromptPayload) -> str:
        """Generate a grounded Markdown explanation from ``payload``."""
        client = self._get_client()
        try:
            response = client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": payload.system_prompt},
                    {"role": "user", "content": payload.user_prompt},
                ],
                temperature=self.temperature,
                max_tokens=self.max_tokens,
            )
        except OpenAIError as exc:
            raise LLMError(f"LLM request failed ({self.model}): {exc}") from exc
        except Exception as exc:
            raise LLMError(f"Unexpected LLM provider error ({self.model}): {exc}") from exc

        choices = getattr(response, "choices", None)
        content = choices[0].message.content if choices and choices[0].message else None
        if not content or not content.strip():
            raise LLMError(f"LLM provider ({self.model}) returned an empty response.")
        return content.strip()

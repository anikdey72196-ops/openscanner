"""Zero-dependency Anthropic Messages API client for Claude models."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

from codegraph_cli.context.prompts import PromptPayload
from codegraph_cli.core.exceptions import LLMError
from codegraph_cli.llm.base import LLMClient

ANTHROPIC_API_VERSION = "2023-06-01"
DEFAULT_ANTHROPIC_BASE_URL = "https://api.anthropic.com/v1"


def _messages_url(base_url: str) -> str:
    clean = base_url.strip().rstrip("/")
    if not clean:
        clean = DEFAULT_ANTHROPIC_BASE_URL
    if clean.endswith("/messages"):
        return clean
    if clean.endswith("/v1"):
        return f"{clean}/messages"
    return f"{clean}/v1/messages"


def _extract_error_message(raw_body: str, fallback: str) -> str:
    if not raw_body:
        return fallback
    try:
        parsed = json.loads(raw_body)
    except json.JSONDecodeError:
        return raw_body.strip() or fallback
    if isinstance(parsed, dict):
        err = parsed.get("error")
        if isinstance(err, dict) and err.get("message"):
            return str(err["message"])
        if parsed.get("message"):
            return str(parsed["message"])
    return raw_body.strip() or fallback


class AnthropicClient(LLMClient):
    """Implements :class:`LLMClient` against Anthropic's ``/v1/messages`` REST API."""

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str = DEFAULT_ANTHROPIC_BASE_URL,
        model: str = "claude-sonnet-5-6",
        temperature: float | None = 0.2,
        max_tokens: int = 1024,
        timeout: float = 120.0,
    ) -> None:
        self.api_key = api_key
        self.base_url = base_url
        self.model = model
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.timeout = timeout

    def _build_body(self, payload: PromptPayload, *, include_temperature: bool) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": payload.system_prompt,
            "messages": [{"role": "user", "content": payload.user_prompt}],
        }
        if include_temperature and self.temperature is not None:
            # Anthropic accepts temperature in [0.0, 1.0].
            body["temperature"] = min(max(float(self.temperature), 0.0), 1.0)
        return body

    def _post_messages(self, body: dict[str, Any]) -> dict[str, Any]:
        url = _messages_url(self.base_url)
        data = json.dumps(body).encode("utf-8")
        request = urllib.request.Request(
            url,
            data=data,
            headers={
                "Content-Type": "application/json",
                "x-api-key": self.api_key,
                "anthropic-version": ANTHROPIC_API_VERSION,
            },
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            raw = response.read().decode("utf-8")
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise LLMError(f"Anthropic ({self.model}) returned an unexpected JSON response.")
        return parsed

    def generate(self, payload: PromptPayload) -> str:
        """Generate a grounded Markdown explanation via Anthropic Messages API."""
        if not self.api_key.strip():
            raise LLMError("Anthropic API key must not be empty.")

        include_temp = self.temperature is not None
        try:
            response_json = self._post_messages(
                self._build_body(payload, include_temperature=include_temp)
            )
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
            message = _extract_error_message(err_body, str(exc.reason or exc))
            # Newer Claude models may reject `temperature` with HTTP 400; retry once without it.
            if exc.code == 400 and include_temp and "temperature" in message.lower():
                try:
                    response_json = self._post_messages(
                        self._build_body(payload, include_temperature=False)
                    )
                except urllib.error.HTTPError as retry_exc:
                    retry_body = (
                        retry_exc.read().decode("utf-8", errors="replace") if retry_exc.fp else ""
                    )
                    retry_msg = _extract_error_message(
                        retry_body, str(retry_exc.reason or retry_exc)
                    )
                    raise LLMError(
                        f"Anthropic request failed ({self.model}, HTTP {retry_exc.code}): "
                        f"{retry_msg}"
                    ) from retry_exc
                except Exception as retry_exc:
                    raise LLMError(
                        f"Unexpected Anthropic provider error ({self.model}): {retry_exc}"
                    ) from retry_exc
            else:
                raise LLMError(
                    f"Anthropic request failed ({self.model}, HTTP {exc.code}): {message}"
                ) from exc
        except LLMError:
            raise
        except Exception as exc:
            raise LLMError(f"Unexpected Anthropic provider error ({self.model}): {exc}") from exc

        blocks = response_json.get("content")
        texts: list[str] = []
        if isinstance(blocks, list):
            for block in blocks:
                if isinstance(block, dict) and block.get("type") == "text":
                    text = block.get("text")
                    if isinstance(text, str) and text.strip():
                        texts.append(text.strip())

        combined = "\n\n".join(texts).strip()
        if not combined:
            raise LLMError(f"Anthropic provider ({self.model}) returned an empty response.")
        return combined

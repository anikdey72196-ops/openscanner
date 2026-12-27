"""Centralized Pydantic settings loaded from ``.env`` and environment variables."""

from __future__ import annotations

import hashlib
import os
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from pydantic import Field, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict

from codegraph_cli.core.exceptions import ConfigError

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}
_PLACEHOLDER_KEYS = {"", "your-api-key-here"}
_SLUG_RE = re.compile(r"[^a-zA-Z0-9._-]+")

DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"
DEFAULT_ANTHROPIC_BASE_URL = "https://api.anthropic.com/v1"
DEFAULT_GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/openai/"
DEFAULT_OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
DEFAULT_OLLAMA_BASE_URL = "http://localhost:11434/v1"

DEFAULT_PROVIDER_MODELS: dict[str, str] = {
    "openai": "gpt-4o-mini",
    "anthropic": "claude-sonnet-5-6",
    "gemini": "gemini-4-hydrogen",
    "openrouter": "anthropic/claude-sonnet-5-6",
    "ollama": "llama3.1",
    "custom": "gpt-4o-mini",
}

DEFAULT_PROVIDER_BASE_URLS: dict[str, str] = {
    "openai": DEFAULT_OPENAI_BASE_URL,
    "anthropic": DEFAULT_ANTHROPIC_BASE_URL,
    "gemini": DEFAULT_GEMINI_BASE_URL,
    "openrouter": DEFAULT_OPENROUTER_BASE_URL,
    "ollama": DEFAULT_OLLAMA_BASE_URL,
    "custom": DEFAULT_OPENAI_BASE_URL,
}

_PROVIDER_ALIASES: dict[str, str] = {
    "openai": "openai",
    "anthropic": "anthropic",
    "claude": "anthropic",
    "gemini": "gemini",
    "google": "gemini",
    "openrouter": "openrouter",
    "ollama": "ollama",
    "custom": "custom",
    "openai-compatible": "custom",
}


def default_cache_dir() -> Path:
    """Return the OS-appropriate hidden background directory for graph artifacts."""
    if sys.platform == "win32":
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            return Path(local_app_data) / "codegraph" / "graphs"
    elif sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "codegraph" / "graphs"
    xdg_cache = os.environ.get("XDG_CACHE_HOME")
    if xdg_cache:
        return Path(xdg_cache) / "codegraph" / "graphs"
    return Path.home() / ".cache" / "codegraph" / "graphs"


def is_local_base_url(base_url: str) -> bool:
    """Return ``True`` if ``base_url`` points at a local LLM endpoint (e.g., Ollama)."""
    host = (urlparse(base_url).hostname or "").lower()
    return host in _LOCAL_HOSTS


def _clean_key(value: str | None) -> str | None:
    stripped = (value or "").strip()
    if stripped in _PLACEHOLDER_KEYS:
        return None
    return stripped


class Settings(BaseSettings):
    """Typed runtime configuration for ``codegraph-cli``."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
        populate_by_name=True,
    )

    # LLM provider configuration (auto-detects openai, anthropic/claude, gemini, openrouter, ollama)
    llm_provider: str = Field(default="auto", alias="LLM_PROVIDER")
    llm_api_key: str | None = Field(default=None, alias="LLM_API_KEY")
    openai_api_key: str | None = Field(default=None, alias="OPENAI_API_KEY")
    anthropic_api_key: str | None = Field(default=None, alias="ANTHROPIC_API_KEY")
    gemini_api_key: str | None = Field(default=None, alias="GEMINI_API_KEY")
    google_api_key: str | None = Field(default=None, alias="GOOGLE_API_KEY")
    llm_base_url: str = Field(default=DEFAULT_OPENAI_BASE_URL, alias="LLM_BASE_URL")
    llm_model: str = Field(default="gpt-4o-mini", alias="LLM_MODEL")
    llm_temperature: float = Field(default=0.2, ge=0.0, le=2.0, alias="LLM_TEMPERATURE")
    llm_max_tokens: int = Field(default=1024, gt=0, alias="LLM_MAX_TOKENS")

    # Context Engine token budget
    max_context_tokens: int = Field(default=4000, gt=0, alias="MAX_CONTEXT_TOKENS")

    # Graph adapter & hidden background storage settings
    graph_timeout: int = Field(default=120, gt=0, alias="GRAPH_TIMEOUT")
    graph_bin: str = Field(default="graphify", alias="GRAPH_BIN")
    cache_dir: Path = Field(default_factory=default_cache_dir, alias="CODEGRAPH_CACHE_DIR")

    def repo_cache_dir(self, repo_path: Path) -> Path:
        """Return a unique, stable background directory outside the user's repository."""
        resolved = repo_path.resolve()
        normalized = os.path.normcase(str(resolved))
        digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:12]
        raw_name = resolved.name or "repo"
        safe_name = _SLUG_RE.sub("-", raw_name).strip("-") or "repo"
        return self.cache_dir / f"{safe_name}-{digest}"

    def resolved_llm_provider(self) -> str:
        """Resolve the active LLM provider name (``openai``, ``anthropic``, ``gemini``, etc.)."""
        raw = self.llm_provider.strip().lower()
        if raw and raw != "auto":
            canonical = _PROVIDER_ALIASES.get(raw)
            if canonical is None:
                supported = ", ".join(sorted(DEFAULT_PROVIDER_MODELS))
                raise ConfigError(
                    f"Unsupported LLM_PROVIDER '{self.llm_provider}'. "
                    f"Use 'auto' or one of: {supported}."
                )
            return canonical

        # 1. Explicit non-default base URL takes precedence (so OpenRouter routes stay OpenRouter).
        base = self.llm_base_url.strip().rstrip("/")
        host = (urlparse(base).hostname or "").lower()
        if host.endswith("anthropic.com"):
            return "anthropic"
        if host.endswith("generativelanguage.googleapis.com"):
            return "gemini"
        if host.endswith("openrouter.ai"):
            return "openrouter"
        if is_local_base_url(base):
            return "ollama"
        if base and base != DEFAULT_OPENAI_BASE_URL:
            return "custom"

        # 2. Model prefix inference when base URL is still default.
        model_lower = self.llm_model.strip().lower()
        if model_lower.startswith("claude"):
            return "anthropic"
        if model_lower.startswith("gemini"):
            return "gemini"

        # 3. Generic LLM_API_KEY prefix inference.
        generic_key = _clean_key(self.llm_api_key)
        if generic_key:
            if generic_key.startswith("sk-ant-"):
                return "anthropic"
            if generic_key.startswith("AIza"):
                return "gemini"
            return "openai"

        # 4. Provider-specific environment keys.
        if _clean_key(self.openai_api_key):
            return "openai"
        if _clean_key(self.anthropic_api_key):
            return "anthropic"
        if _clean_key(self.gemini_api_key) or _clean_key(self.google_api_key):
            return "gemini"

        return "openai"

    def resolved_llm_model(self) -> str:
        """Return the explicit ``LLM_MODEL`` or the resolved provider's sensible default."""
        explicit_model = (
            "llm_model" in self.model_fields_set and bool(self.llm_model.strip())
        )
        if explicit_model:
            return self.llm_model.strip()
        provider = self.resolved_llm_provider()
        return DEFAULT_PROVIDER_MODELS.get(provider, self.llm_model)

    def resolved_llm_base_url(self) -> str:
        """Return the explicit ``LLM_BASE_URL`` or the resolved provider's default endpoint."""
        provider = self.resolved_llm_provider()
        explicit_base = (
            "llm_base_url" in self.model_fields_set and bool(self.llm_base_url.strip())
        )
        if explicit_base:
            return self.llm_base_url.strip()
        return DEFAULT_PROVIDER_BASE_URLS.get(provider, DEFAULT_OPENAI_BASE_URL)

    def configured_providers(self) -> dict[str, bool]:
        """Return boolean readiness flags per provider without ever exposing secret values."""
        generic_key = _clean_key(self.llm_api_key)
        active = self.resolved_llm_provider()
        return {
            "openai": bool(_clean_key(self.openai_api_key))
            or (active == "openai" and bool(generic_key)),
            "anthropic": bool(_clean_key(self.anthropic_api_key))
            or (active == "anthropic" and bool(generic_key)),
            "gemini": bool(_clean_key(self.gemini_api_key) or _clean_key(self.google_api_key))
            or (active == "gemini" and bool(generic_key)),
            "openrouter": active == "openrouter" and bool(generic_key),
            "ollama": active == "ollama" or is_local_base_url(self.resolved_llm_base_url()),
        }

    def _provider_api_key(self, provider: str) -> str | None:
        generic_key = _clean_key(self.llm_api_key)
        if provider == "anthropic":
            return _clean_key(self.anthropic_api_key) or generic_key
        if provider == "gemini":
            return (
                _clean_key(self.gemini_api_key)
                or _clean_key(self.google_api_key)
                or generic_key
            )
        if provider == "openai":
            return _clean_key(self.openai_api_key) or generic_key
        if provider == "ollama":
            return generic_key
        return generic_key or _clean_key(self.openai_api_key)

    def has_llm_configured(self) -> bool:
        """Return ``True`` when the active provider has credentials or is a local endpoint."""
        provider = self.resolved_llm_provider()
        if provider == "ollama" or is_local_base_url(self.resolved_llm_base_url()):
            return True
        return self._provider_api_key(provider) is not None

    def require_llm_api_key(self) -> str:
        """Validate and return the API key needed for LLM synthesis.

        Supports ``LLM_API_KEY``, ``OPENAI_API_KEY``, ``ANTHROPIC_API_KEY``,
        ``GEMINI_API_KEY`` / ``GOOGLE_API_KEY``, and local servers (such as Ollama).
        Raises :class:`ConfigError` if a remote endpoint has no valid API key.
        """
        provider = self.resolved_llm_provider()
        key = self._provider_api_key(provider)
        if key:
            return key
        if provider == "ollama" or is_local_base_url(self.resolved_llm_base_url()):
            return "ollama"
        env_hint = {
            "anthropic": "ANTHROPIC_API_KEY (or LLM_API_KEY)",
            "gemini": "GEMINI_API_KEY / GOOGLE_API_KEY (or LLM_API_KEY)",
            "openai": "OPENAI_API_KEY (or LLM_API_KEY)",
            "openrouter": "LLM_API_KEY",
            "custom": "LLM_API_KEY",
        }.get(provider, "LLM_API_KEY")
        raise ConfigError(
            f"An API key is required for provider '{provider}' when LLM synthesis is enabled. "
            f"Set {env_hint} in .env or re-run with --raw for offline output."
        )


def load_settings(*, env_file: Path | str | None = ".env", **overrides: Any) -> Settings:
    """Load and validate :class:`Settings`, wrapping validation failures in ``ConfigError``."""
    try:
        if env_file is None:
            return Settings(_env_file=None, **overrides)
        return Settings(_env_file=env_file, **overrides)
    except ValidationError as exc:
        raise ConfigError(f"Invalid configuration: {exc}") from exc

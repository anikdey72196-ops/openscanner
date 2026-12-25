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


class Settings(BaseSettings):
    """Typed runtime configuration for ``codegraph-cli``."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
        populate_by_name=True,
    )

    # LLM provider configuration
    llm_api_key: str | None = Field(default=None, alias="LLM_API_KEY")
    llm_base_url: str = Field(default="https://api.openai.com/v1", alias="LLM_BASE_URL")
    llm_model: str = Field(default="gpt-4o-mini", alias="LLM_MODEL")
    llm_temperature: float = Field(default=0.2, ge=0.0, le=2.0, alias="LLM_TEMPERATURE")
    llm_max_tokens: int = Field(default=1024, gt=0, alias="LLM_MAX_TOKENS")

    # Context Engine token budget
    max_context_tokens: int = Field(default=4000, gt=0, alias="MAX_CONTEXT_TOKENS")

    # Graphify adapter & hidden background storage settings
    graphify_timeout: int = Field(default=120, gt=0, alias="GRAPHIFY_TIMEOUT")
    graphify_bin: str = Field(default="graphify", alias="GRAPHIFY_BIN")
    cache_dir: Path = Field(default_factory=default_cache_dir, alias="CODEGRAPH_CACHE_DIR")

    def repo_cache_dir(self, repo_path: Path) -> Path:
        """Return a unique, stable background directory outside the user's repository."""
        resolved = repo_path.resolve()
        normalized = os.path.normcase(str(resolved))
        digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:12]
        raw_name = resolved.name or "repo"
        safe_name = _SLUG_RE.sub("-", raw_name).strip("-") or "repo"
        return self.cache_dir / f"{safe_name}-{digest}"

    def require_llm_api_key(self) -> str:
        """Validate and return the API key needed for LLM synthesis.

        Allows local OpenAI-compatible servers (such as Ollama) to omit a real key.
        Raises :class:`ConfigError` if a remote endpoint has no valid API key.
        """
        key = (self.llm_api_key or "").strip()
        if key not in _PLACEHOLDER_KEYS:
            return key
        if is_local_base_url(self.llm_base_url):
            return "ollama"
        raise ConfigError(
            "LLM_API_KEY is required when LLM synthesis is enabled. "
            "Set LLM_API_KEY in .env or re-run with --raw for offline output."
        )


def load_settings(*, env_file: Path | str | None = ".env", **overrides: Any) -> Settings:
    """Load and validate :class:`Settings`, wrapping validation failures in ``ConfigError``."""
    try:
        if env_file is None:
            return Settings(_env_file=None, **overrides)
        return Settings(_env_file=env_file, **overrides)
    except ValidationError as exc:
        raise ConfigError(f"Invalid configuration: {exc}") from exc

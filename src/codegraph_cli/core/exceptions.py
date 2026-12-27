"""Domain exception hierarchy for ``codegraph-cli``."""

from __future__ import annotations


class CodeGraphError(Exception):
    """Base exception for all expected domain failures in codegraph-cli."""


class ConfigError(CodeGraphError):
    """Raised when configuration loading or validation fails."""


class GraphError(CodeGraphError):
    """Raised when the graph engine is missing, fails, times out, or produces invalid output."""


class GraphNotBuiltError(GraphError):
    """Raised when graph output artifacts are missing for a target repository."""


class ContextError(CodeGraphError):
    """Raised when context assembly or token budgeting fails."""


class LLMError(CodeGraphError):
    """Raised when LLM provider configuration or completion requests fail."""


class ProjectValidationError(CodeGraphError):
    """Raised when an uploaded file, archive, or folder is not a valid code project."""

    def __init__(self, message: str, *, report: dict[str, object] | None = None) -> None:
        super().__init__(message)
        self.report = report or {}

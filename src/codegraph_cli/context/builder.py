"""Assembles ``SubgraphResult`` and ``GraphReport`` into a token-bounded ``PromptPayload``."""

from __future__ import annotations

from collections.abc import Callable

from codegraph_cli.context.prompts import (
    SYSTEM_PROMPT,
    PromptPayload,
    build_ask_user_prompt,
    build_path_user_prompt,
)
from codegraph_cli.context.pruner import estimate_tokens, prune_sections
from codegraph_cli.core.exceptions import ContextError
from codegraph_cli.integrations.graphify.models import GraphReport, SubgraphResult


class ContextBuilder:
    """Combines primary subgraph output with secondary report context within a budget."""

    def __init__(self, max_tokens: int = 4000, *, system_prompt: str = SYSTEM_PROMPT) -> None:
        if max_tokens <= 0:
            raise ContextError(f"max_tokens must be positive, got {max_tokens}.")
        self.max_tokens = max_tokens
        self.system_prompt = system_prompt

    def _assemble_payload(
        self,
        *,
        sections: list[tuple[str, str]],
        format_user_prompt: Callable[[str], str],
    ) -> PromptPayload:
        empty_user_prompt = format_user_prompt("")
        overhead = estimate_tokens(self.system_prompt) + estimate_tokens(empty_user_prompt)
        context_budget = self.max_tokens - overhead
        if context_budget <= 0:
            raise ContextError(
                f"MAX_CONTEXT_TOKENS ({self.max_tokens}) is too small to fit prompt overhead "
                f"({overhead} tokens)."
            )

        context = prune_sections(sections, context_budget)
        user_prompt = format_user_prompt(context)
        total_tokens = estimate_tokens(self.system_prompt) + estimate_tokens(user_prompt)

        # Tighten by the exact rounding overshoot if concatenation added a token.
        if total_tokens > self.max_tokens:
            adjusted_budget = max(0, context_budget - (total_tokens - self.max_tokens))
            context = prune_sections(sections, adjusted_budget)
            user_prompt = format_user_prompt(context)
            total_tokens = estimate_tokens(self.system_prompt) + estimate_tokens(user_prompt)

        return PromptPayload(
            system_prompt=self.system_prompt,
            user_prompt=user_prompt,
            estimated_tokens=total_tokens,
        )

    def build_ask_payload(
        self,
        question: str,
        subgraph: SubgraphResult,
        report: GraphReport | None = None,
    ) -> PromptPayload:
        """Build a bounded :class:`PromptPayload` for ``openscanner ask``."""
        sections: list[tuple[str, str]] = [("Query Subgraph", subgraph.raw_output)]
        if report is not None and (report.summary or report.raw_text):
            sections.append(("Repository Graph Report", report.summary or report.raw_text))
        return self._assemble_payload(
            sections=sections,
            format_user_prompt=lambda ctx: build_ask_user_prompt(question, ctx),
        )

    def build_path_payload(
        self,
        source: str,
        target: str,
        subgraph: SubgraphResult,
        report: GraphReport | None = None,
    ) -> PromptPayload:
        """Build a bounded :class:`PromptPayload` for ``openscanner path``."""
        sections: list[tuple[str, str]] = [
            (f"Shortest Path: {source} -> {target}", subgraph.raw_output),
        ]
        if report is not None and (report.summary or report.raw_text):
            sections.append(("Repository Graph Report", report.summary or report.raw_text))
        return self._assemble_payload(
            sections=sections,
            format_user_prompt=lambda ctx: build_path_user_prompt(source, target, ctx),
        )

"""Assembles ``SubgraphResult`` and ``GraphReport`` into a token-bounded ``PromptPayload``."""

from __future__ import annotations

from collections.abc import Callable

from codegraph_cli.context.prompts import (
    AUDIT_SYSTEM_PROMPT,
    PATCH_SYSTEM_PROMPT,
    SYSTEM_PROMPT,
    AskIntent,
    PromptPayload,
    build_ask_user_prompt,
    build_audit_user_prompt,
    build_patch_user_prompt,
    build_path_user_prompt,
    classify_ask_intent,
)
from codegraph_cli.context.pruner import estimate_tokens, prune_sections_with_meta
from codegraph_cli.core.exceptions import ContextError
from codegraph_cli.integrations.graph.models import GraphReport, SubgraphResult
from codegraph_cli.models.audit import AuditFinding, AuditTarget, ProjectProfile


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
        system_prompt: str | None = None,
        initial_truncated: bool = False,
    ) -> PromptPayload:
        effective_system = system_prompt if system_prompt is not None else self.system_prompt
        empty_user_prompt = format_user_prompt("")
        overhead = estimate_tokens(effective_system) + estimate_tokens(empty_user_prompt)
        context_budget = self.max_tokens - overhead
        if context_budget <= 0:
            raise ContextError(
                f"MAX_CONTEXT_TOKENS ({self.max_tokens}) is too small to fit prompt overhead "
                f"({overhead} tokens)."
            )

        context, pruned = prune_sections_with_meta(sections, context_budget)
        user_prompt = format_user_prompt(context)
        total_tokens = estimate_tokens(effective_system) + estimate_tokens(user_prompt)

        # Tighten by the exact rounding overshoot if concatenation added a token.
        if total_tokens > self.max_tokens:
            adjusted_budget = max(0, context_budget - (total_tokens - self.max_tokens))
            context, pruned_retry = prune_sections_with_meta(sections, adjusted_budget)
            pruned = pruned or pruned_retry
            user_prompt = format_user_prompt(context)
            total_tokens = estimate_tokens(effective_system) + estimate_tokens(user_prompt)

        return PromptPayload(
            system_prompt=effective_system,
            user_prompt=user_prompt,
            estimated_tokens=total_tokens,
            truncated=initial_truncated or pruned,
        )

    def build_ask_payload(
        self,
        question: str,
        subgraph: SubgraphResult,
        report: GraphReport | None = None,
        *,
        intent: AskIntent | None = None,
        source_context: str = "",
    ) -> PromptPayload:
        """Build a bounded :class:`PromptPayload` for ``openscanner ask``."""
        resolved_intent = intent if intent is not None else classify_ask_intent(question)
        sections: list[tuple[str, str]] = [("Query Subgraph", subgraph.raw_output)]
        if source_context.strip():
            sections.append(("Source Excerpts", source_context))
        if report is not None and (report.summary or report.raw_text):
            sections.append(("Repository Graph Report", report.summary or report.raw_text))
        return self._assemble_payload(
            sections=sections,
            format_user_prompt=lambda ctx: build_ask_user_prompt(
                question,
                ctx,
                intent=resolved_intent,
            ),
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

    def build_audit_payload(
        self,
        profile: ProjectProfile,
        target: AuditTarget,
        subgraph_text: str,
        *,
        source_context: str = "",
        warnings: list[str] | None = None,
        system_prompt_prefix: str = "",
        prior_notes: list[str] | None = None,
    ) -> PromptPayload:
        """Build a strict token-bounded payload for one audit slice and one category."""
        sections: list[tuple[str, str]] = [("Subgraph Slice", subgraph_text)]
        if source_context.strip():
            sections.append(("Source Excerpts", source_context))
        if prior_notes:
            sections.append(
                ("Upstream Objective Notes", "\n".join(f"- {n}" for n in prior_notes))
            )
        if warnings:
            sections.append(("Parser & Graph Warnings", "\n".join(f"- {w}" for w in warnings)))

        effective_system = (
            f"{system_prompt_prefix}{AUDIT_SYSTEM_PROMPT}"
            if system_prompt_prefix
            else AUDIT_SYSTEM_PROMPT
        )

        # Pre-check truncation state so the prompt text also reflects context pruning.
        payload = self._assemble_payload(
            sections=sections,
            format_user_prompt=lambda ctx: build_audit_user_prompt(profile, target, ctx),
            system_prompt=effective_system,
            initial_truncated=target.truncated,
        )
        if payload.truncated and not target.truncated:
            flagged_target = target.model_copy(update={"truncated": True})
            payload = self._assemble_payload(
                sections=sections,
                format_user_prompt=lambda ctx: build_audit_user_prompt(
                    profile, flagged_target, ctx
                ),
                system_prompt=effective_system,
                initial_truncated=True,
            )
        return payload

    def build_patch_payload(
        self,
        finding: AuditFinding,
        file_sections: list[tuple[str, str]],
    ) -> PromptPayload:
        """Build a token-bounded payload for generating a unified diff patch."""
        return self._assemble_payload(
            sections=file_sections,
            format_user_prompt=lambda ctx: build_patch_user_prompt(finding, ctx),
            system_prompt=PATCH_SYSTEM_PROMPT,
        )

    def estimate_audit_tokens(
        self,
        targets: list[AuditTarget],
        *,
        output_reserve_per_target: int = 400,
    ) -> int:
        """Deterministically estimate total input+output tokens for an audit plan."""
        total = 0
        per_slice_input = min(self.max_tokens, 1600)
        for target in targets:
            node_est = min(len(target.subgraph_nodes) * 35, per_slice_input)
            slice_input = min(self.max_tokens, max(350, node_est + 300))
            total += slice_input + output_reserve_per_target
        return total

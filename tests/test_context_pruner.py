"""Deterministic tests for token estimation, pruning, and PromptPayload assembly."""

from __future__ import annotations

import pytest

from codegraph_cli.context.builder import ContextBuilder
from codegraph_cli.context.pruner import (
    DEFAULT_TRUNCATION_SUFFIX,
    estimate_tokens,
    prune_sections,
    prune_text,
)
from codegraph_cli.core.exceptions import ContextError
from codegraph_cli.integrations.graphify.models import GraphReport, SubgraphResult


def test_estimate_tokens_is_deterministic() -> None:
    assert estimate_tokens("") == 0
    assert estimate_tokens("abcd") == 1
    assert estimate_tokens("abcde") == 2
    assert estimate_tokens("a" * 400) == 100


def test_prune_text_preserves_short_text_and_respects_budget() -> None:
    assert prune_text("Short output.", max_tokens=50) == "Short output."

    long_text = "\n".join(f"edge_{i} -> edge_{i + 1}" for i in range(60))
    pruned = prune_text(long_text, max_tokens=60)
    assert pruned.endswith(DEFAULT_TRUNCATION_SUFFIX)
    assert estimate_tokens(pruned) <= 60


def test_prune_text_handles_zero_and_tiny_budgets() -> None:
    assert prune_text("hello", max_tokens=0) == ""
    tiny = prune_text("abcdefghijklmnopqrstuvwxyz", max_tokens=2)
    assert estimate_tokens(tiny) <= 2


def test_prune_sections_prioritizes_primary_over_secondary() -> None:
    primary = "CORE_RESULT: main -> auth_service -> token_store"
    oversized_report = "background report detail line\n" * 400
    combined = prune_sections(
        [("Query Subgraph", primary), ("Repository Graph Report", oversized_report)],
        max_tokens=150,
    )

    assert primary in combined
    assert estimate_tokens(combined) <= 150
    assert DEFAULT_TRUNCATION_SUFFIX in combined


def test_context_builder_bounds_total_payload_and_preserves_subgraph() -> None:
    max_tokens = 350
    builder = ContextBuilder(max_tokens=max_tokens)
    subgraph = SubgraphResult(
        kind="query",
        query="How does auth work?",
        raw_output="PRIMARY_HOP: cli.ask -> orchestrator.ask -> auth.verify",
    )
    oversized_report = GraphReport(
        summary=("## Architecture Notes\n" + ("Very verbose module summary line.\n" * 200)),
    )

    payload = builder.build_ask_payload("How does auth work?", subgraph, oversized_report)
    assert "PRIMARY_HOP: cli.ask -> orchestrator.ask -> auth.verify" in payload.user_prompt
    assert payload.estimated_tokens <= max_tokens
    assert (
        estimate_tokens(payload.system_prompt) + estimate_tokens(payload.user_prompt)
        <= max_tokens
    )


def test_context_builder_path_payload_and_invalid_budget() -> None:
    with pytest.raises(ContextError, match="positive"):
        ContextBuilder(max_tokens=0)

    tiny_builder = ContextBuilder(max_tokens=20)
    subgraph = SubgraphResult(kind="path", query="A -> B", raw_output="A -> B")
    with pytest.raises(ContextError, match="too small"):
        tiny_builder.build_path_payload("A", "B", subgraph)

    builder = ContextBuilder(max_tokens=400)
    report = GraphReport(summary="5 communities, 22 nodes.")
    payload = builder.build_path_payload("A", "B", subgraph, report)
    assert "Shortest Path: A -> B" in payload.user_prompt
    assert "5 communities" in payload.user_prompt
    assert payload.estimated_tokens <= 400

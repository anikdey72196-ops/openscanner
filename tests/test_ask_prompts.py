"""Tests for intent-based prompt routing in ``openscanner ask``."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from codegraph_cli.context.builder import ContextBuilder
from codegraph_cli.context.prompts import (
    SYSTEM_PROMPT,
    build_ask_user_prompt,
    classify_ask_intent,
)
from codegraph_cli.core.config import load_settings
from codegraph_cli.core.orchestrator import (
    CodeGraphOrchestrator,
    QueryResponse,
    _read_ask_source_excerpts,
)
from codegraph_cli.integrations.graph.models import GraphReport, SubgraphResult
from codegraph_cli.integrations.graph.parser import GRAPH_JSON_NAME, GRAPH_REPORT_NAME
from codegraph_cli.main import app

runner = CliRunner()


@pytest.mark.parametrize(
    ("question", "expected"),
    [
        ("How does config loading work?", "explain"),
        ("How does update work in GraphRunner?", "explain"),
        ("Explain the checkout flow", "explain"),
        ("", "explain"),
        ("How do I add coupon expiry to checkout?", "change"),
        ("Where should I modify payment validation?", "change"),
        ("What files do I touch to rename OrderService?", "change"),
        ("Add rate limiting to the login endpoint", "change"),
        ("I want to refactor cart pricing", "change"),
        ("Why is checkout failing with 500 error?", "debug"),
        ("How do I fix checkout double-charging?", "debug"),
        ("Debug the crash on token refresh", "debug"),
        ("Why does login return empty response?", "debug"),
        ("Should we use Redis or Postgres locks?", "decision"),
        ("Compare Stripe vs Razorpay webhook handling", "decision"),
        ("What are the trade-offs of async workers here?", "decision"),
    ],
)
def test_classify_ask_intent(question: str, expected: str) -> None:
    assert classify_ask_intent(question) == expected


def test_build_ask_user_prompt_routes_and_overrides() -> None:
    change_prompt = build_ask_user_prompt("How do I add coupon expiry?", "NODE cart.py")
    assert "not shown" in change_prompt
    assert "what could break" in change_prompt

    debug_prompt = build_ask_user_prompt("Why is checkout failing?", "NODE pay.py")
    assert "Do NOT propose, hint at, or sketch a fix" in debug_prompt
    assert "evidence for and against" in debug_prompt

    decision_prompt = build_ask_user_prompt("Redis vs DB locks?", "NODE locks.py")
    assert "requires measurement" in decision_prompt
    assert "reversal cost" in decision_prompt

    forced = build_ask_user_prompt(
        "How does config work?",
        "NODE config.py",
        intent="debug",
    )
    assert "hypotheses ranked by likelihood" in forced


def test_context_builder_ask_payload_includes_source_excerpts_within_budget() -> None:
    builder = ContextBuilder(max_tokens=500)
    subgraph = SubgraphResult(
        kind="query",
        query="How do I add coupon expiry?",
        raw_output="NODE cart.py [src=src/cart.py loc=L1]",
    )
    report = GraphReport(summary="Overview: " + ("detail line\n" * 120))
    excerpts = "### src/cart.py\n```\ndef apply_coupon():\n    pass\n```"

    payload = builder.build_ask_payload(
        "How do I add coupon expiry?",
        subgraph,
        report,
        source_context=excerpts,
    )
    assert payload.system_prompt == SYSTEM_PROMPT
    assert "NODE cart.py" in payload.user_prompt
    assert "def apply_coupon()" in payload.user_prompt
    assert "Source Excerpts" in payload.user_prompt
    assert payload.estimated_tokens <= 500


def test_read_ask_source_excerpts_limits_files_and_blocks_traversal(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    for idx in range(4):
        (repo / "src" / f"mod{idx}.py").write_text(
            f"def fn_{idx}(): return {idx}\n",
            encoding="utf-8",
        )
    outside = tmp_path / "secret.txt"
    outside.write_text("TOP_SECRET", encoding="utf-8")

    raw = "\n".join(
        [
            "NODE secret [src=../secret.txt loc=L1]",
            "NODE mod0 [src=src/mod0.py loc=L1]",
            "NODE mod1 [src=src/mod1.py loc=L1]",
            "NODE mod2 [src=src/mod2.py loc=L1]",
            "NODE mod3 [src=src/mod3.py loc=L1]",
        ]
    )
    excerpts = _read_ask_source_excerpts(repo, raw)
    assert "TOP_SECRET" not in excerpts
    assert "src/mod0.py" in excerpts
    assert "src/mod1.py" in excerpts
    assert "src/mod2.py" in excerpts
    assert "src/mod3.py" not in excerpts


def test_orchestrator_ask_attaches_excerpts_only_for_change_and_debug(tmp_path: Path) -> None:
    repo = tmp_path / "shop"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "cart.py").write_text("def checkout(): return True\n", encoding="utf-8")

    cache_root = tmp_path / "cache"
    settings = load_settings(env_file=None, CODEGRAPH_CACHE_DIR=cache_root)
    hidden_dir = settings.repo_cache_dir(repo)
    hidden_dir.mkdir(parents=True)
    (hidden_dir / GRAPH_JSON_NAME).write_text('{"nodes": [], "edges": []}', encoding="utf-8")
    (hidden_dir / GRAPH_REPORT_NAME).write_text("# Report\nShop app.\n", encoding="utf-8")

    mock_runner = MagicMock()
    mock_runner.ensure_available.return_value = "graphify"
    mock_runner.query.return_value = SubgraphResult(
        kind="query",
        query="q",
        raw_output="NODE cart.py [src=src/cart.py loc=L1]",
    )
    mock_explainer = MagicMock()
    mock_explainer.explain.return_value = "Done."

    orch = CodeGraphOrchestrator(settings=settings, runner=mock_runner, explainer=mock_explainer)

    change_resp = orch.ask(repo, "How do I add coupon expiry?")
    assert change_resp.payload is not None
    assert "def checkout(): return True" in change_resp.payload.user_prompt

    explain_resp = orch.ask(repo, "How does cart work?")
    assert explain_resp.payload is not None
    assert "def checkout(): return True" not in explain_resp.payload.user_prompt


def test_ask_cli_intent_flag(tmp_path: Path) -> None:
    mock_orch = MagicMock()
    mock_orch.ask.return_value = QueryResponse(
        subgraph=SubgraphResult(kind="query", query="q", raw_output="NODE a"),
        explanation="Answer.",
    )

    with patch("codegraph_cli.cli.commands.ask.CodeGraphOrchestrator", return_value=mock_orch):
        auto_res = runner.invoke(app, ["ask", "How does a work?", "-r", str(tmp_path)])
        change_res = runner.invoke(
            app,
            ["ask", "Anything", "-r", str(tmp_path), "--intent", "change"],
        )

    assert auto_res.exit_code == 0
    assert "intent" not in mock_orch.ask.call_args_list[0].kwargs
    assert change_res.exit_code == 0
    assert mock_orch.ask.call_args_list[1].kwargs["intent"] == "change"

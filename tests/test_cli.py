"""End-to-end Typer CliRunner, orchestrator, and LLM explainer tests."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from openai import OpenAIError
from typer.testing import CliRunner

from codegraph_cli.context.prompts import PromptPayload
from codegraph_cli.core.config import load_settings
from codegraph_cli.core.exceptions import (
    ConfigError,
    GraphError,
    GraphNotBuiltError,
    LLMError,
)
from codegraph_cli.core.orchestrator import CleanResult, CodeGraphOrchestrator, QueryResponse
from codegraph_cli.integrations.graph.models import (
    BuildResult,
    Edge,
    GraphData,
    Node,
    SubgraphResult,
)
from codegraph_cli.integrations.graph.parser import (
    GRAPH_DIR_NAME,
    GRAPH_JSON_NAME,
    GRAPH_REPORT_NAME,
)
from codegraph_cli.llm import ExplainerService, LLMClient, OpenAICompatibleClient
from codegraph_cli.main import app

runner = CliRunner()


def test_help_and_version() -> None:
    help_res = runner.invoke(app, ["--help"])
    assert help_res.exit_code == 0
    assert "Usage: openscanner" in help_res.stdout
    for cmd in ("build", "audit", "ask", "path", "clean", "chronicle"):
        assert cmd in help_res.stdout
        sub_help = runner.invoke(app, [cmd, "--help"])
        assert sub_help.exit_code == 0
        assert f"Usage: openscanner {cmd}" in sub_help.stdout
    assert "--debug" in help_res.stdout

    version_res = runner.invoke(app, ["--version"])
    assert version_res.exit_code == 0
    assert "openscanner" in version_res.stdout


def test_build_command_flags(tmp_path: Path) -> None:
    mock_orch = MagicMock()
    mock_orch.build.return_value = BuildResult(
        repo_path=tmp_path,
        update=True,
        no_viz=True,
        stdout="Graph updated.",
        graph_path=tmp_path / GRAPH_DIR_NAME / GRAPH_JSON_NAME,
        report_path=tmp_path / GRAPH_DIR_NAME / GRAPH_REPORT_NAME,
        graph=GraphData(
            nodes=[Node(id="a"), Node(id="b")],
            edges=[Edge(source="a", target="b")],
        ),
    )

    with patch("codegraph_cli.cli.commands.build.CodeGraphOrchestrator", return_value=mock_orch):
        result = runner.invoke(app, ["build", str(tmp_path), "--update", "--no-viz"])

    assert result.exit_code == 0
    assert "Graph updated." in result.stdout
    mock_orch.build.assert_called_once_with(
        tmp_path.resolve(),
        update=True,
        no_viz=True,
        track=False,
    )


def test_ask_command_raw_and_explained(tmp_path: Path) -> None:
    mock_orch = MagicMock()
    mock_orch.ask.return_value = QueryResponse(
        subgraph=SubgraphResult(
            kind="query",
            query="How does build work?",
            raw_output="build -> runner.build",
        ),
        explanation="Build calls `GraphRunner.build`.",
    )

    with patch("codegraph_cli.cli.commands.ask.CodeGraphOrchestrator", return_value=mock_orch):
        raw_res = runner.invoke(
            app,
            ["ask", "How does build work?", "--repo", str(tmp_path), "--raw"],
        )
        exp_res = runner.invoke(app, ["ask", "How does build work?", "-r", str(tmp_path)])

    assert raw_res.exit_code == 0
    assert "build -> runner.build" in raw_res.stdout
    assert exp_res.exit_code == 0
    assert "GraphRunner.build" in exp_res.stdout
    assert mock_orch.ask.call_args_list[0].kwargs["raw"] is True
    assert mock_orch.ask.call_args_list[1].kwargs["raw"] is False


def test_path_command_raw_and_explained(tmp_path: Path) -> None:
    mock_orch = MagicMock()
    mock_orch.trace_path.return_value = QueryResponse(
        subgraph=SubgraphResult(
            kind="path",
            query="main -> ExplainerService",
            raw_output="main -> ask -> ExplainerService",
            source="main",
            target="ExplainerService",
        ),
        explanation="`main` routes to `ask` then `ExplainerService`.",
    )

    with patch("codegraph_cli.cli.commands.path.CodeGraphOrchestrator", return_value=mock_orch):
        raw_res = runner.invoke(
            app,
            ["path", "main", "ExplainerService", "--repo", str(tmp_path), "--raw"],
        )
        exp_res = runner.invoke(
            app,
            ["path", "main", "ExplainerService", "--repo", str(tmp_path)],
        )

    assert raw_res.exit_code == 0
    assert "main -> ask -> ExplainerService" in raw_res.stdout
    assert exp_res.exit_code == 0
    assert "ExplainerService" in exp_res.stdout


def test_error_panels_and_debug_traceback(tmp_path: Path) -> None:
    mock_orch = MagicMock()
    mock_orch.ask.side_effect = GraphNotBuiltError("Run `openscanner build` first.")

    with patch("codegraph_cli.cli.commands.ask.CodeGraphOrchestrator", return_value=mock_orch):
        clean_res = runner.invoke(app, ["ask", "Where is auth?", "--repo", str(tmp_path)])
        debug_res = runner.invoke(
            app,
            ["--debug", "ask", "Where is auth?", "--repo", str(tmp_path)],
        )

    assert clean_res.exit_code == 1
    assert "Traceback" not in clean_res.output
    assert debug_res.exit_code == 1
    assert "Traceback" in debug_res.output

    mock_orch.build.side_effect = GraphError("graph exited with status 1")
    with patch("codegraph_cli.cli.commands.build.CodeGraphOrchestrator", return_value=mock_orch):
        build_err = runner.invoke(app, ["build", str(tmp_path)])

    assert build_err.exit_code == 1
    assert "Traceback" not in build_err.output


def test_orchestrator_offline_raw_skips_api_key_check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for env_key in (
        "LLM_PROVIDER",
        "LLM_API_KEY",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "LLM_BASE_URL",
        "LLM_MODEL",
    ):
        monkeypatch.delenv(env_key, raising=False)
    repo = tmp_path / "my_project"
    repo.mkdir()
    cache_root = tmp_path / "background_cache"
    settings = load_settings(
        env_file=None,
        LLM_API_KEY="",
        LLM_BASE_URL="https://api.openai.com/v1",
        CODEGRAPH_CACHE_DIR=cache_root,
    )
    hidden_dir = settings.repo_cache_dir(repo)
    assert not str(hidden_dir).startswith(str(repo.resolve()))
    assert hidden_dir == settings.repo_cache_dir(repo)

    hidden_dir.mkdir(parents=True)
    (hidden_dir / GRAPH_JSON_NAME).write_text(
        '{"nodes": [{"id": "n1"}], "edges": []}',
        encoding="utf-8",
    )
    (hidden_dir / GRAPH_REPORT_NAME).write_text("# Report\nSummary line.\n", encoding="utf-8")

    mock_runner = MagicMock()
    mock_runner.ensure_available.return_value = "/usr/bin/graph"
    mock_runner.query.return_value = SubgraphResult(
        kind="query",
        query="q",
        raw_output="RAW_GRAPH_OUTPUT",
    )

    orch = CodeGraphOrchestrator(settings=settings, runner=mock_runner)
    raw_resp = orch.ask(repo, "q", raw=True)
    assert raw_resp.subgraph.raw_output == "RAW_GRAPH_OUTPUT"
    assert raw_resp.explanation is None
    assert not (repo / GRAPH_DIR_NAME).exists()
    mock_runner.query.assert_called_once_with(repo, "q", output_dir=hidden_dir)

    with pytest.raises(ConfigError, match="LLM_API_KEY"):
        orch.ask(repo, "q", raw=False)


def test_llm_explainer_and_openai_client_wrap_errors() -> None:
    payload = PromptPayload(system_prompt="sys", user_prompt="usr", estimated_tokens=2)

    mock_client = MagicMock(spec=LLMClient)
    mock_client.generate.return_value = "  ## Answer\nClean Markdown.  "
    service = ExplainerService(mock_client)
    assert service.explain(payload) == "## Answer\nClean Markdown."
    mock_client.generate.assert_called_once_with(payload)

    mock_client.generate.side_effect = RuntimeError("network drop")
    with pytest.raises(LLMError, match="network drop"):
        service.explain(payload)

    sdk = MagicMock()
    sdk.chat.completions.create.return_value = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content="**OK**"))]
    )
    oa_client = OpenAICompatibleClient(api_key="test-key", model="gpt-4o-mini", client=sdk)
    assert oa_client.generate(payload) == "**OK**"

    sdk.chat.completions.create.side_effect = OpenAIError("rate limited")
    with pytest.raises(LLMError, match="rate limited"):
        oa_client.generate(payload)


def test_repo_cache_dir_avoids_same_name_collision(tmp_path: Path) -> None:
    repo_a = tmp_path / "team_a" / "backend"
    repo_b = tmp_path / "team_b" / "backend"
    repo_a.mkdir(parents=True)
    repo_b.mkdir(parents=True)

    settings = load_settings(env_file=None, CODEGRAPH_CACHE_DIR=tmp_path / "cache")
    dir_a = settings.repo_cache_dir(repo_a)
    dir_b = settings.repo_cache_dir(repo_b)

    assert dir_a != dir_b
    assert dir_a.name.startswith("backend-")
    assert dir_b.name.startswith("backend-")
    assert dir_a == settings.repo_cache_dir(repo_a)


def test_clean_command_and_orchestrator_cache_management(tmp_path: Path) -> None:
    repo_a = tmp_path / "team_a" / "backend"
    repo_b = tmp_path / "team_b" / "backend"
    repo_a.mkdir(parents=True)
    repo_b.mkdir(parents=True)
    cache_root = tmp_path / "cache"

    settings = load_settings(env_file=None, CODEGRAPH_CACHE_DIR=cache_root)
    orch = CodeGraphOrchestrator(settings=settings)
    dir_a = orch.cache_path(repo_a)
    dir_b = orch.cache_path(repo_b)
    dir_a.mkdir(parents=True)
    dir_b.mkdir(parents=True)
    (dir_a / GRAPH_JSON_NAME).write_text("{}", encoding="utf-8")
    (dir_b / GRAPH_JSON_NAME).write_text("{}", encoding="utf-8")

    # Deleting repo_a only removes repo_a's hashed directory.
    res_a = orch.clean_cache(repo_a)
    assert res_a == CleanResult(target_dir=dir_a, removed=True, all_repos=False)
    assert not dir_a.exists()
    assert dir_b.exists()

    # Re-running on missing cache reports removed=False without error.
    res_missing = orch.clean_cache(repo_a)
    assert res_missing == CleanResult(target_dir=dir_a, removed=False, all_repos=False)

    # Deleting all removes the root cache directory.
    res_all = orch.clean_cache(repo_b, all_repos=True)
    assert res_all == CleanResult(target_dir=cache_root, removed=True, all_repos=True)
    assert not cache_root.exists()

    mock_orch = MagicMock()
    mock_orch.cache_path.return_value = dir_a
    mock_orch.clean_cache.return_value = CleanResult(target_dir=dir_a, removed=True)

    with patch("codegraph_cli.cli.commands.clean.CodeGraphOrchestrator", return_value=mock_orch):
        path_res = runner.invoke(app, ["clean", "--repo", str(repo_a), "--path"])
        clean_res = runner.invoke(app, ["clean", "--repo", str(repo_a)])
        all_path_res = runner.invoke(app, ["clean", "--all", "--path"])

    assert path_res.exit_code == 0
    assert str(dir_a) in path_res.stdout
    mock_orch.cache_path.assert_any_call(repo_a.resolve())
    mock_orch.cache_path.assert_any_call(None)
    assert all_path_res.exit_code == 0
    assert clean_res.exit_code == 0
    assert "Cache Cleared" in clean_res.stdout

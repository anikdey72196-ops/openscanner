"""Mocked subprocess tests for GraphRunner and artifact parsers."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from codegraph_cli.core.exceptions import GraphError, GraphNotBuiltError
from codegraph_cli.integrations.graph.parser import (
    GRAPH_DIR_NAME,
    GRAPH_JSON_NAME,
    GRAPH_REPORT_NAME,
    ensure_graph_artifacts,
    parse_graph_json,
    parse_graph_report,
)
from codegraph_cli.integrations.graph.runner import GraphRunner


def _completed(stdout: str = "", stderr: str = "", returncode: int = 0):
    return subprocess.CompletedProcess(
        args=["graphify"],
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


def test_ensure_available_missing_binary() -> None:
    runner = GraphRunner(executable="nonexistent-graph-bin")
    with patch("shutil.which", return_value=None):
        with pytest.raises(GraphError, match="GRAPH_BIN"):
            runner.ensure_available()


def test_resolves_sibling_executable_for_isolated_installs(tmp_path: Path) -> None:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_python = fake_bin / "python"
    fake_python.write_text("", encoding="utf-8")
    sibling_name = "graphify.exe" if os.name == "nt" else "graphify"
    fake_graphify = fake_bin / sibling_name
    fake_graphify.write_text("", encoding="utf-8")

    runner = GraphRunner(executable="graphify")
    with (
        patch("shutil.which", return_value=None),
        patch("codegraph_cli.integrations.graph.runner.sys.executable", str(fake_python)),
        patch("subprocess.run", return_value=_completed("ok")) as mock_run,
    ):
        assert Path(runner.ensure_available()) == fake_graphify.resolve()
        runner.query(tmp_path, "auth")

    assert mock_run.call_args.args[0][0] == str(fake_graphify.resolve())


def test_build_full_and_update_commands(tmp_path: Path) -> None:
    runner = GraphRunner(executable="graphify", timeout=45)
    with patch("subprocess.run", return_value=_completed("built ok\n")) as mock_run:
        res_full = runner.build(tmp_path, update=False, no_viz=True)
        res_upd = runner.build(tmp_path, update=True, no_viz=True)

    assert res_full.stdout == "built ok"
    assert res_upd.update is True
    assert res_full.graph_path == tmp_path / GRAPH_DIR_NAME / GRAPH_JSON_NAME
    assert res_full.report_path == tmp_path / GRAPH_DIR_NAME / GRAPH_REPORT_NAME

    first_call = mock_run.call_args_list[0]
    assert first_call.args[0] == ["graphify", ".", "--no-viz"]
    assert first_call.kwargs["cwd"] == str(tmp_path)
    assert first_call.kwargs["shell"] is False
    assert first_call.kwargs["timeout"] == 45

    second_call = mock_run.call_args_list[1]
    assert second_call.args[0] == ["graphify", "update", "."]


def test_full_build_runs_cluster_only_when_report_missing(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    cache_out = tmp_path / "cache" / "repo-abcd"

    def fake_run(cmd: list[str], **kwargs):
        if cmd[1] == ".":
            (cache_out / GRAPH_JSON_NAME).write_text('{"nodes": [], "edges": []}', encoding="utf-8")
            return _completed("extracted")
        assert cmd[1:3] == ["cluster-only", "."]
        (cache_out / GRAPH_REPORT_NAME).write_text("# Report\n", encoding="utf-8")
        return _completed("clustered")

    runner = GraphRunner(executable="graphify")
    with patch("subprocess.run", side_effect=fake_run) as mock_run:
        res = runner.build(repo, update=False, no_viz=True, output_dir=cache_out)

    assert mock_run.call_count == 2
    assert mock_run.call_args_list[0].args[0] == ["graphify", ".", "--no-viz"]
    assert mock_run.call_args_list[1].args[0] == [
        "graphify",
        "cluster-only",
        ".",
        "--graph",
        str(cache_out.resolve() / GRAPH_JSON_NAME),
        "--no-label",
        "--no-viz",
    ]
    assert res.stdout == "extracted\nclustered"
    assert res.report_path.is_file()


def test_external_output_dir_sets_out_env_and_graph_flag(tmp_path: Path) -> None:
    repo = tmp_path / "user_repo"
    repo.mkdir()
    cache_out = tmp_path / "hidden_cache" / "user_repo-1234"

    runner = GraphRunner(executable="graphify")
    with patch("subprocess.run", return_value=_completed("ok")) as mock_run:
        build_res = runner.build(repo, update=True, no_viz=True, output_dir=cache_out)
        (cache_out / "graph.html").write_text("<html/>", encoding="utf-8")
        runner.build(repo, update=True, no_viz=True, output_dir=cache_out)
        runner.query(repo, "auth", output_dir=cache_out)
        runner.path(repo, "A", "B", output_dir=cache_out)

    assert not (repo / GRAPH_DIR_NAME).exists()
    assert build_res.graph_path == cache_out.resolve() / GRAPH_JSON_NAME
    assert build_res.report_path == cache_out.resolve() / GRAPH_REPORT_NAME
    assert not (cache_out / "graph.html").exists()

    build_call = mock_run.call_args_list[0]
    assert build_call.kwargs["env"]["GRAPHIFY_OUT"] == str(cache_out.resolve())
    assert build_call.kwargs["cwd"] == str(repo)

    query_call = mock_run.call_args_list[2]
    assert query_call.args[0] == [
        "graphify",
        "query",
        "auth",
        "--graph",
        str(cache_out.resolve() / GRAPH_JSON_NAME),
    ]
    assert query_call.kwargs["env"]["GRAPHIFY_OUT"] == str(cache_out.resolve())

    path_call = mock_run.call_args_list[3]
    assert path_call.args[0] == [
        "graphify",
        "path",
        "A",
        "B",
        "--graph",
        str(cache_out.resolve() / GRAPH_JSON_NAME),
    ]


def test_query_returns_subgraph_result(tmp_path: Path) -> None:
    runner = GraphRunner()
    with patch("subprocess.run", return_value=_completed("nodeA -> nodeB")) as mock_run:
        result = runner.query(tmp_path, "How does auth work?")

    assert result.kind == "query"
    assert result.query == "How does auth work?"
    assert result.raw_output == "nodeA -> nodeB"
    assert result.command == ["graphify", "query", "How does auth work?"]
    assert mock_run.call_args.kwargs["cwd"] == str(tmp_path)


def test_path_returns_subgraph_result(tmp_path: Path) -> None:
    runner = GraphRunner()
    with patch("subprocess.run", return_value=_completed("A -> B -> C")) as mock_run:
        result = runner.path(tmp_path, "A", "C")

    assert result.kind == "path"
    assert result.source == "A"
    assert result.target == "C"
    assert result.raw_output == "A -> B -> C"
    assert mock_run.call_args.args[0] == ["graphify", "path", "A", "C"]


def test_missing_executable_raises_graph_error(tmp_path: Path) -> None:
    runner = GraphRunner(executable="missing-bin")
    with patch("subprocess.run", side_effect=FileNotFoundError):
        with pytest.raises(GraphError, match="GRAPH_BIN"):
            runner.build(tmp_path)


def test_timeout_raises_graph_error(tmp_path: Path) -> None:
    runner = GraphRunner(timeout=3)
    with patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="graphify", timeout=3)):
        with pytest.raises(GraphError, match="timed out"):
            runner.query(tmp_path, "slow")


def test_nonzero_exit_raises_graph_error(tmp_path: Path) -> None:
    runner = GraphRunner()
    with patch("subprocess.run", return_value=_completed(stderr="boom", returncode=2)):
        with pytest.raises(GraphError, match="boom"):
            runner.path(tmp_path, "A", "B")


def test_ensure_graph_artifacts_raises_when_missing(tmp_path: Path) -> None:
    with pytest.raises(GraphNotBuiltError, match="openscanner build"):
        ensure_graph_artifacts(tmp_path)

    out_dir = tmp_path / GRAPH_DIR_NAME
    out_dir.mkdir()
    g_path = out_dir / GRAPH_JSON_NAME
    r_path = out_dir / GRAPH_REPORT_NAME
    g_path.write_text("{}", encoding="utf-8")
    r_path.write_text("# Report", encoding="utf-8")

    assert ensure_graph_artifacts(tmp_path) == (g_path, r_path)


def test_parse_graph_json_supports_links_and_edges(tmp_path: Path) -> None:
    graph_file = tmp_path / GRAPH_JSON_NAME
    graph_file.write_text(
        json.dumps(
            {
                "directed": True,
                "nodes": [
                    {"id": "n1", "name": "main", "source_file": "main.py", "community": 0},
                    {"id": "n2", "label": "helper", "kind": "function"},
                ],
                "links": [
                    {"source": "n1", "target": "n2", "relation": "calls", "weight": 1.0},
                ],
            }
        ),
        encoding="utf-8",
    )

    graph = parse_graph_json(graph_file)
    assert graph.node_count == 2
    assert graph.edge_count == 1
    assert graph.nodes[0].label == "main"
    assert graph.nodes[0].file == "main.py"
    assert graph.edges[0].relation == "calls"


def test_parse_graph_report_and_invalid_json(tmp_path: Path) -> None:
    report_file = tmp_path / GRAPH_REPORT_NAME
    report_file.write_text("# Report\nLine 1\nLine 2\n", encoding="utf-8")

    report = parse_graph_report(report_file, max_summary_lines=2)
    assert report.summary == "# Report\nLine 1"
    assert report.stats["line_count"] == 3

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(GraphError, match="Failed to parse"):
        parse_graph_json(bad_json)

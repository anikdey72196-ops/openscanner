"""Tests for the dual-clock OpenScanner chronicle engine, orchestrator, and CLI."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from codegraph_cli.core.config import load_settings
from codegraph_cli.core.exceptions import GraphError
from codegraph_cli.core.orchestrator import CodeGraphOrchestrator
from codegraph_cli.integrations.graph import chronicle
from codegraph_cli.integrations.graph.models import BuildResult, GraphData, Node
from codegraph_cli.integrations.graph.parser import (
    CHRONICLE_JSON_NAME,
    GRAPH_JSON_NAME,
    GRAPH_REPORT_NAME,
)
from codegraph_cli.main import app

runner = CliRunner()


def _init_git_repo(repo: Path) -> tuple[str, str]:
    """Create a tiny git repo with two commits and return ``(sha1, sha2)``."""
    repo.mkdir(parents=True, exist_ok=True)
    id_args = ["-c", "user.name=Test", "-c", "user.email=test@example.com"]
    subprocess.run(["git", "-C", str(repo), "init"], check=True, capture_output=True)
    target = repo / "app.py"
    target.write_text("def alpha():\n    return 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "app.py"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), *id_args, "commit", "-m", "v1"],
        check=True,
        capture_output=True,
    )
    sha1 = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    target.write_text("def alpha():\n    return 2\n\ndef beta():\n    return alpha()\n", "utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "app.py"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), *id_args, "commit", "-m", "v2"],
        check=True,
        capture_output=True,
    )
    sha2 = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    return sha1, sha2


def _graph(nodes: list[dict], links: list[dict] | None = None) -> dict:
    return {"nodes": nodes, "links": links or [], "directed": True}


def test_record_lifecycle_evolve_correct_retire_restore() -> None:
    log = chronicle.empty_chronicle()

    g1 = _graph(
        [
            {"id": "a", "label": "Alpha", "confidence": "EXTRACTED", "source_location": "L1"},
            {"id": "b", "label": "Beta", "confidence": "EXTRACTED"},
        ],
        [{"source": "a", "target": "b", "relation": "calls", "confidence": "EXTRACTED"}],
    )
    r1 = chronicle.record(log, g1, event_time="2026-01-01T00:00:00+00:00", recorded_time="T1")
    assert r1.created == 3

    # Pure source_location shift is ignored -> unchanged.
    g1_shift = _graph(
        [
            {"id": "a", "label": "Alpha", "confidence": "EXTRACTED", "source_location": "L9"},
            {"id": "b", "label": "Beta", "confidence": "EXTRACTED"},
        ],
        [{"source": "a", "target": "b", "relation": "calls", "confidence": "EXTRACTED"}],
    )
    r_shift = chronicle.record(
        log, g1_shift, event_time="2026-01-01T00:00:00+00:00", recorded_time="T2"
    )
    assert r_shift.unchanged == 3

    # Same event_time with changed label -> record-axis correction.
    g1_fix = _graph(
        [
            {"id": "a", "label": "AlphaFixed", "confidence": "EXTRACTED"},
            {"id": "b", "label": "Beta", "confidence": "EXTRACTED"},
        ],
        [{"source": "a", "target": "b", "relation": "calls", "confidence": "EXTRACTED"}],
    )
    r_corr = chronicle.record(
        log, g1_fix, event_time="2026-01-01T00:00:00+00:00", recorded_time="T3"
    )
    assert r_corr.corrected == 1

    # Later event_time drops `b` and updates `a` -> evolve + retire.
    g2 = _graph([{"id": "a", "label": "AlphaV2", "confidence": "EXTRACTED"}])
    r_ev = chronicle.record(log, g2, event_time="2026-02-01T00:00:00+00:00", recorded_time="T4")
    assert r_ev.evolved == 1
    assert r_ev.retired == 2

    # Partial snapshot must NOT retire `a`.
    r_partial = chronicle.record(
        log,
        _graph([{"id": "c", "label": "Gamma", "confidence": "INFERRED"}]),
        event_time="2026-02-02T00:00:00+00:00",
        recorded_time="T5",
        full_scope=False,
    )
    assert r_partial.created == 1
    assert r_partial.retired == 0

    # `b` reappears later with a fresh interval.
    r_restore = chronicle.record(
        log,
        _graph([{"id": "b", "label": "BetaBack", "confidence": "EXTRACTED"}]),
        event_time="2026-03-01T00:00:00+00:00",
        recorded_time="T6",
        full_scope=False,
    )
    assert r_restore.restored == 1

    # Orthogonal dual-clock queries:
    jan_t1 = chronicle.snapshot(log, event_at="2026-01-15T00:00:00+00:00", recorded_at="T1")
    jan_t4 = chronicle.snapshot(log, event_at="2026-01-15T00:00:00+00:00", recorded_at="T4")
    feb_t4 = chronicle.snapshot(log, event_at="2026-02-15T00:00:00+00:00", recorded_at="T4")
    assert {n["id"]: n["label"] for n in jan_t1["nodes"]}["a"] == "Alpha"
    assert {n["id"]: n["label"] for n in jan_t4["nodes"]}["a"] == "AlphaFixed"
    assert {n["id"] for n in feb_t4["nodes"]} == {"a"}


def test_merge_strategies() -> None:
    log = chronicle.empty_chronicle()
    chronicle.record(
        log,
        _graph([{"id": "x", "label": "AstName", "confidence": "EXTRACTED", "weight": 1.0}]),
        event_time="2026-01-01T00:00:00+00:00",
        recorded_time="T1",
    )

    rep_trust = chronicle.record(
        log,
        _graph([{"id": "x", "label": "Guess", "confidence": "INFERRED", "weight": 10.0}]),
        event_time="2026-01-02T00:00:00+00:00",
        recorded_time="T2",
        strategy=chronicle.MergeStrategy.TRUST,
    )
    assert rep_trust.retained == 1

    rep_event = chronicle.record(
        log,
        _graph([{"id": "x", "label": "Older", "confidence": "EXTRACTED"}]),
        event_time="2025-12-01T00:00:00+00:00",
        recorded_time="T3",
        strategy=chronicle.MergeStrategy.LATEST_EVENT,
    )
    assert rep_event.retained == 1

    rep_write = chronicle.record(
        log,
        _graph([{"id": "x", "label": "Override", "confidence": "INFERRED"}]),
        event_time="2026-01-02T00:00:00+00:00",
        recorded_time="T4",
        strategy=chronicle.MergeStrategy.LATEST_WRITE,
    )
    assert rep_write.evolved == 1

    with pytest.raises(GraphError, match="Unknown merge strategy"):
        chronicle.record(log, _graph([]), strategy="bogus")


def test_revision_sqlite_parity_and_related(tmp_path: Path) -> None:
    log = chronicle.empty_chronicle()
    sha1 = "aaaa1111bbbb2222cccc3333dddd4444eeee5555"
    sha2 = "bbbb2222cccc3333dddd4444eeee5555ffff6666"

    same_time = "2026-05-01T12:00:00+00:00"
    chronicle.record(
        log,
        _graph(
            [{"id": "n1", "label": "One"}, {"id": "n2", "label": "Two"}],
            [{"source": "n1", "target": "n2", "relation": "calls"}],
        ),
        event_time=same_time,
        recorded_time="2026-05-01T12:00:01+00:00",
        commit=sha1,
    )
    chronicle.record(
        log,
        _graph(
            [{"id": "n1", "label": "OneV2"}, {"id": "n3", "label": "Three"}],
            [{"source": "n1", "target": "n3", "relation": "calls"}],
        ),
        event_time=same_time,
        recorded_time="2026-05-01T12:00:02+00:00",
        commit=sha2,
    )

    r1_json = chronicle.at_revision(log, "aaaa11")
    r2_json = chronicle.at_revision(log, "bbbb22")
    assert {n["id"] for n in r1_json["nodes"]} == {"n1", "n2"}
    assert {n["id"]: n["label"] for n in r2_json["nodes"]} == {"n1": "OneV2", "n3": "Three"}

    db_path = tmp_path / "chronicle.db"
    packed = chronicle.pack_sqlite(log, db_path)
    assert packed["revisions"] == 2
    assert packed["entries"] > 0

    assert chronicle.at_revision_sqlite(db_path, sha1) == r1_json
    assert chronicle.at_revision_sqlite(db_path, sha2) == r2_json

    ev_t = "2026-05-01T12:00:00+00:00"
    rec_t = "2026-05-01T12:00:03+00:00"
    assert chronicle.snapshot_sqlite(db_path, event_at=ev_t, recorded_at=rec_t) == (
        chronicle.snapshot(log, event_at=ev_t, recorded_at=rec_t)
    )
    assert chronicle.related_sqlite(db_path, "n1", sha=sha1) == chronicle.related(
        log, "n1", sha=sha1
    )

    with pytest.raises(KeyError):
        chronicle.at_revision(log, "deadbeef")


def test_proof_worktree_and_git_blob(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    sha1, sha2 = _init_git_repo(repo)
    log = chronicle.empty_chronicle()

    chronicle.record(
        log,
        _graph(
            [
                {
                    "id": "alpha",
                    "label": "alpha",
                    "source_file": "app.py",
                    "source_location": "L1-L2",
                }
            ]
        ),
        event_time=chronicle.git_commit_time(repo),
        commit=sha1,
    )
    chronicle.record(
        log,
        _graph(
            [
                {
                    "id": "alpha",
                    "label": "alpha",
                    "source_file": "app.py",
                    "source_location": "L1-L2",
                },
                {
                    "id": "beta",
                    "label": "beta",
                    "source_file": "app.py",
                    "source_location": "L4-L5",
                },
            ]
        ),
        event_time=chronicle.git_commit_time(repo),
        commit=sha2,
    )

    p1 = chronicle.proof(log, "alpha", repo_root=repo, sha=sha1)
    assert p1[0]["lines"][1]["text"] == "    return 1"
    p2 = chronicle.proof(log, "alpha", repo_root=repo)
    assert p2[0]["lines"][1]["text"] == "    return 2"

    missing = chronicle.proof(log, "beta", repo_root=repo, sha=sha1)
    assert missing[0]["lines"] is None
    assert missing[0]["reason"] == "not present in this view"


def test_orchestrator_build_track_and_cli_commands(tmp_path: Path) -> None:
    repo = tmp_path / "project"
    repo.mkdir()
    cache_root = tmp_path / "cache"
    settings = load_settings(env_file=None, CODEGRAPH_CACHE_DIR=cache_root)
    cache_dir = settings.repo_cache_dir(repo)
    cache_dir.mkdir(parents=True)

    graph_path = cache_dir / GRAPH_JSON_NAME
    report_path = cache_dir / GRAPH_REPORT_NAME
    graph_path.write_text(
        json.dumps(_graph([{"id": "f1", "label": "main", "confidence": "EXTRACTED"}])),
        encoding="utf-8",
    )
    report_path.write_text("# Report\n", encoding="utf-8")

    mock_runner = MagicMock()
    mock_runner.ensure_available.return_value = "graphify"
    mock_runner.build.return_value = BuildResult(
        repo_path=repo,
        graph_path=graph_path,
        report_path=report_path,
        graph=GraphData(nodes=[Node(id="f1", label="main")]),
    )

    orch = CodeGraphOrchestrator(settings=settings, runner=mock_runner)
    res = orch.build(repo, track=True)
    assert res.chronicle_path == cache_dir / CHRONICLE_JSON_NAME
    assert res.chronicle_path.is_file()
    assert res.chronicle_report is not None
    assert res.chronicle_report["created"] == 1

    with patch("codegraph_cli.cli.commands.chronicle.CodeGraphOrchestrator", return_value=orch):
        sum_res = runner.invoke(app, ["chronicle", "summary", "--repo", str(repo), "--json"])
        tr_res = runner.invoke(app, ["chronicle", "trace", "main", "--repo", str(repo), "--json"])
        db_out = tmp_path / "out.db"
        pack_res = runner.invoke(
            app,
            ["chronicle", "pack", str(db_out), "--repo", str(repo), "--json"],
        )
        snap_res = runner.invoke(
            app,
            ["chronicle", "snapshot", "--repo", str(repo), "--db", str(db_out)],
        )

    assert sum_res.exit_code == 0
    assert json.loads(sum_res.stdout)["entity_active"] == 1
    assert tr_res.exit_code == 0
    assert json.loads(tr_res.stdout)[0]["item"] == "f1"
    assert pack_res.exit_code == 0
    assert db_out.is_file()
    assert snap_res.exit_code == 0
    assert json.loads(snap_res.stdout)["nodes"][0]["id"] == "f1"

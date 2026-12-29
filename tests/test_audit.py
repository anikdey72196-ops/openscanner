"""Tests for the 9-stage ``openscanner audit`` Security & Bug-Audit Pipeline."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from codegraph_cli.context.builder import ContextBuilder
from codegraph_cli.context.prompts import PromptPayload
from codegraph_cli.context.pruner import prune_sections_with_meta
from codegraph_cli.core.audit_orchestrator import AuditOrchestrator
from codegraph_cli.core.config import load_settings
from codegraph_cli.core.exceptions import AuditError, LLMError
from codegraph_cli.core.patcher import apply_file_patch, parse_unified_diff, resolve_repo_file
from codegraph_cli.integrations.graph.analysis import (
    classify_project,
    compute_blast_radius,
    compute_in_degrees,
    extract_edge_confidence,
    generate_scoped_checklist,
    identify_entry_points,
    slice_subgraph,
)
from codegraph_cli.integrations.graph.models import BuildResult, Edge, GraphData, Node
from codegraph_cli.integrations.graph.parser import GRAPH_JSON_NAME, GRAPH_REPORT_NAME
from codegraph_cli.llm.auditor import AuditLLMService
from codegraph_cli.llm.base import LLMClient
from codegraph_cli.main import app
from codegraph_cli.models.audit import (
    AuditFinding,
    AuditReport,
    AuditTarget,
    ConfidenceLevel,
    ProjectProfile,
    Severity,
)

runner = CliRunner()


def _sample_web_graph() -> GraphData:
    nodes = [
        Node(id="routes_login", label="login", kind="function", file="routes/auth.py"),
        Node(id="auth_verify", label="verify_password", kind="function", file="services/auth.py"),
        Node(id="db_get_user", label="get_user", kind="function", file="db/users.py"),
        Node(id="routes_profile", label="profile", kind="function", file="routes/users.py"),
        Node(id="test_login", label="test_login", kind="function", file="tests/test_auth.py"),
    ]
    edges = [
        Edge(
            source="routes_login",
            target="auth_verify",
            relation="calls",
            metadata={"confidence": "EXTRACTED"},
        ),
        Edge(
            source="auth_verify",
            target="db_get_user",
            relation="calls",
            metadata={"confidence": "INFERRED"},
        ),
        Edge(
            source="routes_profile",
            target="db_get_user",
            relation="calls",
            metadata={"confidence": "AMBIGUOUS"},
        ),
    ]
    return GraphData(nodes=nodes, edges=edges)


def test_audit_models_round_trip() -> None:
    profile = ProjectProfile(
        project_type="web_app",
        languages=["Python"],
        frameworks=["Flask"],
        manifest_files=["pyproject.toml"],
        entry_points=["routes/auth.py:login"],
    )
    finding = AuditFinding(
        id="SEC-001",
        track="security",
        category="SQL Injection",
        severity=Severity.HIGH,
        confidence=ConfidenceLevel.NEEDS_RUNTIME_CHECK,
        blast_radius=3,
        call_chain=["routes/auth.py:login", "db/users.py:get_user"],
        verified_graph_facts=["routes/auth.py:login --calls [EXTRACTED]--> db/users.py:get_user"],
        interpretation="User input reaches SQL query helper.",
        gaps_and_uncertainties=["Runtime DB driver parameterization not checked."],
        recommended_fix="Use parameterized queries.",
    )
    report = AuditReport(project_profile=profile, findings=[finding], warnings=["sample warning"])
    parsed = AuditReport.model_validate_json(report.model_dump_json())
    assert parsed.project_profile.project_type == "web_app"
    assert parsed.findings[0].confidence == ConfidenceLevel.NEEDS_RUNTIME_CHECK
    assert "Static graph analysis only" in parsed.static_only_disclaimer


def test_edge_confidence_blast_radius_and_entry_points() -> None:
    graph = _sample_web_graph()
    assert extract_edge_confidence(graph.edges[0]) == "EXTRACTED"
    assert extract_edge_confidence(graph.edges[1]) == "INFERRED"
    assert extract_edge_confidence(graph.edges[2]) == "AMBIGUOUS"
    assert extract_edge_confidence(Edge(source="a", target="b")) == "AMBIGUOUS"

    in_deg = compute_in_degrees(graph)
    blast = compute_blast_radius(graph)
    assert in_deg["db_get_user"] == 2
    assert blast["db_get_user"] == 3  # routes_login -> auth_verify -> db_get_user + routes_profile
    assert blast["routes_login"] == 0

    entries = identify_entry_points(graph, project_type="web_app")
    entry_ids = [n.id for n in entries]
    assert "test_login" not in entry_ids
    assert entry_ids[0] == "routes_login"


def test_subgraph_slicing_preserves_tags_and_truncates() -> None:
    graph = _sample_web_graph()
    full_slice = slice_subgraph(graph, "routes_login", max_depth=3, max_nodes=10)
    assert not full_slice.truncated
    assert full_slice.inferred_edge_count == 1
    assert full_slice.call_chain == [
        "routes/auth.py:login",
        "services/auth.py:verify_password",
        "db/users.py:get_user",
    ]
    assert "[EXTRACTED]" in full_slice.render_text()
    assert "[INFERRED]" in full_slice.render_text()

    trunc_slice = slice_subgraph(graph, "routes_login", max_depth=3, max_nodes=2)
    assert trunc_slice.truncated is True
    assert any("truncated" in w.lower() for w in trunc_slice.extra_warnings)


def test_project_classification_and_scoped_checklists(tmp_path: Path) -> None:
    # FastAPI + Typer -> hybrid or api/cli depending on counts
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["fastapi", "uvicorn"]\n',
        encoding="utf-8",
    )
    api_profile = classify_project(tmp_path, _sample_web_graph())
    assert api_profile.project_type in {"api", "hybrid"}
    assert "FastAPI" in api_profile.frameworks
    assert "Python" in api_profile.languages
    sec, bugs = generate_scoped_checklist(api_profile, track="all")
    assert "IDOR" in sec
    assert "Auth & Login Edge Cases" in bugs

    ml_dir = tmp_path / "ml_repo"
    ml_dir.mkdir()
    (ml_dir / "requirements.txt").write_text("torch>=2.0\ntransformers\n", encoding="utf-8")
    ml_profile = classify_project(ml_dir, GraphData(nodes=[], edges=[]))
    assert ml_profile.project_type == "ml_ai"
    ml_sec, ml_bugs = generate_scoped_checklist(ml_profile, track="security")
    assert "Unsafe Deserialization" in ml_sec
    assert "Prompt Injection" in ml_sec
    assert ml_bugs == []


def test_context_optimizer_flags_truncation_explicitly() -> None:
    long_body = "\n".join(f"NODE n{i} [src=mod/file_{i}.py loc=L{i}]" for i in range(80))
    pruned, was_truncated = prune_sections_with_meta([("Slice", long_body)], max_tokens=60)
    assert was_truncated is True
    assert "truncated" in pruned

    profile = ProjectProfile(
        project_type="cli",
        languages=["Python"],
        frameworks=["Typer"],
        manifest_files=["pyproject.toml"],
        entry_points=["cli.py:main"],
    )
    target = AuditTarget(
        category="Command Injection",
        track="security",
        entry_point="cli.py:main",
        subgraph_nodes=["n1", "n2"],
        blast_radius=1,
        truncated=False,
    )
    builder = ContextBuilder(max_tokens=450)
    payload = builder.build_audit_payload(profile, target, long_body)
    assert payload.truncated is True
    assert "TRUNCATED" in payload.user_prompt


def test_audit_llm_service_validates_and_downgrades_confidence() -> None:
    mock_client = MagicMock(spec=LLMClient)
    mock_client.generate.return_value = """```json
    {
      "findings": [
        {
          "severity": "HIGH",
          "confidence": "VERIFIED_STATIC",
          "call_chain": ["routes/auth.py:login", "db/users.py:get_user"],
          "verified_graph_facts": [
            "routes/auth.py:login --calls [EXTRACTED]--> db/users.py:get_user"
          ],
          "interpretation": "Possible unvalidated query parameter.",
          "gaps_and_uncertainties": [],
          "recommended_fix": "Use parameterized SQL."
        }
      ]
    }
    ```"""
    svc = AuditLLMService(mock_client)
    target = AuditTarget(
        category="SQL Injection",
        track="security",
        entry_point="routes/auth.py:login",
        subgraph_nodes=["routes_login", "db_get_user"],
        blast_radius=3,
        truncated=False,
    )
    payload = PromptPayload(
        system_prompt="s",
        user_prompt="u",
        estimated_tokens=10,
        truncated=False,
    )
    findings = svc.audit_slice(payload, target, has_ambiguous_edges=True)
    assert len(findings) == 1
    assert findings[0].id == "SEC-001"
    assert findings[0].confidence == ConfidenceLevel.UNVERIFIED_GAP
    assert any("AMBIGUOUS" in g for g in findings[0].gaps_and_uncertainties)

    mock_client.generate.return_value = "not valid diff text"
    with pytest.raises(LLMError, match="unified diff"):
        svc.generate_patch_diff(payload)


def test_patcher_applies_safely_and_blocks_traversal(tmp_path: Path) -> None:
    src_file = tmp_path / "app.py"
    src_file.write_text("def run(x):\n    return eval(x)\n", encoding="utf-8")

    diff = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def run(x):\n"
        "-    return eval(x)\n"
        "+    return x\n"
    )
    patches = parse_unified_diff(diff)
    assert len(patches) == 1
    written = apply_file_patch(tmp_path, patches[0])
    assert written == src_file.resolve()
    assert src_file.read_text(encoding="utf-8") == "def run(x):\n    return x\n"

    # Block path traversal outside repo root
    with pytest.raises(AuditError, match="outside repository"):
        resolve_repo_file(tmp_path, "../escape.py")

    # Reject stale hunk without corrupting file
    with pytest.raises(AuditError, match="does not match"):
        apply_file_patch(tmp_path, patches[0])


def test_orchestrator_9_stage_flow_with_fix_and_refresh(tmp_path: Path) -> None:
    repo = tmp_path / "sample_web"
    (repo / "routes").mkdir(parents=True)
    (repo / "db").mkdir(parents=True)
    (repo / "pyproject.toml").write_text('[project]\ndependencies = ["flask"]\n', encoding="utf-8")
    (repo / "routes" / "auth.py").write_text(
        "def login(user):\n    return get_user(user)\n", encoding="utf-8"
    )
    (repo / "db" / "users.py").write_text(
        'def get_user(user):\n    return f"SELECT * FROM users WHERE name={user}"\n',
        encoding="utf-8",
    )

    cache_root = tmp_path / "cache"
    settings = load_settings(env_file=None, CODEGRAPH_CACHE_DIR=cache_root)
    graph = _sample_web_graph()

    mock_graph_orch = MagicMock()
    mock_graph_orch.cache_path.return_value = settings.repo_cache_dir(repo)
    hidden = settings.repo_cache_dir(repo)
    hidden.mkdir(parents=True)
    (hidden / GRAPH_JSON_NAME).write_text(
        json.dumps(
            {
                "nodes": [n.model_dump() for n in graph.nodes],
                "edges": [e.model_dump() for e in graph.edges],
            }
        ),
        encoding="utf-8",
    )
    (hidden / GRAPH_REPORT_NAME).write_text("# Report\n", encoding="utf-8")
    mock_graph_orch.build.return_value = BuildResult(
        repo_path=repo,
        update=True,
        no_viz=True,
        graph_path=hidden / GRAPH_JSON_NAME,
        report_path=hidden / GRAPH_REPORT_NAME,
        graph=graph,
    )

    mock_auditor = MagicMock(spec=AuditLLMService)
    sec_finding = AuditFinding(
        id="SEC-001",
        track="security",
        category="SQL Injection",
        severity=Severity.CRITICAL,
        confidence=ConfidenceLevel.VERIFIED_STATIC,
        blast_radius=3,
        call_chain=["routes/auth.py:login", "db/users.py:get_user"],
        verified_graph_facts=["routes/auth.py:login --calls [EXTRACTED]--> auth_verify"],
        interpretation="String interpolation in SQL query.",
        gaps_and_uncertainties=[],
        recommended_fix="Use parameterized query.",
    )
    bug_finding = AuditFinding(
        id="BUG-001",
        track="logic_bug",
        category="Unhandled None & Empty States",
        severity=Severity.MEDIUM,
        confidence=ConfidenceLevel.NEEDS_RUNTIME_CHECK,
        blast_radius=3,
        call_chain=["routes/auth.py:login"],
        verified_graph_facts=["routes/auth.py:login exists"],
        interpretation="Missing empty-user check.",
        gaps_and_uncertainties=["Runtime input validation unknown."],
        recommended_fix="Guard against None/empty user.",
    )

    def fake_audit_slice(payload, target, **kwargs):
        if target.entry_point != "routes/auth.py:login":
            return []
        if target.track == "security" and target.category == "SQL Injection":
            return [sec_finding.model_copy()]
        if target.track == "logic_bug" and target.category == "Unhandled None & Empty States":
            return [bug_finding.model_copy()]
        return []

    mock_auditor.audit_slice.side_effect = fake_audit_slice
    mock_auditor.generate_patch_diff.return_value = (
        "--- a/db/users.py\n"
        "+++ b/db/users.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def get_user(user):\n"
        '-    return f"SELECT * FROM users WHERE name={user}"\n'
        '+    return ("SELECT * FROM users WHERE name=?", (user,))\n'
    )

    orch = AuditOrchestrator(
        settings=settings,
        graph_orchestrator=mock_graph_orch,
        auditor=mock_auditor,
        max_slices_per_track=6,
    )

    # First verify Stage 4 abort triggers zero LLM calls.
    abort_res = orch.run(repo, track="all", confirm_scan=lambda plan: (False, "all"))
    assert abort_res.aborted is True
    assert mock_auditor.audit_slice.call_count == 0

    # Now approve scan, approve patch per file, verify Stage 7 incremental graph refresh runs.
    result = orch.run(
        repo,
        track="all",
        confirm_scan=lambda plan: (True, "all"),
        select_fixes=lambda findings: [findings[0].id],
        approve_file_patch=lambda finding, fp: fp.path == "db/users.py",
    )
    assert not result.aborted
    assert result.graph_refreshed is True
    assert result.modified_files == [(repo / "db" / "users.py").resolve()]
    mock_graph_orch.build.assert_called_once_with(repo, update=True, no_viz=True)
    assert "parameterized" in (repo / "db" / "users.py").read_text(encoding="utf-8") or "?" in (
        repo / "db" / "users.py"
    ).read_text(encoding="utf-8")
    assert [f.id for f in result.report.findings] == ["SEC-001", "BUG-001"]


def test_audit_cli_raw_json_md_and_no_engine_leak(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["typer"]\n',
        encoding="utf-8",
    )
    graph = _sample_web_graph()
    mock_orch = MagicMock()
    real_orch = AuditOrchestrator(
        settings=load_settings(env_file=None, CODEGRAPH_CACHE_DIR=tmp_path / "cache")
    )
    plan, _, _ = real_orch.build_plan(tmp_path, graph, track="all")
    mock_orch.raw_dump.return_value = plan

    with patch("codegraph_cli.cli.commands.audit.AuditOrchestrator", return_value=mock_orch):
        help_res = runner.invoke(app, ["audit", "--help"])
        term_res = runner.invoke(app, ["audit", "--path", str(tmp_path), "--raw"])
        json_res = runner.invoke(
            app, ["audit", "--path", str(tmp_path), "--raw", "--output", "json"]
        )
        md_res = runner.invoke(app, ["audit", "--path", str(tmp_path), "--raw", "--output", "md"])

    assert help_res.exit_code == 0
    for flag in ("--path", "--track", "--yes", "--raw", "--output"):
        assert flag in help_res.stdout
    assert term_res.exit_code == 0
    assert "Entry Points & Blast Radius" in term_res.stdout
    assert json_res.exit_code == 0
    parsed = json.loads(json_res.stdout)
    assert parsed["project_profile"]["project_type"] in {"cli", "hybrid"}
    assert md_res.exit_code == 0
    assert "# OpenScanner Audit Plan" in md_res.stdout

    # Ensure internal graph engine names are never exposed in user-facing output.
    for output_text in (help_res.stdout, term_res.stdout, json_res.stdout, md_res.stdout):
        assert "graphify" not in output_text.lower()

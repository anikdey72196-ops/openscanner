"""Tests for the 9-stage ``openscanner audit`` Security & Bug-Audit Pipeline."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from codegraph_cli.context.builder import ContextBuilder
from codegraph_cli.context.prompts import (
    AUDIT_SYSTEM_PROMPT,
    PATCH_SYSTEM_PROMPT,
    SYSTEM_PROMPT,
    PromptPayload,
    build_audit_user_prompt,
    build_patch_user_prompt,
)
from codegraph_cli.context.pruner import prune_sections_with_meta
from codegraph_cli.cli.ui import format_audit_report_markdown
from codegraph_cli.core.audit_orchestrator import AuditOrchestrator
from codegraph_cli.core.config import load_settings
from codegraph_cli.core.exceptions import AuditError, GraphError, LLMError
from codegraph_cli.core.patcher import apply_file_patch, parse_unified_diff, resolve_repo_file
from codegraph_cli.integrations.graph import (
    detect_entry_points,
    slice_entry_subgraph,
)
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
from codegraph_cli.integrations.graph.runner import GraphRunner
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
    assert any("INFERRED" in w for w in full_slice.extra_warnings)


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

    inferred_findings = svc.audit_slice(
        payload,
        target,
        has_ambiguous_edges=False,
        has_inferred_edges=True,
    )
    assert len(inferred_findings) == 1
    assert inferred_findings[0].confidence == ConfidenceLevel.NEEDS_RUNTIME_CHECK
    assert any("INFERRED" in g for g in inferred_findings[0].gaps_and_uncertainties)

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
    mock_graph_orch.refresh_files.return_value = mock_graph_orch.build.return_value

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
    mock_graph_orch.refresh_files.assert_called_once_with(
        repo,
        [(repo / "db" / "users.py").resolve()],
        no_viz=True,
    )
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
    for flag in ("--path", "--track", "--yes", "--raw", "--output", "--max-targets", "--deep"):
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


def test_prompts_and_reports_enforce_static_boundary_and_skip_linter_noise() -> None:
    assert "Verified Graph Facts" in SYSTEM_PROMPT
    assert "Interpretation" in SYSTEM_PROMPT
    assert "Gaps & Uncertainties" in SYSTEM_PROMPT
    assert "Verified Graph Facts" in PATCH_SYSTEM_PROMPT
    assert "Gaps & Uncertainties" in PATCH_SYSTEM_PROMPT

    audit_lower = AUDIT_SYSTEM_PROMPT.lower()
    assert "formatting" in audit_lower
    assert "unused imports" in audit_lower
    assert "naming style" in audit_lower
    assert "syntax issues" in audit_lower
    assert "cross-file security chains" in audit_lower
    assert "cross-file logic/edge-case bugs" in audit_lower
    assert "inferred" in audit_lower
    assert "decorators/middleware" in audit_lower
    assert "rate-limiters/wafs" in audit_lower

    finding = AuditFinding(
        id="SEC-001",
        track="security",
        category="IDOR",
        severity=Severity.HIGH,
        confidence=ConfidenceLevel.VERIFIED_STATIC,
        blast_radius=2,
        call_chain=["routes/users.py:profile"],
        verified_graph_facts=["routes/users.py:profile L10"],
        interpretation="Missing ownership check.",
        gaps_and_uncertainties=[],
        recommended_fix="Verify caller owns resource.",
    )
    patch_prompt = build_patch_user_prompt(finding, "def profile(): pass")
    assert "Verified Graph Facts:" in patch_prompt
    assert "Gaps & Uncertainties:" in patch_prompt
    assert "(none reported)" in patch_prompt

    report = AuditReport(
        project_profile=ProjectProfile(
            project_type="api",
            languages=["Python"],
            frameworks=["FastAPI"],
            manifest_files=["pyproject.toml"],
            entry_points=["routes/users.py:profile"],
        ),
        findings=[finding],
    )
    md = format_audit_report_markdown(report)
    assert "**Gaps & Uncertainties**" in md
    assert "- (none reported)" in md


def test_max_targets_caps_total_slices_across_tracks(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["fastapi"]\n',
        encoding="utf-8",
    )
    orch = AuditOrchestrator(
        settings=load_settings(env_file=None, CODEGRAPH_CACHE_DIR=tmp_path / "cache"),
        max_slices_per_track=10,
        max_targets=3,
    )
    plan, sec_planned, bug_planned = orch.build_plan(tmp_path, _sample_web_graph(), track="all")
    assert len(sec_planned) + len(bug_planned) == 3
    assert len(plan.targets) == 3
    assert any("capped at 3" in w for w in plan.warnings)


def test_graph_adapter_aliases_and_refresh_files_validation(tmp_path: Path) -> None:
    assert detect_entry_points is identify_entry_points
    assert slice_entry_subgraph is slice_subgraph

    runner_adapter = GraphRunner()
    with pytest.raises(GraphError, match="outside repository root"):
        runner_adapter.refresh_files(tmp_path, [Path("../escape.py")])
    with pytest.raises(GraphError, match="at least one"):
        runner_adapter.refresh_files(tmp_path, [])

    target = tmp_path / "app.py"
    target.write_text("x = 1\n", encoding="utf-8")
    expected_result = BuildResult(
        repo_path=tmp_path.resolve(),
        update=True,
        no_viz=True,
        graph_path=tmp_path / GRAPH_JSON_NAME,
        report_path=tmp_path / GRAPH_REPORT_NAME,
    )
    with patch.object(runner_adapter, "build", return_value=expected_result) as mock_build:
        out = runner_adapter.refresh_files(tmp_path, [target])
    assert out is expected_result
    mock_build.assert_called_once_with(
        tmp_path.resolve(), update=True, no_viz=True, output_dir=None
    )


def test_confidence_downgrade_on_truncated_target_and_call_chain_edges() -> None:
    mock_client = MagicMock(spec=LLMClient)
    mock_client.generate.return_value = json.dumps(
        {
            "findings": [
                {
                    "severity": "HIGH",
                    "confidence": "VERIFIED_STATIC",
                    "call_chain": ["routes/auth.py:login", "db/users.py:get_user"],
                    "verified_graph_facts": ["routes/auth.py:login calls db/users.py:get_user"],
                    "interpretation": "Potential SQL injection path.",
                    "gaps_and_uncertainties": [],
                    "recommended_fix": "Use parameterized queries.",
                }
            ]
        }
    )
    svc = AuditLLMService(mock_client)
    payload = PromptPayload(
        system_prompt="s",
        user_prompt="u",
        estimated_tokens=10,
        truncated=False,
    )
    trunc_target = AuditTarget(
        category="SQL Injection",
        track="security",
        entry_point="routes/auth.py:login",
        subgraph_nodes=["routes_login", "db_get_user"],
        blast_radius=3,
        truncated=True,
    )
    trunc_findings = svc.audit_slice(payload, trunc_target)
    assert trunc_findings[0].confidence == ConfidenceLevel.UNVERIFIED_GAP
    assert any("truncated" in g.lower() for g in trunc_findings[0].gaps_and_uncertainties)

    clean_target = trunc_target.model_copy(update={"truncated": False})
    edge_map = {("routes/auth.py:login", "db/users.py:get_user"): "INFERRED"}
    hop_findings = svc.audit_slice(payload, clean_target, edge_confidence_map=edge_map)
    assert hop_findings[0].confidence == ConfidenceLevel.NEEDS_RUNTIME_CHECK
    assert any(
        "routes/auth.py:login -> db/users.py:get_user" in g and "INFERRED" in g
        for g in hop_findings[0].gaps_and_uncertainties
    )


def test_raw_dump_runs_offline_with_zero_llm_calls(tmp_path: Path) -> None:
    repo = tmp_path / "offline_repo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text('[project]\ndependencies = ["typer"]\n', encoding="utf-8")
    settings = load_settings(env_file=None, CODEGRAPH_CACHE_DIR=tmp_path / "cache")
    hidden = settings.repo_cache_dir(repo)
    hidden.mkdir(parents=True)
    graph = _sample_web_graph()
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

    orch = AuditOrchestrator(settings=settings)
    with patch("codegraph_cli.core.audit_orchestrator.create_llm_client") as mock_factory:
        plan = orch.raw_dump(repo, track="all")
    mock_factory.assert_not_called()
    assert plan.project_profile.project_type in {"cli", "hybrid"}
    assert len(plan.targets) > 0


def test_refuses_to_write_patches_without_explicit_approval(tmp_path: Path) -> None:
    repo = tmp_path / "no_patch_repo"
    (repo / "db").mkdir(parents=True)
    (repo / "pyproject.toml").write_text('[project]\ndependencies = ["flask"]\n', encoding="utf-8")
    original = 'def get_user(user):\n    return f"SELECT * FROM users WHERE name={user}"\n'
    target_file = repo / "db" / "users.py"
    target_file.write_text(original, encoding="utf-8")

    settings = load_settings(env_file=None, CODEGRAPH_CACHE_DIR=tmp_path / "cache")
    hidden = settings.repo_cache_dir(repo)
    hidden.mkdir(parents=True)
    graph = _sample_web_graph()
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

    mock_auditor = MagicMock(spec=AuditLLMService)
    sec_finding = AuditFinding(
        id="SEC-001",
        track="security",
        category="SQL Injection",
        severity=Severity.HIGH,
        confidence=ConfidenceLevel.NEEDS_RUNTIME_CHECK,
        blast_radius=2,
        call_chain=["routes/auth.py:login", "db/users.py:get_user"],
        verified_graph_facts=["routes/auth.py:login --calls [INFERRED]--> db/users.py:get_user"],
        interpretation="Interpolated SQL query.",
        gaps_and_uncertainties=["INFERRED edge."],
        recommended_fix="Use parameterized SQL.",
    )
    mock_auditor.audit_slice.side_effect = (
        lambda payload, target, **kw: [sec_finding.model_copy()]
        if target.track == "security" and target.category == "SQL Injection"
        else []
    )
    mock_auditor.generate_patch_diff.return_value = (
        "--- a/db/users.py\n"
        "+++ b/db/users.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def get_user(user):\n"
        '-    return f"SELECT * FROM users WHERE name={user}"\n'
        '+    return ("SELECT * FROM users WHERE name=?", (user,))\n'
    )

    orch = AuditOrchestrator(settings=settings, auditor=mock_auditor, max_slices_per_track=6)

    # Case 1: Declined at per-file diff confirmation gate
    declined = orch.run(
        repo,
        track="security",
        confirm_scan=lambda plan: (True, "security"),
        select_fixes=lambda findings: [findings[0].id],
        approve_file_patch=lambda finding, fp: False,
    )
    assert declined.modified_files == []
    assert target_file.read_text(encoding="utf-8") == original

    # Case 2: No approval callback provided (matches --yes CI mode)
    no_cb = orch.run(
        repo,
        track="security",
        confirm_scan=None,
        select_fixes=None,
        approve_file_patch=None,
    )
    assert no_cb.modified_files == []
    assert target_file.read_text(encoding="utf-8") == original


def test_mobile_app_ecommerce_and_cli_checklists(tmp_path: Path) -> None:
    # 1. Mobile app (Flutter)
    mobile_dir = tmp_path / "mobile_repo"
    mobile_dir.mkdir()
    (mobile_dir / "pubspec.yaml").write_text("dependencies:\n  flutter:\n    sdk: flutter\n", encoding="utf-8")
    mobile_graph = GraphData(
        nodes=[
            Node(id="login_screen", label="LoginScreen", kind="class", file="lib/screens/login_screen.dart"),
            Node(id="checkout_screen", label="CheckoutScreen", kind="class", file="lib/screens/checkout_screen.dart"),
        ],
        edges=[],
    )
    mobile_profile = classify_project(mobile_dir, mobile_graph)
    assert mobile_profile.project_type == "mobile_app"
    assert "Flutter" in mobile_profile.frameworks
    assert "Dart" in mobile_profile.languages
    assert "auth_identity" in mobile_profile.domains
    assert "ecommerce" in mobile_profile.domains
    mob_sec, mob_bugs = generate_scoped_checklist(mobile_profile, track="all")
    assert "Deep-Link / Intent Hijacking" in mob_sec
    assert "Offline Sync & Cache Staleness" in mob_bugs
    assert "Price / Discount / Coupon Tampering" in mob_sec
    assert "Checkout Double-Submit & Inventory Race" in mob_bugs

    # 2. E-commerce web app with login + prompt/report rendering of domains
    ecom_dir = tmp_path / "ecom_web"
    ecom_dir.mkdir()
    (ecom_dir / "pyproject.toml").write_text('[project]\ndependencies = ["django"]\n', encoding="utf-8")
    ecom_graph = GraphData(
        nodes=[
            Node(id="login", label="login", kind="function", file="routes/auth.py"),
            Node(id="apply_coupon", label="apply_coupon", kind="function", file="routes/cart.py"),
            Node(id="charge", label="stripe_charge", kind="function", file="services/payment.py"),
        ],
        edges=[],
    )
    ecom_profile = classify_project(ecom_dir, ecom_graph)
    assert ecom_profile.project_type == "web_app"
    assert {"ecommerce", "auth_identity", "payments"}.issubset(set(ecom_profile.domains))
    ecom_sec, ecom_bugs = generate_scoped_checklist(ecom_profile, track="all")
    assert "Account Takeover / Session Fixation" in ecom_sec
    assert "Webhook Signature & Replay Bypass" in ecom_sec
    assert "Cart / Login State Desync" in ecom_bugs
    assert "Double-Charge / Idempotency Race" in ecom_bugs

    target = AuditTarget(
        category="Cart / Login State Desync",
        track="logic_bug",
        entry_point="routes/auth.py:login",
        subgraph_nodes=["login", "apply_coupon"],
        blast_radius=2,
    )
    user_prompt = build_audit_user_prompt(ecom_profile, target, "slice text")
    assert "Domains: ecommerce, auth_identity, payments" in user_prompt
    report_md = format_audit_report_markdown(AuditReport(project_profile=ecom_profile, findings=[]))
    assert "**Domains:** ecommerce, auth_identity, payments" in report_md

    # 3. CLI race-condition checklist
    cli_dir = tmp_path / "cli_repo"
    cli_dir.mkdir()
    (cli_dir / "pyproject.toml").write_text('[project]\ndependencies = ["typer"]\n', encoding="utf-8")
    cli_profile = classify_project(cli_dir, GraphData(nodes=[], edges=[]))
    assert cli_profile.project_type == "cli"
    _, cli_bugs = generate_scoped_checklist(cli_profile, track="bugs")
    assert "Race Conditions & Concurrent File/Lock Access" in cli_bugs
    assert "Partial-Write, Signal & Interrupt Handling" in cli_bugs


def test_deep_mode_objectives_fresh_context_and_offline_raw(tmp_path: Path) -> None:
    repo = tmp_path / "deep_repo"
    (repo / "routes").mkdir(parents=True)
    (repo / "pyproject.toml").write_text('[project]\ndependencies = ["flask"]\n', encoding="utf-8")
    (repo / "routes" / "auth.py").write_text("def login(user):\n    return user\n", encoding="utf-8")

    settings = load_settings(env_file=None, CODEGRAPH_CACHE_DIR=tmp_path / "cache")
    hidden = settings.repo_cache_dir(repo)
    hidden.mkdir(parents=True)
    graph = _sample_web_graph()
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

    # 1. --raw --deep runs completely offline with zero LLM calls and builds objectives.
    raw_orch = AuditOrchestrator(settings=settings, mode="deep", max_targets=4)
    with patch("codegraph_cli.core.audit_orchestrator.create_llm_client") as mock_factory:
        plan = raw_orch.raw_dump(repo, track="all")
    mock_factory.assert_not_called()
    assert plan.mode == "deep"
    assert len(plan.objectives) == len(plan.targets) == 4
    roles = {obj.specialist for obj in plan.objectives}
    assert "auth" in roles

    # 2. Deep execution injects fresh specialist role prompts, passes upstream notes,
    #    and emits honest no_findings_note when zero issues are returned.
    seen_payloads: list[PromptPayload] = []
    mock_auditor = MagicMock(spec=AuditLLMService)

    def capture_slice(payload, target, **kwargs):
        seen_payloads.append(payload)
        return []

    mock_auditor.audit_slice.side_effect = capture_slice
    deep_orch = AuditOrchestrator(
        settings=settings,
        auditor=mock_auditor,
        mode="deep",
        max_targets=4,
    )
    result = deep_orch.run(repo, track="all")
    assert result.report.mode == "deep"
    assert result.report.findings == []
    assert result.report.no_findings_note is not None
    assert "does not prove the codebase is secure" in result.report.no_findings_note
    assert any("Auth & Access-Control Static Reviewer" in p.system_prompt for p in seen_payloads)
    assert any("Upstream Objective Notes" in p.user_prompt for p in seen_payloads)

    md = format_audit_report_markdown(result.report)
    assert "does not prove the codebase is secure" in md
    assert "**Mode:** `deep`" in md

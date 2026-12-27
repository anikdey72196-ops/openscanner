"""End-to-end HTTP tests for the OpenScanner web server and workspace manager."""

from __future__ import annotations

import io
import json
import threading
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from codegraph_cli.core.config import load_settings
from codegraph_cli.core.orchestrator import CodeGraphOrchestrator, QueryResponse
from codegraph_cli.integrations.graph.models import (
    BuildResult,
    Edge,
    GraphData,
    Node,
    SubgraphResult,
)
from codegraph_cli.integrations.graph.parser import GRAPH_JSON_NAME, GRAPH_REPORT_NAME
from codegraph_cli.web.server import create_server
from codegraph_cli.web.workspace import WebWorkspaceManager, parse_path_hops

JPEG_BYTES = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00"


def _zip_bytes(files: dict[str, bytes | str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data.encode("utf-8") if isinstance(data, str) else data)
    return buf.getvalue()


# Bypass any environment HTTP_PROXY for local loopback tests.
_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _http_json(
    base_url: str,
    method: str,
    path: str,
    *,
    body: bytes | dict[str, object] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, object], dict[str, str]]:
    req_headers = dict(headers or {})
    payload: bytes | None = None
    if isinstance(body, dict):
        payload = json.dumps(body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    elif isinstance(body, bytes):
        payload = body

    req = urllib.request.Request(
        f"{base_url}{path}",
        data=payload,
        headers=req_headers,
        method=method,
    )
    try:
        with _DIRECT_OPENER.open(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8")), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8")), dict(exc.headers)


@pytest.fixture()
def live_server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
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
    settings = load_settings(
        env_file=None,
        LLM_API_KEY="",
        LLM_BASE_URL="https://api.openai.com/v1",
        CODEGRAPH_CACHE_DIR=tmp_path / "cache",
    )

    mock_orch = MagicMock(spec=CodeGraphOrchestrator)
    mock_orch.runner = MagicMock(executable="graphify")
    mock_orch.cache_path.side_effect = lambda repo: settings.repo_cache_dir(repo)

    def fake_build(repo_path: Path, *, update: bool = False, no_viz: bool = False) -> BuildResult:
        cache_dir = settings.repo_cache_dir(repo_path)
        cache_dir.mkdir(parents=True, exist_ok=True)
        graph_file = cache_dir / GRAPH_JSON_NAME
        report_file = cache_dir / GRAPH_REPORT_NAME
        graph_file.write_text(
            json.dumps(
                {
                    "nodes": [
                        {
                            "id": "app.py",
                            "label": "app.py",
                            "file_type": "code",
                            "source_file": "app.py",
                            "community": 0,
                        },
                        {
                            "id": "store.py",
                            "label": "store.py",
                            "file_type": "code",
                            "source_file": "store.py",
                            "community": 0,
                        },
                    ],
                    "links": [
                        {"source": "app.py", "target": "store.py", "relation": "imports"},
                    ],
                }
            ),
            encoding="utf-8",
        )
        report_file.write_text("# Report\nSmall summary.\n", encoding="utf-8")
        return BuildResult(
            repo_path=repo_path,
            update=update,
            no_viz=no_viz,
            stdout="Built test graph",
            graph_path=graph_file,
            report_path=report_file,
            graph=GraphData(
                nodes=[
                    Node(id="app.py", community=0, file="app.py"),
                    Node(id="store.py", community=0, file="store.py"),
                ],
                edges=[Edge(source="app.py", target="store.py", relation="imports")],
            ),
        )

    mock_orch.build.side_effect = fake_build
    mock_orch.ask.return_value = QueryResponse(
        subgraph=SubgraphResult(kind="query", query="q", raw_output="NODE app.py\nNODE store.py"),
    )
    mock_orch.trace_path.return_value = QueryResponse(
        subgraph=SubgraphResult(
            kind="path",
            query="app.py -> store.py",
            raw_output="Shortest path (1 hops):\n  app.py --imports [EXTRACTED]--> store.py",
            source="app.py",
            target="store.py",
        ),
    )
    mock_orch.clean_cache.return_value = MagicMock(removed=True)

    manager = WebWorkspaceManager(settings, orchestrator=mock_orch)
    server = create_server(host="127.0.0.1", port=0, settings=settings, manager=manager)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", manager
    finally:
        server.shutdown()
        server.server_close()


def test_parse_path_hops_extracts_edges() -> None:
    raw = (
        "Shortest path (2 hops):\n"
        "  ask_command() --calls [EXTRACTED]--> CodeGraphOrchestrator\n"
        "  CodeGraphOrchestrator --uses [EXTRACTED]--> GraphRunner\n"
    )
    hops = parse_path_hops(raw)
    assert len(hops) == 2
    assert hops[0] == {
        "source": "ask_command()",
        "relation": "calls [EXTRACTED]",
        "target": "CodeGraphOrchestrator",
    }

    chained = (
        "Shortest path (2 hops):\n"
        "  TaskApp --uses [INFERRED]--> TaskStore --uses [INFERRED]--> Task\n"
    )
    chained_hops = parse_path_hops(chained)
    assert chained_hops == [
        {"source": "TaskApp", "relation": "uses [INFERRED]", "target": "TaskStore"},
        {"source": "TaskStore", "relation": "uses [INFERRED]", "target": "Task"},
    ]


def test_static_serving_headers_and_traversal_blocked(live_server) -> None:
    base_url, _ = live_server

    with _DIRECT_OPENER.open(f"{base_url}/", timeout=5) as resp:
        html = resp.read().decode("utf-8")
        assert resp.status == 200
        assert "OpenScanner" in html
        assert resp.headers["X-Content-Type-Options"] == "nosniff"
        assert "default-src 'self'" in resp.headers["Content-Security-Policy"]

    code, data, _ = _http_json(base_url, "GET", "/static/../../pyproject.toml")
    assert code == 404
    assert "error" in data


def test_upload_rejects_photos_and_accepts_real_project_flow(live_server) -> None:
    base_url, _ = live_server

    # 1. Status endpoint never leaks API key
    code, status, _ = _http_json(base_url, "GET", "/api/status")
    assert code == 200
    assert status["llm_configured"] is False
    assert status["llm_provider"] == "openai"
    assert isinstance(status["available_providers"], dict)
    assert "llm_api_key" not in status
    assert "anthropic_api_key" not in status
    assert "gemini_api_key" not in status

    # 2. Reject a photo archive with 422
    bad_zip = _zip_bytes({"selfie.jpg": JPEG_BYTES, "beach.jpg": JPEG_BYTES})
    code, err_payload, _ = _http_json(
        base_url,
        "POST",
        "/api/projects/upload",
        body=bad_zip,
        headers={"Content-Type": "application/zip", "X-Filename": "photos.zip"},
    )
    assert code == 422
    assert err_payload["validation"]["valid"] is False

    # 3. Upload a valid code project
    good_zip = _zip_bytes(
        {
            "demo/pyproject.toml": '[project]\nname = "demo"\nversion = "0.1.0"\n',
            "demo/app.py": "from store import Store\n\ndef main():\n    return Store()\n",
            "demo/store.py": "class Store:\n    def get(self, key):\n        return key\n",
        }
    )
    code, created, _ = _http_json(
        base_url,
        "POST",
        "/api/projects/upload",
        body=good_zip,
        headers={"Content-Type": "application/zip", "X-Filename": "demo.zip"},
    )
    assert code == 201
    pid = created["project"]["id"]

    # 4. Build graph
    code, built, _ = _http_json(base_url, "POST", f"/api/projects/{pid}/build", body={})
    assert code == 200
    assert built["graph"]["built"] is True
    assert built["graph"]["stats"]["node_count"] == 2
    assert built["graph"]["stats"]["edge_count"] == 1

    # 5. Ask offline
    code, ask_resp, _ = _http_json(
        base_url,
        "POST",
        f"/api/projects/{pid}/ask",
        body={"question": "How does app work?", "raw": True},
    )
    assert code == 200
    assert "NODE app.py" in ask_resp["raw_output"]

    # 6. Trace path
    code, path_resp, _ = _http_json(
        base_url,
        "POST",
        f"/api/projects/{pid}/path",
        body={"source": "app.py", "target": "store.py", "raw": True},
    )
    assert code == 200
    assert len(path_resp["hops"]) == 1

    # 7. Delete project cleanly
    code, deleted, _ = _http_json(base_url, "DELETE", f"/api/projects/{pid}")
    assert code == 200
    assert deleted["deleted"] is True
    assert deleted["workspace_removed"] is True


def test_sample_project_creation_and_delete_protects_local_folder(
    live_server,
    tmp_path: Path,
) -> None:
    base_url, _ = live_server

    code, sample, _ = _http_json(base_url, "POST", "/api/projects/sample")
    assert code == 201
    assert sample["project"]["name"] == "tasks-demo"
    assert sample["project"]["validation"]["valid"] is True

    # Register a local folder and verify DELETE never deletes the user's real folder.
    local_repo = tmp_path / "keep_me"
    local_repo.mkdir()
    (local_repo / "pyproject.toml").write_text('[project]\nname = "keep"\n', encoding="utf-8")
    (local_repo / "main.py").write_text(
        "def main() -> str:\n    message = 'local folder stays safe'\n    return message\n",
        encoding="utf-8",
    )

    code, added, _ = _http_json(
        base_url,
        "POST",
        "/api/projects/add-local",
        body={"path": str(local_repo)},
    )
    assert code == 201
    local_id = added["project"]["id"]

    code, deleted, _ = _http_json(base_url, "DELETE", f"/api/projects/{local_id}")
    assert code == 200
    assert deleted["workspace_removed"] is False
    assert local_repo.exists()
    assert (local_repo / "main.py").is_file()

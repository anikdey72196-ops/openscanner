"""Parsers and validators for ``graph.json`` and ``GRAPH_REPORT.md`` artifacts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from codegraph_cli.core.exceptions import GraphError, GraphNotBuiltError
from codegraph_cli.integrations.graph.models import Edge, GraphData, GraphReport, Node

GRAPH_DIR_NAME = "graphify-out"
GRAPH_JSON_NAME = "graph.json"
GRAPH_REPORT_NAME = "GRAPH_REPORT.md"
CHRONICLE_JSON_NAME = "chronicle.json"
_SUMMARY_MAX_LINES = 50


def ensure_graph_artifacts(
    repo_path: Path,
    *,
    output_dir: Path | None = None,
) -> tuple[Path, Path]:
    """Verify required graph output files exist in the background cache (or fallback dir).

    Returns ``(graph_json_path, report_md_path)`` or raises :class:`GraphNotBuiltError`.
    """
    graph_dir = output_dir if output_dir is not None else repo_path / GRAPH_DIR_NAME
    graph_path = graph_dir / GRAPH_JSON_NAME
    report_path = graph_dir / GRAPH_REPORT_NAME

    missing: list[str] = []
    if not graph_path.is_file():
        missing.append(str(graph_path))
    if not report_path.is_file():
        missing.append(str(report_path))

    if missing:
        raise GraphNotBuiltError(
            "Knowledge graph artifacts not found for "
            f"{repo_path}. Run `openscanner build {repo_path}` first."
        )
    return graph_path, report_path


def _normalize_node(raw: dict[str, Any]) -> Node:
    node_id = str(raw.get("id") or raw.get("name") or "")
    if not node_id:
        raise GraphError("Encountered graph node without an 'id' field.")
    known_keys = {"id", "label", "name", "kind", "type", "file", "source_file", "community"}
    extra = {k: v for k, v in raw.items() if k not in known_keys}
    return Node(
        id=node_id,
        label=raw.get("label") or raw.get("name") or node_id,
        kind=raw.get("kind") or raw.get("type"),
        file=raw.get("file") or raw.get("source_file"),
        community=raw.get("community"),
        metadata=extra,
    )


def _normalize_edge(raw: dict[str, Any]) -> Edge:
    source = raw.get("source")
    target = raw.get("target")
    if source is None or target is None:
        raise GraphError("Encountered graph edge missing 'source' or 'target'.")
    known_keys = {"source", "target", "relation", "type", "label", "weight", "context"}
    extra = {k: v for k, v in raw.items() if k not in known_keys}
    return Edge(
        source=str(source),
        target=str(target),
        relation=raw.get("relation") or raw.get("type") or raw.get("label"),
        weight=raw.get("weight"),
        context=raw.get("context"),
        metadata=extra,
    )


def parse_graph_json(path: Path) -> GraphData:
    """Parse ``graph.json`` (supporting both ``edges`` and NetworkX ``links`` arrays)."""
    if not path.is_file():
        raise GraphError(f"Graph file not found: {path}")

    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise GraphError(f"Failed to parse graph JSON at {path}: {exc}") from exc

    if not isinstance(payload, dict):
        raise GraphError(f"Expected JSON object in {path}, got {type(payload).__name__}.")

    raw_nodes = payload.get("nodes", [])
    raw_edges = payload.get("edges")
    if raw_edges is None:
        raw_edges = payload.get("links", [])

    if not isinstance(raw_nodes, list) or not isinstance(raw_edges, list):
        raise GraphError(f"Invalid 'nodes'/'edges' structure in {path}.")

    nodes = [_normalize_node(item) for item in raw_nodes if isinstance(item, dict)]
    edges = [_normalize_edge(item) for item in raw_edges if isinstance(item, dict)]
    directed = bool(payload.get("directed", True))
    metadata = {
        k: v for k, v in payload.items() if k not in {"nodes", "edges", "links", "directed"}
    }
    return GraphData(nodes=nodes, edges=edges, directed=directed, metadata=metadata)


def parse_graph_report(path: Path, *, max_summary_lines: int = _SUMMARY_MAX_LINES) -> GraphReport:
    """Parse ``GRAPH_REPORT.md`` into a typed :class:`GraphReport`."""
    if not path.is_file():
        raise GraphError(f"Graph report not found: {path}")

    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise GraphError(f"Failed to read graph report at {path}: {exc}") from exc

    lines = raw_text.splitlines()
    summary = "\n".join(lines[:max_summary_lines]).strip()
    stats = {
        "line_count": len(lines),
        "char_count": len(raw_text),
    }
    return GraphReport(path=path, raw_text=raw_text, summary=summary, stats=stats)

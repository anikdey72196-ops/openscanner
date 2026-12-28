"""Typed Pydantic v2 schemas for graph inputs, artifacts, and outputs."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class Node(BaseModel):
    """A single node in a knowledge graph."""

    model_config = ConfigDict(extra="allow")

    id: str
    label: str | None = None
    kind: str | None = None
    file: str | None = None
    community: int | str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class Edge(BaseModel):
    """A relationship between two nodes in a knowledge graph."""

    model_config = ConfigDict(extra="allow")

    source: str
    target: str
    relation: str | None = None
    weight: float | None = None
    context: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class GraphData(BaseModel):
    """Parsed representation of ``graph.json``."""

    nodes: list[Node] = Field(default_factory=list)
    edges: list[Edge] = Field(default_factory=list)
    directed: bool = True
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def node_count(self) -> int:
        return len(self.nodes)

    @property
    def edge_count(self) -> int:
        return len(self.edges)


class GraphReport(BaseModel):
    """Parsed representation of ``GRAPH_REPORT.md``."""

    path: Path | None = None
    raw_text: str = ""
    summary: str = ""
    stats: dict[str, Any] = Field(default_factory=dict)


class SubgraphResult(BaseModel):
    """Output returned by a graph ``query`` or ``path`` command."""

    kind: Literal["query", "path"]
    query: str
    raw_output: str
    source: str | None = None
    target: str | None = None
    command: list[str] = Field(default_factory=list)


class BuildResult(BaseModel):
    """Result returned after building or incrementally updating a repository graph."""

    repo_path: Path
    update: bool = False
    no_viz: bool = False
    stdout: str = ""
    stderr: str = ""
    graph_path: Path
    report_path: Path
    graph: GraphData | None = None
    report: GraphReport | None = None
    chronicle_path: Path | None = None
    chronicle_report: dict[str, int] | None = None

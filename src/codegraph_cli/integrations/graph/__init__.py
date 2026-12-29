"""Graph adapter layer: schemas, parser, and safe subprocess runner."""

from codegraph_cli.integrations.graph.analysis import (
    EdgeConfidence,
    SubgraphSlice,
    classify_project,
    compute_blast_radius,
    compute_in_degrees,
    detect_entry_points,
    extract_edge_confidence,
    format_node_ref,
    generate_scoped_checklist,
    identify_entry_points,
    slice_entry_subgraph,
    slice_subgraph,
)
from codegraph_cli.integrations.graph.models import (
    BuildResult,
    Edge,
    GraphData,
    GraphReport,
    Node,
    SubgraphResult,
)
from codegraph_cli.integrations.graph.parser import (
    GRAPH_DIR_NAME,
    GRAPH_JSON_NAME,
    GRAPH_REPORT_NAME,
    ensure_graph_artifacts,
    parse_graph_json,
    parse_graph_report,
)
from codegraph_cli.integrations.graph.runner import GraphRunner

__all__ = [
    "GRAPH_DIR_NAME",
    "GRAPH_JSON_NAME",
    "GRAPH_REPORT_NAME",
    "BuildResult",
    "Edge",
    "EdgeConfidence",
    "GraphData",
    "GraphReport",
    "GraphRunner",
    "Node",
    "SubgraphResult",
    "SubgraphSlice",
    "classify_project",
    "compute_blast_radius",
    "compute_in_degrees",
    "detect_entry_points",
    "ensure_graph_artifacts",
    "extract_edge_confidence",
    "format_node_ref",
    "generate_scoped_checklist",
    "identify_entry_points",
    "parse_graph_json",
    "parse_graph_report",
    "slice_entry_subgraph",
    "slice_subgraph",
]

"""Graph analysis helpers: entry points, blast radius, edge tags, slicing, and classification."""

from __future__ import annotations

import json
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from codegraph_cli.integrations.graph.models import Edge, GraphData, Node
from codegraph_cli.models.audit import AuditTrack, ProjectProfile

EdgeConfidence = Literal["EXTRACTED", "INFERRED", "AMBIGUOUS"]

_KNOWN_EDGE_CONFIDENCE: frozenset[str] = frozenset({"EXTRACTED", "INFERRED", "AMBIGUOUS"})

_MANIFEST_NAMES: tuple[str, ...] = (
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "setup.py",
    "setup.cfg",
    "Pipfile",
    "package.json",
    "pnpm-lock.yaml",
    "Cargo.toml",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "Gemfile",
    "composer.json",
    "Dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "pubspec.yaml",
    "AndroidManifest.xml",
    "Info.plist",
    "Podfile",
    "app.json",
    "eas.json",
)

_EXT_TO_LANGUAGE: dict[str, str] = {
    ".py": "Python",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".jsx": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".go": "Go",
    ".rs": "Rust",
    ".java": "Java",
    ".kt": "Kotlin",
    ".scala": "Scala",
    ".rb": "Ruby",
    ".php": "PHP",
    ".cs": "C#",
    ".c": "C",
    ".h": "C/C++",
    ".cpp": "C++",
    ".cc": "C++",
    ".swift": "Swift",
    ".dart": "Dart",
    ".sql": "SQL",
    ".sh": "Shell",
    ".ps1": "PowerShell",
}

# (canonical name, category, regex patterns matched against manifest content)
_FRAMEWORK_RULES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("FastAPI", "api", (r"\bfastapi\b",)),
    ("Starlette", "api", (r"\bstarlette\b",)),
    ("Django", "web_app", (r"\bdjango\b",)),
    ("Flask", "web_app", (r"\bflask\b",)),
    ("Express", "api", (r"\bexpress\b",)),
    ("NestJS", "api", (r"@nestjs/",)),
    ("Next.js", "web_app", (r'"next"\s*:', r"\bnextjs\b")),
    ("React", "web_app", (r'"react"\s*:', r"\breact-dom\b")),
    ("Vue", "web_app", (r'"vue"\s*:',)),
    ("Svelte", "web_app", (r'"svelte"\s*:',)),
    ("Typer", "cli", (r"\btyper\b",)),
    ("Click", "cli", (r"\bclick\b",)),
    ("Commander", "cli", (r'"commander"\s*:',)),
    ("Cobra", "cli", (r"github\.com/spf13/cobra",)),
    ("Clap", "cli", (r"\bclap\b",)),
    ("PyTorch", "ml_ai", (r"\btorch\b", r"\bpytorch\b")),
    ("TensorFlow", "ml_ai", (r"\btensorflow\b",)),
    ("scikit-learn", "ml_ai", (r"\bscikit-learn\b", r"\bsklearn\b")),
    ("Transformers", "ml_ai", (r"\btransformers\b",)),
    ("LangChain", "ml_ai", (r"\blangchain\b",)),
    ("OpenAI SDK", "ml_ai", (r"\bopenai\b",)),
    ("Anthropic SDK", "ml_ai", (r"\banthropic\b",)),
    ("Gin", "api", (r"github\.com/gin-gonic/gin",)),
    ("Echo", "api", (r"github\.com/labstack/echo",)),
    ("Axum", "api", (r"\baxum\b",)),
    ("Actix", "api", (r"\bactix-web\b",)),
    ("Spring", "api", (r"spring-boot", r"springframework")),
    ("Rails", "web_app", (r"\brails\b",)),
    ("Flutter", "mobile_app", (r"\bflutter\b",)),
    ("React Native", "mobile_app", (r"react-native",)),
    ("Expo", "mobile_app", (r'"expo"\s*:',)),
    ("SwiftUI", "mobile_app", (r"\bswiftui\b",)),
    ("UIKit", "mobile_app", (r"\buikit\b",)),
    ("Jetpack Compose", "mobile_app", (r"androidx\.compose",)),
    ("Android SDK", "mobile_app", (r"com\.android\.application",)),
)

_ENTRY_KEYWORD_SCORES: tuple[tuple[str, int], ...] = (
    ("route", 5),
    ("endpoint", 5),
    ("handler", 4),
    ("controller", 4),
    ("command", 4),
    ("login", 5),
    ("signin", 5),
    ("auth", 4),
    ("oauth", 4),
    ("token", 3),
    ("webhook", 4),
    ("api", 3),
    ("view", 3),
    ("infer", 5),
    ("predict", 5),
    ("forward", 3),
    ("train", 3),
    ("cli", 3),
    ("main", 3),
    ("run", 2),
    ("screen", 4),
    ("activity", 4),
    ("fragment", 3),
    ("deeplink", 4),
    ("viewmodel", 3),
    ("checkout", 5),
    ("cart", 4),
    ("payment", 5),
    ("order", 3),
)

_SECURITY_CHECKLISTS: dict[str, list[str]] = {
    "web_app": [
        "SQL Injection",
        "IDOR",
        "Cross-Site Scripting (XSS)",
        "Auth / OTP Bypass",
        "CSRF & Session Handling",
        "SSRF",
    ],
    "api": [
        "Auth & Authorization Bypass",
        "IDOR",
        "SQL Injection",
        "Mass Assignment",
        "Token Validation & Rate Limiting",
        "SSRF",
    ],
    "mobile_app": [
        "Insecure Local Storage & Token Leakage",
        "Deep-Link / Intent Hijacking",
        "Auth / Biometric Bypass",
        "API Transport & Certificate Pinning Gaps",
        "Exported Components & Permission Bypass",
    ],
    "cli": [
        "Command Injection",
        "Path Traversal",
        "Untrusted Input & Env Handling",
        "Arbitrary File Write / Overwrite",
        "Secret Exposure in Logs or Output",
    ],
    "ml_ai": [
        "Unsafe Deserialization",
        "Prompt Injection",
        "Model / Artifact Path Traversal",
        "Untrusted Remote Code Execution",
        "Data & Secret Leakage",
    ],
    "library": [
        "Input Validation & Injection",
        "Unsafe Deserialization",
        "Path Traversal",
        "Resource Exhaustion / DoS",
    ],
}

_LOGIC_BUG_CHECKLISTS: dict[str, list[str]] = {
    "web_app": [
        "Auth & Login Edge Cases",
        "Session, Redirect & CSRF Loopholes",
        "Race Conditions & Double-Submit",
        "Unhandled None & Empty States",
        "Cross-File Logic Bugs",
    ],
    "api": [
        "Auth & Login Edge Cases",
        "Concurrency & Idempotency Races",
        "Transaction Rollback & Partial Failure",
        "Unhandled None & Empty States",
        "API & Architecture Flaws",
    ],
    "mobile_app": [
        "Auth, Biometric & Deep-Link Edge Cases",
        "Offline Sync & Cache Staleness",
        "Lifecycle & Background-Resume Races",
        "Navigation & State Restoration Bugs",
        "Unhandled None & Empty States",
    ],
    "cli": [
        "Race Conditions & Concurrent File/Lock Access",
        "Partial-Write, Signal & Interrupt Handling",
        "Exit Code & Error Propagation Gaps",
        "Flag, Env & Stdin Parsing Edge Cases",
        "Cross-Platform Path & Encoding Bugs",
    ],
    "ml_ai": [
        "Train/Eval Data Leakage & Split Bugs",
        "Shape, Dtype, NaN & Empty-Batch Edge Cases",
        "Non-Determinism & Checkpoint Corruption",
        "Timeout, OOM & Fallback Handling",
        "Prompt & Tool Output Boundary Bugs",
    ],
    "library": [
        "Unhandled None & Empty States",
        "Thread-Safety & Mutable Shared State",
        "Re-entrancy & Callback Ordering Bugs",
        "Exception Swallowing & Resource Leaks",
        "API Contract & Version Compatibility",
    ],
}

_DOMAIN_PATTERNS: dict[str, tuple[str, ...]] = {
    "ecommerce": (
        r"\bcart\b",
        r"\bcheckout\b",
        r"\bcoupon\b",
        r"\bpromo\b",
        r"\binventory\b",
        r"\border\b",
    ),
    "auth_identity": (
        r"\blogin\b",
        r"\bsignin\b",
        r"\bsignup\b",
        r"\botp\b",
        r"\boauth\b",
        r"\bpassword\b",
        r"\breset_password\b",
    ),
    "payments": (
        r"\bpayment\b",
        r"\bstripe\b",
        r"\brazorpay\b",
        r"\bpaypal\b",
        r"\brefund\b",
        r"\binvoice\b",
        r"\bbilling\b",
    ),
    "realtime": (
        r"\bwebsocket\b",
        r"\bsocket\.io\b",
        r"\bpubsub\b",
        r"\bstream\b",
        r"\bbroadcast\b",
    ),
}

_DOMAIN_SECURITY_CHECKS: dict[str, list[str]] = {
    "ecommerce": [
        "Price / Discount / Coupon Tampering",
        "Inventory & Order IDOR",
    ],
    "auth_identity": [
        "Account Takeover / Session Fixation",
        "OTP / Reset-Token Replay & Brute Force",
    ],
    "payments": [
        "Webhook Signature & Replay Bypass",
        "Amount / Currency Tampering",
    ],
    "realtime": [
        "Unauthenticated Socket / Channel Hijacking",
    ],
}

_DOMAIN_LOGIC_CHECKS: dict[str, list[str]] = {
    "ecommerce": [
        "Checkout Double-Submit & Inventory Race",
        "Cart / Login State Desync",
    ],
    "auth_identity": [
        "Token Refresh Race & Stale Session Loopholes",
        "Login Redirect & Account Enumeration Edge Cases",
    ],
    "payments": [
        "Double-Charge / Idempotency Race",
        "Decimal / Rounding & Refund State Bugs",
    ],
    "realtime": [
        "Out-of-Order Events & Reconnect Duplicate Bugs",
    ],
}


@dataclass(slots=True)
class SubgraphSlice:
    """Bounded subgraph slice rooted at a single entry point."""

    entry_node_id: str
    entry_point: str
    nodes: list[Node]
    edges: list[Edge]
    edge_tags: list[EdgeConfidence]
    call_chain: list[str]
    verified_graph_facts: list[str]
    source_files: list[str]
    blast_radius: int
    truncated: bool = False
    ambiguous_edge_count: int = 0
    inferred_edge_count: int = 0
    extra_warnings: list[str] = field(default_factory=list)

    @property
    def node_ids(self) -> list[str]:
        return [n.id for n in self.nodes]

    def edge_confidence_map(self) -> dict[tuple[str, str], EdgeConfidence]:
        """Map ``(source_ref, target_ref)`` pairs in this slice to their edge tag."""
        node_map = {n.id: n for n in self.nodes}
        mapping: dict[tuple[str, str], EdgeConfidence] = {}
        for edge, tag in zip(self.edges, self.edge_tags, strict=False):
            src = format_node_ref(node_map[edge.source]) if edge.source in node_map else edge.source
            tgt = format_node_ref(node_map[edge.target]) if edge.target in node_map else edge.target
            mapping[(src, tgt)] = tag
        return mapping

    def render_text(self) -> str:
        """Render a compact, deterministic representation for the Context Optimizer."""
        lines: list[str] = [
            f"Entry Point: {self.entry_point}",
            f"Blast Radius: {self.blast_radius} dependent node(s)",
            f"Nodes: {len(self.nodes)} | Edges: {len(self.edges)} | "
            f"Inferred: {self.inferred_edge_count} | Ambiguous: {self.ambiguous_edge_count}",
        ]
        if self.truncated:
            lines.append("Slice Status: TRUNCATED (node limit reached during graph traversal)")
        if self.call_chain:
            lines.append("Primary Call Chain: " + " -> ".join(self.call_chain))
        lines.append("")
        lines.append("NODES:")
        for node in self.nodes:
            loc = _node_location(node)
            kind = f" kind={node.kind}" if node.kind else ""
            loc_str = f" loc={loc}" if loc else ""
            lines.append(f"- {format_node_ref(node)}{kind}{loc_str}")
        lines.append("")
        lines.append("EDGES:")
        node_map = {n.id: n for n in self.nodes}
        for edge, tag in zip(self.edges, self.edge_tags, strict=False):
            src_ref = (
                format_node_ref(node_map[edge.source])
                if edge.source in node_map
                else edge.source
            )
            tgt_ref = (
                format_node_ref(node_map[edge.target])
                if edge.target in node_map
                else edge.target
            )
            rel = edge.relation or "relates_to"
            lines.append(f"- {src_ref} --{rel} [{tag}]--> {tgt_ref}")
        return "\n".join(lines)


def _node_location(node: Node) -> str | None:
    loc = node.metadata.get("source_location") or node.metadata.get("location")
    if loc is not None and str(loc).strip():
        return str(loc).strip()
    line = node.metadata.get("line") or node.metadata.get("lineno")
    if line is not None and str(line).strip():
        return f"L{line}"
    return None


def format_node_ref(node: Node) -> str:
    """Format a node as ``file:symbol`` when file info exists, else its label or id."""
    symbol = (node.label or node.id).strip()
    if node.file:
        clean_file = node.file.replace("\\", "/").strip()
        if symbol and symbol != clean_file and Path(clean_file).name != symbol:
            return f"{clean_file}:{symbol}"
        return clean_file
    return symbol or node.id


def extract_edge_confidence(edge: Edge) -> EdgeConfidence:
    """Extract normalized ``EXTRACTED`` / ``INFERRED`` / ``AMBIGUOUS`` tag from an edge."""
    for key in ("confidence", "tag", "origin", "_origin"):
        raw = edge.metadata.get(key)
        if isinstance(raw, str):
            upper = raw.strip().upper()
            if upper in _KNOWN_EDGE_CONFIDENCE:
                return upper  # type: ignore[return-value]
    if edge.context:
        upper_ctx = edge.context.upper()
        for tag in ("EXTRACTED", "INFERRED", "AMBIGUOUS"):
            if tag in upper_ctx:
                return tag  # type: ignore[return-value]
    return "AMBIGUOUS"


def compute_in_degrees(graph: GraphData) -> dict[str, int]:
    """Return direct incoming edge count per node id."""
    in_degree: dict[str, int] = {node.id: 0 for node in graph.nodes}
    for edge in graph.edges:
        if edge.target in in_degree:
            in_degree[edge.target] += 1
        else:
            in_degree[edge.target] = 1
        in_degree.setdefault(edge.source, 0)
    return in_degree


def compute_blast_radius(graph: GraphData) -> dict[str, int]:
    """Return reverse-reachable dependent node count (always >= direct in-degree)."""
    reverse_adj: dict[str, set[str]] = defaultdict(set)
    node_ids: set[str] = {node.id for node in graph.nodes}
    for edge in graph.edges:
        node_ids.add(edge.source)
        node_ids.add(edge.target)
        if edge.source != edge.target:
            reverse_adj[edge.target].add(edge.source)

    blast: dict[str, int] = {}
    for nid in node_ids:
        visited: set[str] = set()
        queue: deque[str] = deque(reverse_adj.get(nid, ()))
        while queue:
            caller = queue.popleft()
            if caller in visited or caller == nid:
                continue
            visited.add(caller)
            for upstream in reverse_adj.get(caller, ()):
                if upstream not in visited and upstream != nid:
                    queue.append(upstream)
        blast[nid] = len(visited)
    return blast


def _is_test_node(node: Node) -> bool:
    file_path = (node.file or "").replace("\\", "/").lower()
    parts = Path(file_path).parts if file_path else ()
    name = Path(file_path).name if file_path else ""
    if "tests" in parts or "test" in parts or name.startswith("test_") or name.endswith("_test.py"):
        return True
    label = (node.label or "").lower()
    return label.startswith("test_")


def _entry_score(node: Node, in_deg: int, out_deg: int, project_type: str | None) -> int:
    if _is_test_node(node):
        return -1
    if out_deg == 0 and in_deg > 0:
        return 0
    score = 0
    haystack = " ".join(
        part
        for part in (node.file or "", node.label or "", node.id, node.kind or "")
        if part
    ).lower()
    for keyword, weight in _ENTRY_KEYWORD_SCORES:
        if keyword in haystack:
            score += weight
    if in_deg == 0 and out_deg > 0:
        score += 3
    if project_type == "cli" and ("command" in haystack or "cli/" in haystack):
        score += 4
    if project_type in {"web_app", "api"} and any(
        tok in haystack for tok in ("route", "endpoint", "controller", "handler", "view")
    ):
        score += 4
    if project_type == "ml_ai" and any(
        tok in haystack for tok in ("infer", "predict", "forward", "train", "model")
    ):
        score += 4
    # Penalize pure module/file-level wrapper nodes when function nodes exist, slightly.
    if node.kind and node.kind.lower() in {"function", "method", "endpoint", "route"}:
        score += 2
    return score


def identify_entry_points(
    graph: GraphData,
    project_type: str | None = None,
    *,
    limit: int = 25,
) -> list[Node]:
    """Identify and rank likely entry-point nodes in ``graph``."""
    in_degrees = compute_in_degrees(graph)
    out_degrees: dict[str, int] = defaultdict(int)
    for edge in graph.edges:
        out_degrees[edge.source] += 1

    scored: list[tuple[int, int, str, Node]] = []
    for node in graph.nodes:
        ind = in_degrees.get(node.id, 0)
        outd = out_degrees.get(node.id, 0)
        score = _entry_score(node, ind, outd, project_type)
        if score > 0:
            scored.append((score, outd, format_node_ref(node), node))

    if not scored:
        # Fallback: pick non-test nodes with highest outgoing connectivity.
        for node in graph.nodes:
            if _is_test_node(node):
                continue
            outd = out_degrees.get(node.id, 0)
            scored.append((outd, outd, format_node_ref(node), node))

    scored.sort(key=lambda item: (-item[0], -item[1], item[2]))
    seen_refs: set[str] = set()
    selected: list[Node] = []
    for _, _, ref, node in scored:
        if ref in seen_refs:
            continue
        seen_refs.add(ref)
        selected.append(node)
        if len(selected) >= limit:
            break
    return selected


def _build_call_chain(
    entry_node_id: str,
    node_map: dict[str, Node],
    outgoing: dict[str, list[Edge]],
    *,
    max_hops: int = 5,
) -> list[str]:
    """Trace a deterministic primary call path starting from ``entry_node_id``."""
    if entry_node_id not in node_map:
        return [entry_node_id]
    chain: list[str] = [format_node_ref(node_map[entry_node_id])]
    visited: set[str] = {entry_node_id}
    current = entry_node_id
    for _ in range(max_hops):
        candidates = [
            e for e in outgoing.get(current, ()) if e.target in node_map and e.target not in visited
        ]
        if not candidates:
            break
        candidates.sort(
            key=lambda e: (
                0 if extract_edge_confidence(e) == "EXTRACTED" else 1,
                0 if (e.relation or "").lower() == "calls" else 1,
                format_node_ref(node_map[e.target]),
            )
        )
        nxt = candidates[0].target
        visited.add(nxt)
        chain.append(format_node_ref(node_map[nxt]))
        current = nxt
    return chain


def slice_subgraph(
    graph: GraphData,
    entry_node_id: str,
    *,
    max_depth: int = 3,
    max_nodes: int = 40,
    blast_radius_map: dict[str, int] | None = None,
) -> SubgraphSlice:
    """Slice a bounded directed subgraph reachable from ``entry_node_id``."""
    node_map: dict[str, Node] = {n.id: n for n in graph.nodes}
    outgoing: dict[str, list[Edge]] = defaultdict(list)
    for edge in graph.edges:
        outgoing[edge.source].append(edge)

    blast_map = blast_radius_map if blast_radius_map is not None else compute_blast_radius(graph)
    visited: set[str] = set()
    ordered_ids: list[str] = []
    truncated = False

    if entry_node_id in node_map:
        queue: deque[tuple[str, int]] = deque([(entry_node_id, 0)])
        visited.add(entry_node_id)
        while queue:
            current, depth = queue.popleft()
            ordered_ids.append(current)
            if depth >= max_depth:
                continue
            neighbors = sorted(
                (e.target for e in outgoing.get(current, ()) if e.target in node_map),
                key=lambda nid: format_node_ref(node_map[nid]),
            )
            for nxt in neighbors:
                if nxt in visited:
                    continue
                if len(visited) >= max_nodes:
                    truncated = True
                    continue
                visited.add(nxt)
                queue.append((nxt, depth + 1))

    nodes = [node_map[nid] for nid in ordered_ids]
    sliced_edges: list[Edge] = []
    edge_tags: list[EdgeConfidence] = []
    ambiguous_count = 0
    inferred_count = 0
    for edge in graph.edges:
        if edge.source in visited and edge.target in visited:
            tag = extract_edge_confidence(edge)
            sliced_edges.append(edge)
            edge_tags.append(tag)
            if tag == "AMBIGUOUS":
                ambiguous_count += 1
            elif tag == "INFERRED":
                inferred_count += 1

    entry_node = node_map.get(entry_node_id)
    entry_ref = format_node_ref(entry_node) if entry_node is not None else entry_node_id
    call_chain = _build_call_chain(entry_node_id, node_map, outgoing)

    # Blast radius for a slice uses the maximum dependent count among its nodes
    # (so high-fan-in hubs called by this entry point raise priority accurately).
    slice_blast = max((blast_map.get(nid, 0) for nid in visited), default=0)

    source_files: list[str] = []
    seen_files: set[str] = set()
    for node in nodes:
        if node.file:
            clean = node.file.replace("\\", "/")
            if clean not in seen_files:
                seen_files.add(clean)
                source_files.append(clean)

    verified_facts: list[str] = [
        f"Entry point node: {entry_ref}",
        f"Slice contains {len(nodes)} node(s) and {len(sliced_edges)} directed edge(s).",
    ]
    for edge, tag in zip(sliced_edges[:10], edge_tags[:10], strict=False):
        src_ref = format_node_ref(node_map[edge.source])
        tgt_ref = format_node_ref(node_map[edge.target])
        rel = edge.relation or "relates_to"
        verified_facts.append(f"{src_ref} --{rel} [{tag}]--> {tgt_ref}")
    if len(sliced_edges) > 10:
        verified_facts.append(f"... plus {len(sliced_edges) - 10} additional edge(s) in slice.")

    extra_warnings: list[str] = []
    if truncated:
        extra_warnings.append(
            f"Subgraph slice for '{entry_ref}' was truncated at {max_nodes} nodes."
        )
    if ambiguous_count > 0:
        extra_warnings.append(
            f"Subgraph slice for '{entry_ref}' has {ambiguous_count} AMBIGUOUS edge(s)."
        )
    if inferred_count > 0:
        extra_warnings.append(
            f"Subgraph slice for '{entry_ref}' has {inferred_count} INFERRED edge(s)."
        )

    return SubgraphSlice(
        entry_node_id=entry_node_id,
        entry_point=entry_ref,
        nodes=nodes,
        edges=sliced_edges,
        edge_tags=edge_tags,
        call_chain=call_chain,
        verified_graph_facts=verified_facts,
        source_files=source_files,
        blast_radius=slice_blast,
        truncated=truncated,
        ambiguous_edge_count=ambiguous_count,
        inferred_edge_count=inferred_count,
        extra_warnings=extra_warnings,
    )


def _read_manifest_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[:200_000]
    except OSError:
        return ""


def _detect_languages(manifest_files: list[str], graph: GraphData) -> list[str]:
    langs: set[str] = set()
    for node in graph.nodes:
        if node.file:
            ext = Path(node.file).suffix.lower()
            lang = _EXT_TO_LANGUAGE.get(ext)
            if lang:
                langs.add(lang)
    manifest_set = set(manifest_files)
    if manifest_set & {"pyproject.toml", "requirements.txt", "setup.py", "setup.cfg", "Pipfile"}:
        langs.add("Python")
    if "package.json" in manifest_set:
        langs.add("JavaScript")
    if "Cargo.toml" in manifest_set:
        langs.add("Rust")
    if "go.mod" in manifest_set:
        langs.add("Go")
    if manifest_set & {"pom.xml", "build.gradle", "build.gradle.kts"}:
        langs.add("Java")
    if "Gemfile" in manifest_set:
        langs.add("Ruby")
    if "composer.json" in manifest_set:
        langs.add("PHP")
    if "pubspec.yaml" in manifest_set:
        langs.add("Dart")
    return sorted(langs)


def _detect_domains(manifest_blob: str, graph: GraphData) -> list[str]:
    """Infer functional domains from manifests and graph node paths/labels/ids."""
    chunks = [manifest_blob]
    for node in graph.nodes[:500]:
        parts = [p for p in (node.file, node.label, node.id) if p]
        if parts:
            # Split path/snake_case separators so word-boundary regexes match reliably.
            chunks.append(re.sub(r"[/\\._-]+", " ", " ".join(parts).lower()))
    haystack = " ".join(chunks)
    domains: list[str] = []
    for domain, patterns in _DOMAIN_PATTERNS.items():
        if any(re.search(pat, haystack, re.IGNORECASE) for pat in patterns):
            domains.append(domain)
    return domains


def classify_project(repo_path: Path, graph: GraphData) -> ProjectProfile:
    """Fingerprint project type, languages, frameworks, manifests, and entry points."""
    manifest_files: list[str] = []
    combined_chunks: list[str] = []
    has_cli_script = False

    for name in _MANIFEST_NAMES:
        candidate = repo_path / name
        if candidate.is_file():
            manifest_files.append(name)
            text = _read_manifest_text(candidate)
            combined_chunks.append(text)
            if name == "pyproject.toml" and "[project.scripts]" in text:
                has_cli_script = True
            if name == "package.json":
                try:
                    pkg = json.loads(text)
                    if isinstance(pkg, dict) and pkg.get("bin"):
                        has_cli_script = True
                except json.JSONDecodeError:
                    pass

    manifest_blob = "\n".join(combined_chunks).lower()
    frameworks: list[str] = []
    category_hits: dict[str, int] = defaultdict(int)
    for fw_name, fw_category, patterns in _FRAMEWORK_RULES:
        if any(re.search(pat, manifest_blob, re.IGNORECASE) for pat in patterns):
            frameworks.append(fw_name)
            category_hits[fw_category] += 1

    if has_cli_script:
        category_hits["cli"] += 2

    # Incorporate gentle hints from graph node names/paths.
    path_blob = " ".join((n.file or "").lower() for n in graph.nodes[:500])
    if any(tok in path_blob for tok in ("/routes/", "/views/", "/pages/", "/templates/")):
        category_hits["web_app"] += 1
    if any(tok in path_blob for tok in ("/api/", "/endpoints/", "/controllers/")):
        category_hits["api"] += 1
    if any(tok in path_blob for tok in ("/cli/", "cli.py", "commands/")):
        category_hits["cli"] += 1
    if any(tok in path_blob for tok in ("/train", "/inference", "/models/", "notebook")):
        category_hits["ml_ai"] += 1
    if any(tok in path_blob for tok in ("/screens/", "/activities/", "/ios/", "/android/")):
        category_hits["mobile_app"] += 1

    active_categories = [cat for cat, count in category_hits.items() if count > 0]
    project_type: Literal["web_app", "api", "mobile_app", "cli", "ml_ai", "library", "hybrid"]
    if not active_categories:
        project_type = "library"
    elif len(active_categories) == 1:
        project_type = active_categories[0]  # type: ignore[assignment]
    else:
        ranked = sorted(category_hits.items(), key=lambda kv: (-kv[1], kv[0]))
        if ranked[0][1] >= ranked[1][1] + 2:
            project_type = ranked[0][0]  # type: ignore[assignment]
        else:
            project_type = "hybrid"

    languages = _detect_languages(manifest_files, graph)
    domains = _detect_domains(manifest_blob, graph)
    entry_nodes = identify_entry_points(graph, project_type=project_type)
    entry_points = [format_node_ref(node) for node in entry_nodes]

    return ProjectProfile(
        project_type=project_type,
        languages=languages,
        frameworks=frameworks,
        manifest_files=manifest_files,
        entry_points=entry_points,
        domains=domains,
    )


def _hybrid_candidate_types(profile: ProjectProfile) -> list[str]:
    fw_lower = " ".join(profile.frameworks).lower()
    candidate_types: list[str] = []
    if any(k in fw_lower for k in ("django", "flask", "next.js", "react", "vue", "rails")):
        candidate_types.append("web_app")
    if any(k in fw_lower for k in ("fastapi", "express", "nestjs", "gin", "axum", "spring")):
        candidate_types.append("api")
    if any(
        k in fw_lower
        for k in (
            "flutter",
            "react native",
            "expo",
            "swiftui",
            "uikit",
            "jetpack compose",
            "android sdk",
        )
    ):
        candidate_types.append("mobile_app")
    if any(k in fw_lower for k in ("typer", "click", "commander", "cobra", "clap")):
        candidate_types.append("cli")
    if any(
        k in fw_lower
        for k in (
            "pytorch",
            "tensorflow",
            "scikit-learn",
            "transformers",
            "langchain",
            "openai",
            "anthropic",
        )
    ):
        candidate_types.append("ml_ai")
    return candidate_types or ["api", "cli"]


def _append_unique(target: list[str], items: list[str]) -> None:
    seen = set(target)
    for item in items:
        if item not in seen:
            seen.add(item)
            target.append(item)


def generate_scoped_checklist(
    profile: ProjectProfile,
    track: AuditTrack = "all",
) -> tuple[list[str], list[str]]:
    """Return ``(security_categories, logic_bug_categories)`` tailored to ``profile``."""
    candidate_types = (
        _hybrid_candidate_types(profile)
        if profile.project_type == "hybrid"
        else [profile.project_type]
    )

    security_categories: list[str] = []
    if track in ("security", "all"):
        for ctype in candidate_types:
            _append_unique(
                security_categories,
                _SECURITY_CHECKLISTS.get(ctype, _SECURITY_CHECKLISTS["library"]),
            )
        for domain in profile.domains:
            _append_unique(security_categories, _DOMAIN_SECURITY_CHECKS.get(domain, []))

    logic_bug_categories: list[str] = []
    if track in ("bugs", "all"):
        for ctype in candidate_types:
            _append_unique(
                logic_bug_categories,
                _LOGIC_BUG_CHECKLISTS.get(ctype, _LOGIC_BUG_CHECKLISTS["library"]),
            )
        for domain in profile.domains:
            _append_unique(logic_bug_categories, _DOMAIN_LOGIC_CHECKS.get(domain, []))

    return security_categories, logic_bug_categories


detect_entry_points = identify_entry_points
slice_entry_subgraph = slice_subgraph

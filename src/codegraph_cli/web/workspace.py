"""Workspace manager for projects loaded through the OpenScanner web interface."""

from __future__ import annotations

import json
import re
import secrets
import shutil
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from codegraph_cli.core.config import Settings
from codegraph_cli.core.exceptions import CodeGraphError, ProjectValidationError
from codegraph_cli.core.orchestrator import CodeGraphOrchestrator
from codegraph_cli.core.validator import ProjectValidator, ValidationReport
from codegraph_cli.integrations.graph.parser import (
    GRAPH_JSON_NAME,
    GRAPH_REPORT_NAME,
    parse_graph_json,
    parse_graph_report,
)

_MAX_CANVAS_NODES = 110
_MAX_CANVAS_EDGES = 260
_MAX_SYMBOL_LIST = 2000
_SLUG_RE = re.compile(r"[^a-zA-Z0-9_-]+")

_SAMPLE_PROJECT_FILES: dict[str, str] = {
    "pyproject.toml": (
        "[project]\n"
        'name = "tasks-demo"\n'
        'version = "0.1.0"\n'
        'description = "Tiny task tracker sample for exploring OpenScanner."\n'
        'requires-python = ">=3.11"\n'
    ),
    "README.md": (
        "# tasks-demo\n\n"
        "A tiny 3-module Python task tracker created so beginners can explore how "
        "OpenScanner maps files, functions, and dependencies.\n"
    ),
    "models.py": (
        '"""Data model for tasks."""\n\n'
        "from dataclasses import dataclass\n\n\n"
        "@dataclass\n"
        "class Task:\n"
        '    """Represents a single task item."""\n\n'
        "    id: int\n"
        "    title: str\n"
        "    done: bool = False\n\n"
        "    def complete(self) -> None:\n"
        '        """Mark the task as finished."""\n'
        "        self.done = True\n"
    ),
    "store.py": (
        '"""In-memory task storage helpers."""\n\n'
        "from models import Task\n\n\n"
        "class TaskStore:\n"
        '    """Stores and retrieves tasks during a session."""\n\n'
        "    def __init__(self) -> None:\n"
        "        self._items: dict[int, Task] = {}\n"
        "        self._next_id = 1\n\n"
        "    def add(self, title: str) -> Task:\n"
        "        task = Task(id=self._next_id, title=title.strip())\n"
        "        self._items[task.id] = task\n"
        "        self._next_id += 1\n"
        "        return task\n\n"
        "    def mark_done(self, task_id: int) -> Task | None:\n"
        "        task = self._items.get(task_id)\n"
        "        if task is None:\n"
        "            return None\n"
        "        task.complete()\n"
        "        return task\n\n"
        "    def list_all(self) -> list[Task]:\n"
        "        return list(self._items.values())\n"
    ),
    "formatter.py": (
        '"""Human-readable formatting for task lists."""\n\n'
        "from models import Task\n\n\n"
        "def format_task(task: Task) -> str:\n"
        '    status = "[x]" if task.done else "[ ]"\n'
        '    return f"{status} #{task.id} {task.title}"\n\n\n'
        "def format_summary(tasks: list[Task]) -> str:\n"
        "    if not tasks:\n"
        '        return "No tasks yet."\n'
        "    lines = [format_task(task) for task in tasks]\n"
        "    completed = sum(1 for task in tasks if task.done)\n"
        '    lines.append(f"Done: {completed}/{len(tasks)}")\n'
        '    return "\\n".join(lines)\n'
    ),
    "app.py": (
        '"""Entry point tying TaskStore and formatter together."""\n\n'
        "from formatter import format_summary\n"
        "from store import TaskStore\n\n\n"
        "class TaskApp:\n"
        '    """High-level coordinator for adding, completing, and printing tasks."""\n\n'
        "    def __init__(self, store: TaskStore | None = None) -> None:\n"
        "        self.store = store or TaskStore()\n\n"
        "    def create(self, title: str) -> str:\n"
        "        task = self.store.add(title)\n"
        '        return f"Added #{task.id}: {task.title}"\n\n'
        "    def finish(self, task_id: int) -> str:\n"
        "        task = self.store.mark_done(task_id)\n"
        "        if task is None:\n"
        '            return f"Task #{task_id} not found."\n'
        '        return f"Finished #{task.id}: {task.title}"\n\n'
        "    def dashboard(self) -> str:\n"
        "        return format_summary(self.store.list_all())\n"
    ),
}


class WebProjectRecord(BaseModel):
    """Metadata stored for each project loaded in the web workspace."""

    id: str
    name: str
    source_kind: Literal["upload", "local", "sample"]
    repo_path: str
    managed_dir: str | None = None
    created_at: float = Field(default_factory=time.time)
    last_built_at: float | None = None
    node_count: int = 0
    edge_count: int = 0
    community_count: int = 0
    file_count: int = 0
    validation: ValidationReport


class WebWorkspaceManager:
    """Persists registered web projects and coordinates OpenScanner operations."""

    def __init__(
        self,
        settings: Settings,
        *,
        orchestrator: CodeGraphOrchestrator | None = None,
        validator: ProjectValidator | None = None,
    ) -> None:
        self.settings = settings
        self.orchestrator = orchestrator or CodeGraphOrchestrator(settings=settings)
        self.validator = validator or ProjectValidator()
        self.root_dir = settings.cache_dir / "_web_projects"
        self.uploads_dir = self.root_dir / "uploads"
        self.registry_path = self.root_dir / "registry.json"
        self._lock = threading.RLock()
        self._projects: dict[str, WebProjectRecord] = {}
        self._load_registry()

    def _load_registry(self) -> None:
        with self._lock:
            if not self.registry_path.is_file():
                self._projects = {}
                return
            try:
                raw = json.loads(self.registry_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                self._projects = {}
                return
            if not isinstance(raw, dict):
                self._projects = {}
                return
            loaded: dict[str, WebProjectRecord] = {}
            for pid, payload in raw.items():
                if not isinstance(payload, dict):
                    continue
                try:
                    record = WebProjectRecord.model_validate(payload)
                except Exception:
                    continue
                if Path(record.repo_path).is_dir():
                    loaded[pid] = record
            self._projects = loaded

    def _save_registry(self) -> None:
        self.root_dir.mkdir(parents=True, exist_ok=True)
        serialized = {pid: rec.model_dump() for pid, rec in self._projects.items()}
        tmp_path = self.registry_path.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(serialized, indent=2), encoding="utf-8")
        tmp_path.replace(self.registry_path)

    def _new_id(self, name: str) -> str:
        slug = _SLUG_RE.sub("-", Path(name).stem.lower()).strip("-")[:24] or "project"
        return f"{slug}-{secrets.token_hex(4)}"

    def list_projects(self) -> list[WebProjectRecord]:
        with self._lock:
            return sorted(
                self._projects.values(),
                key=lambda item: item.created_at,
                reverse=True,
            )

    def get_project(self, project_id: str) -> WebProjectRecord:
        with self._lock:
            record = self._projects.get(project_id)
        if record is None:
            raise CodeGraphError(f"Project '{project_id}' was not found.")
        return record

    def _has_graph(self, repo_path: Path) -> bool:
        cache_dir = self.orchestrator.cache_path(repo_path)
        return (cache_dir / GRAPH_JSON_NAME).is_file() and (cache_dir / GRAPH_REPORT_NAME).is_file()

    def project_summary(self, record: WebProjectRecord) -> dict[str, Any]:
        repo_path = Path(record.repo_path)
        data = record.model_dump()
        data["built"] = self._has_graph(repo_path)
        data["cache_path"] = str(self.orchestrator.cache_path(repo_path))
        return data

    def register_zip_upload(self, zip_path: Path, original_name: str) -> WebProjectRecord:
        clean_name = Path(original_name).name or "project.zip"
        project_id = self._new_id(clean_name)
        managed_dir = self.uploads_dir / project_id
        project_root, report = self.validator.validate_and_extract_zip(
            zip_path,
            managed_dir,
            source_name=clean_name,
        )
        display_name = project_root.name if project_root != managed_dir else Path(clean_name).stem
        record = WebProjectRecord(
            id=project_id,
            name=display_name or Path(clean_name).stem or "project",
            source_kind="upload",
            repo_path=str(project_root.resolve()),
            managed_dir=str(managed_dir.resolve()),
            validation=report,
        )
        with self._lock:
            self._projects[project_id] = record
            self._save_registry()
        return record

    def validate_local_folder(self, raw_path: str) -> ValidationReport:
        cleaned = raw_path.strip().strip('"').strip("'")
        if not cleaned:
            raise ProjectValidationError(
                "Enter a folder path to check.",
                report={"valid": False, "reasons": ["Folder path is empty."]},
            )
        target = Path(cleaned).expanduser()
        return self.validator.validate_project_dir(target, source_name=target.name or cleaned)

    def register_local_folder(self, raw_path: str) -> WebProjectRecord:
        cleaned = raw_path.strip().strip('"').strip("'")
        if not cleaned:
            raise ProjectValidationError(
                "Enter a local project folder path.",
                report={"valid": False, "reasons": ["Folder path is empty."]},
            )
        target = Path(cleaned).expanduser().resolve()
        report = self.validator.validate_project_dir(target, source_name=target.name or cleaned)
        if not report.valid:
            raise ProjectValidationError(report.summary, report=report.model_dump())

        with self._lock:
            for existing in self._projects.values():
                if existing.source_kind == "local" and Path(existing.repo_path) == target:
                    existing.validation = report
                    self._save_registry()
                    return existing

            project_id = self._new_id(target.name or "local")
            record = WebProjectRecord(
                id=project_id,
                name=target.name or str(target),
                source_kind="local",
                repo_path=str(target),
                managed_dir=None,
                validation=report,
            )
            self._projects[project_id] = record
            self._save_registry()
            return record

    def create_sample_project(self) -> WebProjectRecord:
        with self._lock:
            for existing in self._projects.values():
                if existing.source_kind == "sample" and Path(existing.repo_path).is_dir():
                    return existing

        project_id = self._new_id("tasks-demo")
        managed_dir = self.uploads_dir / project_id
        project_root = managed_dir / "tasks-demo"
        project_root.mkdir(parents=True, exist_ok=True)
        for rel_name, content in _SAMPLE_PROJECT_FILES.items():
            (project_root / rel_name).write_text(content, encoding="utf-8")

        report = self.validator.validate_project_dir(project_root, source_name="tasks-demo")
        if not report.valid:
            shutil.rmtree(managed_dir, ignore_errors=True)
            raise ProjectValidationError(report.summary, report=report.model_dump())

        record = WebProjectRecord(
            id=project_id,
            name="tasks-demo",
            source_kind="sample",
            repo_path=str(project_root.resolve()),
            managed_dir=str(managed_dir.resolve()),
            validation=report,
        )
        with self._lock:
            self._projects[project_id] = record
            self._save_registry()
        return record

    def build_project(
        self,
        project_id: str,
        *,
        update: bool = False,
    ) -> dict[str, Any]:
        record = self.get_project(project_id)
        repo_path = Path(record.repo_path)
        # Use deterministic AST-only extraction (`update .`) in the web app
        # so beginners can scan repos containing README.md/docs without LLM API errors.
        result = self.orchestrator.build(repo_path, update=True, no_viz=True)

        node_count = result.graph.node_count if result.graph else 0
        edge_count = result.graph.edge_count if result.graph else 0
        communities: set[str] = set()
        files: set[str] = set()
        if result.graph:
            for node in result.graph.nodes:
                if node.community is not None:
                    communities.add(str(node.community))
                if node.file:
                    files.add(node.file)

        with self._lock:
            record.last_built_at = time.time()
            record.node_count = node_count
            record.edge_count = edge_count
            record.community_count = len(communities)
            record.file_count = len(files)
            self._projects[project_id] = record
            self._save_registry()

        return {
            "project": self.project_summary(record),
            "stdout": result.stdout,
            "update": update,
            "graph": self.get_graph_payload(project_id),
        }

    def get_graph_payload(self, project_id: str) -> dict[str, Any]:
        record = self.get_project(project_id)
        repo_path = Path(record.repo_path)
        cache_dir = self.orchestrator.cache_path(repo_path)
        graph_path = cache_dir / GRAPH_JSON_NAME
        report_path = cache_dir / GRAPH_REPORT_NAME

        if not graph_path.is_file():
            return {
                "built": False,
                "stats": {
                    "node_count": 0,
                    "edge_count": 0,
                    "community_count": 0,
                    "file_count": 0,
                },
                "top_hubs": [],
                "files": [],
                "symbols": [],
                "canvas_nodes": [],
                "canvas_edges": [],
                "report_markdown": "",
                "truncated_canvas": False,
                "truncated_symbols": False,
            }

        graph = parse_graph_json(graph_path)
        report_text = parse_graph_report(report_path).raw_text if report_path.is_file() else ""

        in_deg: Counter[str] = Counter()
        out_deg: Counter[str] = Counter()
        for edge in graph.edges:
            out_deg[edge.source] += 1
            in_deg[edge.target] += 1

        file_counts: Counter[str] = Counter()
        communities: set[str] = set()
        node_entries: list[dict[str, Any]] = []

        for node in graph.nodes:
            total_deg = in_deg[node.id] + out_deg[node.id]
            comm_str = str(node.community) if node.community is not None else None
            if comm_str is not None:
                communities.add(comm_str)
            if node.file:
                file_counts[node.file] += 1
            node_entries.append(
                {
                    "id": node.id,
                    "label": node.label or node.id,
                    "kind": node.kind or node.metadata.get("file_type") or "symbol",
                    "file": node.file or "",
                    "community": comm_str,
                    "in_degree": in_deg[node.id],
                    "out_degree": out_deg[node.id],
                    "degree": total_deg,
                }
            )

        node_entries.sort(key=lambda item: (-item["degree"], item["label"].lower()))

        canvas_nodes = node_entries[:_MAX_CANVAS_NODES]
        canvas_ids = {item["id"] for item in canvas_nodes}
        canvas_edges: list[dict[str, Any]] = []
        for edge in graph.edges:
            if (
                edge.source in canvas_ids
                and edge.target in canvas_ids
                and edge.source != edge.target
            ):
                canvas_edges.append(
                    {
                        "source": edge.source,
                        "target": edge.target,
                        "relation": edge.relation or "",
                        "context": edge.context or "",
                    }
                )
                if len(canvas_edges) >= _MAX_CANVAS_EDGES:
                    break

        files = [
            {"path": path, "symbol_count": count}
            for path, count in sorted(file_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ]

        return {
            "built": True,
            "stats": {
                "node_count": graph.node_count,
                "edge_count": graph.edge_count,
                "community_count": len(communities),
                "file_count": len(file_counts),
            },
            "top_hubs": node_entries[:12],
            "files": files[:200],
            "symbols": node_entries[:_MAX_SYMBOL_LIST],
            "canvas_nodes": canvas_nodes,
            "canvas_edges": canvas_edges,
            "report_markdown": report_text,
            "truncated_canvas": len(node_entries) > _MAX_CANVAS_NODES,
            "truncated_symbols": len(node_entries) > _MAX_SYMBOL_LIST,
        }

    def ask_project(self, project_id: str, question: str, *, raw: bool = False) -> dict[str, Any]:
        clean_q = question.strip()
        if not clean_q:
            raise CodeGraphError("Type a question about the project first.")
        record = self.get_project(project_id)
        response = self.orchestrator.ask(Path(record.repo_path), clean_q, raw=raw)
        return {
            "question": clean_q,
            "raw": raw,
            "raw_output": response.subgraph.raw_output,
            "explanation": response.explanation,
        }

    def trace_project_path(
        self,
        project_id: str,
        source: str,
        target: str,
        *,
        raw: bool = False,
    ) -> dict[str, Any]:
        clean_src = source.strip()
        clean_dst = target.strip()
        if not clean_src or not clean_dst:
            raise CodeGraphError("Pick both a starting symbol and a target symbol.")
        record = self.get_project(project_id)
        response = self.orchestrator.trace_path(
            Path(record.repo_path),
            clean_src,
            clean_dst,
            raw=raw,
        )
        return {
            "source": clean_src,
            "target": clean_dst,
            "raw": raw,
            "raw_output": response.subgraph.raw_output,
            "hops": parse_path_hops(response.subgraph.raw_output),
            "explanation": response.explanation,
        }

    def delete_project(self, project_id: str) -> dict[str, Any]:
        with self._lock:
            record = self._projects.pop(project_id, None)
            if record is None:
                raise CodeGraphError(f"Project '{project_id}' was not found.")
            self._save_registry()

        repo_path = Path(record.repo_path)
        cache_result = self.orchestrator.clean_cache(repo_path)

        # Only delete managed upload/sample directories, NEVER a user's local folder.
        removed_workspace = False
        if record.managed_dir:
            managed = Path(record.managed_dir).resolve()
            if managed.is_relative_to(self.uploads_dir.resolve()) and managed.exists():
                shutil.rmtree(managed, ignore_errors=True)
                removed_workspace = True

        return {
            "deleted": True,
            "id": project_id,
            "cache_removed": cache_result.removed,
            "workspace_removed": removed_workspace,
        }


_HOP_SPLIT_RE = re.compile(r"\s+--(?P<relation>[^>]+?)-->\s+")


def parse_path_hops(raw_output: str) -> list[dict[str, str]]:
    """Extract structured ``source -> relation -> target`` hops from graph path text.

    Supports both multi-line output (one hop per line) and single-line chained output
    such as ``TaskApp --uses [INFERRED]--> TaskStore --uses [INFERRED]--> Task``.
    """
    hops: list[dict[str, str]] = []
    for line in raw_output.splitlines():
        if "--" not in line or "-->" not in line:
            continue
        parts = _HOP_SPLIT_RE.split(line.strip())
        # split returns [node0, rel0, node1, rel1, node2, ...]
        if len(parts) < 3 or len(parts) % 2 == 0:
            continue
        for idx in range(0, len(parts) - 2, 2):
            source = parts[idx].strip()
            relation = parts[idx + 1].strip()
            target = parts[idx + 2].strip()
            if source and relation and target:
                hops.append({"source": source, "relation": relation, "target": target})
    return hops

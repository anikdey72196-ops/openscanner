"""Workflow coordinator connecting the Graph Adapter, Context Engine, and LLM Explainer."""

from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from codegraph_cli.context.builder import ContextBuilder
from codegraph_cli.context.prompts import AskIntent, PromptPayload, classify_ask_intent
from codegraph_cli.core.config import Settings, load_settings
from codegraph_cli.core.exceptions import GraphError
from codegraph_cli.integrations.graph import chronicle
from codegraph_cli.integrations.graph.models import BuildResult, SubgraphResult
from codegraph_cli.integrations.graph.parser import (
    CHRONICLE_JSON_NAME,
    GRAPH_JSON_NAME,
    ensure_graph_artifacts,
    parse_graph_json,
    parse_graph_report,
)
from codegraph_cli.integrations.graph.runner import GraphRunner
from codegraph_cli.llm.explainer import ExplainerService
from codegraph_cli.llm.factory import create_llm_client


@dataclass(slots=True)
class QueryResponse:
    """Result returned by :meth:`CodeGraphOrchestrator.ask` and ``trace_path``."""

    subgraph: SubgraphResult
    explanation: str | None = None
    payload: PromptPayload | None = None


@dataclass(slots=True)
class CleanResult:
    """Result returned by :meth:`CodeGraphOrchestrator.clean_cache`."""

    target_dir: Path
    removed: bool
    all_repos: bool = False


_SRC_ATTR_RE = re.compile(r"\[src=([^\s\]]+)")
_ASK_MAX_SOURCE_FILES = 3
_ASK_MAX_SOURCE_CHARS = 2000


def _read_ask_source_excerpts(repo_path: Path, raw_subgraph: str) -> str:
    """Read up to a few small source excerpts strictly contained inside ``repo_path``."""
    root = repo_path.resolve()
    chunks: list[str] = []
    seen: set[Path] = set()
    for match in _SRC_ATTR_RE.finditer(raw_subgraph):
        rel = match.group(1).strip().strip("'\"")
        if not rel:
            continue
        candidate = (root / rel).resolve()
        try:
            rel_display = candidate.relative_to(root).as_posix()
        except ValueError:
            continue
        if candidate in seen or not candidate.is_file():
            continue
        seen.add(candidate)
        try:
            content = candidate.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        excerpt = content[:_ASK_MAX_SOURCE_CHARS]
        if len(content) > _ASK_MAX_SOURCE_CHARS:
            excerpt += "\n... [file excerpt truncated]"
        chunks.append(f"### {rel_display}\n```\n{excerpt}\n```")
        if len(chunks) >= _ASK_MAX_SOURCE_FILES:
            break
    return "\n\n".join(chunks)


class CodeGraphOrchestrator:
    """Coordinates pre-flight checks, hidden graph caching, context pruning, and LLM calls."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        runner: GraphRunner | None = None,
        context_builder: ContextBuilder | None = None,
        explainer: ExplainerService | None = None,
    ) -> None:
        self.settings = settings or load_settings()
        self.runner = runner or GraphRunner(
            executable=self.settings.graph_bin,
            timeout=self.settings.graph_timeout,
        )
        self.context_builder = context_builder or ContextBuilder(
            max_tokens=self.settings.max_context_tokens,
        )
        self._explainer = explainer

    def _get_explainer(self) -> ExplainerService:
        """Lazily construct the explainer so offline commands never require API keys."""
        if self._explainer is not None:
            return self._explainer
        client = create_llm_client(self.settings)
        self._explainer = ExplainerService(client)
        return self._explainer

    def _output_dir(self, repo_path: Path) -> Path:
        """Return the hidden background cache directory for ``repo_path``."""
        return self.settings.repo_cache_dir(repo_path)

    def cache_path(self, repo_path: Path | None = None) -> Path:
        """Return the cache directory for ``repo_path``, or the root cache dir if ``None``."""
        if repo_path is None:
            return self.settings.cache_dir
        return self._output_dir(repo_path)

    def clean_cache(self, repo_path: Path, *, all_repos: bool = False) -> CleanResult:
        """Delete cached graph artifacts for ``repo_path`` or for all cached repositories."""
        target = self.settings.cache_dir if all_repos else self._output_dir(repo_path)
        if not target.exists():
            return CleanResult(target_dir=target, removed=False, all_repos=all_repos)
        shutil.rmtree(target)
        return CleanResult(target_dir=target, removed=True, all_repos=all_repos)

    def build(
        self,
        repo_path: Path,
        *,
        update: bool = False,
        no_viz: bool = False,
        track: bool = False,
    ) -> BuildResult:
        """Build or update the graph in the background cache without cluttering ``repo_path``."""
        self.runner.ensure_available()
        output_dir = self._output_dir(repo_path)
        result = self.runner.build(
            repo_path,
            update=update,
            no_viz=no_viz,
            output_dir=output_dir,
        )

        if result.graph_path.is_file():
            result.graph = parse_graph_json(result.graph_path)
            if track:
                log_path, report = self.chronicle_record(
                    repo_path,
                    graph_path=result.graph_path,
                )
                result.chronicle_path = log_path
                result.chronicle_report = report
        if result.report_path.is_file():
            result.report = parse_graph_report(result.report_path)
        return result

    def refresh_files(
        self,
        repo_path: Path,
        paths: list[Path],
        *,
        no_viz: bool = True,
    ) -> BuildResult:
        """Incrementally refresh the cached graph for modified repository ``paths``."""
        self.runner.ensure_available()
        output_dir = self._output_dir(repo_path)
        result = self.runner.refresh_files(
            repo_path,
            paths,
            no_viz=no_viz,
            output_dir=output_dir,
        )
        if result.graph_path.is_file():
            result.graph = parse_graph_json(result.graph_path)
        if result.report_path.is_file():
            result.report = parse_graph_report(result.report_path)
        return result

    def chronicle_path(self, repo_path: Path) -> Path:
        """Return ``chronicle.json`` path inside the repo's external cache directory."""
        return self._output_dir(repo_path) / CHRONICLE_JSON_NAME

    def _load_graph_dict(self, graph_path: Path) -> dict[str, Any]:
        if not graph_path.is_file():
            raise GraphError(f"Graph file not found: {graph_path}")
        try:
            payload = json.loads(graph_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise GraphError(f"Failed to parse graph JSON at {graph_path}: {exc}") from exc
        if not isinstance(payload, dict):
            raise GraphError(f"Expected JSON object in {graph_path}.")
        return payload

    def chronicle_record(
        self,
        repo_path: Path,
        *,
        graph_path: Path | None = None,
        strategy: str = chronicle.MergeStrategy.LATEST_WRITE,
        event_time: str | None = None,
        recorded_time: str | None = None,
        commit: str | None = None,
        full_scope: bool = True,
    ) -> tuple[Path, dict[str, int]]:
        """Append a ``graph.json`` snapshot into the repo's ``chronicle.json`` log."""
        src = graph_path or (self._output_dir(repo_path) / GRAPH_JSON_NAME)
        graph_dict = self._load_graph_dict(src)
        log_path = self.chronicle_path(repo_path)
        store = chronicle.load_chronicle(log_path)
        effective_event = event_time or chronicle.git_commit_time(repo_path)
        effective_commit = commit if commit is not None else chronicle.git_head_sha(repo_path)
        report = chronicle.record(
            store,
            graph_dict,
            event_time=effective_event,
            recorded_time=recorded_time,
            strategy=strategy,
            full_scope=full_scope,
            commit=effective_commit,
        )
        chronicle.save_chronicle(log_path, store)
        return log_path, report.as_dict()

    def chronicle_summary(self, repo_path: Path) -> dict[str, Any]:
        """Return active, retired, entry, and revision counts for the repo chronicle."""
        log_path = self.chronicle_path(repo_path)
        store = chronicle.load_chronicle(log_path)
        result = chronicle.summary(store)
        result["path"] = str(log_path)
        return result

    def chronicle_snapshot(
        self,
        repo_path: Path,
        *,
        event_at: str | None = None,
        recorded_at: str | None = None,
        store: Path | None = None,
    ) -> dict[str, Any]:
        """Reconstruct the graph visible at ``(event_at, recorded_at)``."""
        if store is not None:
            if not store.is_file():
                raise GraphError(f"Chronicle SQLite store not found: {store}")
            return chronicle.snapshot_sqlite(store, event_at=event_at, recorded_at=recorded_at)
        log = chronicle.load_chronicle(self.chronicle_path(repo_path))
        return chronicle.snapshot(log, event_at=event_at, recorded_at=recorded_at)

    def chronicle_revision(
        self,
        repo_path: Path,
        sha: str,
        *,
        store: Path | None = None,
    ) -> dict[str, Any]:
        """Reconstruct the graph exactly as recorded at git commit ``sha``."""
        try:
            if store is not None:
                if not store.is_file():
                    raise GraphError(f"Chronicle SQLite store not found: {store}")
                return chronicle.at_revision_sqlite(store, sha)
            log = chronicle.load_chronicle(self.chronicle_path(repo_path))
            return chronicle.at_revision(log, sha)
        except (KeyError, ValueError) as exc:
            raise GraphError(str(exc)) from exc

    def chronicle_trace(self, repo_path: Path, selector: str) -> list[dict[str, Any]]:
        """Return evolution entries matching ``selector``."""
        log = chronicle.load_chronicle(self.chronicle_path(repo_path))
        return chronicle.trace(log, selector)

    def chronicle_proof(
        self,
        repo_path: Path,
        selector: str,
        *,
        sha: str | None = None,
        event_at: str | None = None,
        recorded_at: str | None = None,
        context: int = 0,
    ) -> list[dict[str, Any]]:
        """Return source lines backing chronicle entries matching ``selector``."""
        log = chronicle.load_chronicle(self.chronicle_path(repo_path))
        try:
            return chronicle.proof(
                log,
                selector,
                repo_root=repo_path,
                sha=sha,
                event_at=event_at,
                recorded_at=recorded_at,
                context=context,
            )
        except (KeyError, ValueError) as exc:
            raise GraphError(str(exc)) from exc

    def chronicle_pack(self, repo_path: Path, db_path: Path) -> dict[str, int]:
        """Pack the repo's ``chronicle.json`` into an indexed SQLite database."""
        log = chronicle.load_chronicle(self.chronicle_path(repo_path))
        return chronicle.pack_sqlite(log, db_path)

    def ask(
        self,
        repo_path: Path,
        question: str,
        *,
        raw: bool = False,
        intent: AskIntent | None = None,
    ) -> QueryResponse:
        """Answer a codebase question using the graph engine and optionally the LLM Explainer."""
        self.runner.ensure_available()
        output_dir = self._output_dir(repo_path)
        graph_path, report_path = ensure_graph_artifacts(repo_path, output_dir=output_dir)
        parse_graph_json(graph_path)
        report = parse_graph_report(report_path)

        subgraph = self.runner.query(repo_path, question, output_dir=output_dir)
        if raw:
            return QueryResponse(subgraph=subgraph)

        resolved_intent = intent if intent is not None else classify_ask_intent(question)
        source_context = (
            _read_ask_source_excerpts(repo_path, subgraph.raw_output)
            if resolved_intent in ("change", "debug")
            else ""
        )
        explainer = self._get_explainer()
        payload = self.context_builder.build_ask_payload(
            question,
            subgraph,
            report,
            intent=resolved_intent,
            source_context=source_context,
        )
        explanation = explainer.explain(payload)
        return QueryResponse(subgraph=subgraph, explanation=explanation, payload=payload)

    def trace_path(
        self,
        repo_path: Path,
        source: str,
        target: str,
        *,
        raw: bool = False,
    ) -> QueryResponse:
        """Trace shortest dependency path between ``source`` and ``target``."""
        self.runner.ensure_available()
        output_dir = self._output_dir(repo_path)
        graph_path, report_path = ensure_graph_artifacts(repo_path, output_dir=output_dir)
        parse_graph_json(graph_path)
        report = parse_graph_report(report_path)

        subgraph = self.runner.path(repo_path, source, target, output_dir=output_dir)
        if raw:
            return QueryResponse(subgraph=subgraph)

        explainer = self._get_explainer()
        payload = self.context_builder.build_path_payload(source, target, subgraph, report)
        explanation = explainer.explain(payload)
        return QueryResponse(subgraph=subgraph, explanation=explanation, payload=payload)

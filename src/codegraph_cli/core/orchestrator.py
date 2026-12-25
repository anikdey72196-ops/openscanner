"""Workflow coordinator connecting Graphify, Context Engine, and LLM Explainer."""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path

from codegraph_cli.context.builder import ContextBuilder
from codegraph_cli.context.prompts import PromptPayload
from codegraph_cli.core.config import Settings, load_settings
from codegraph_cli.integrations.graphify.models import BuildResult, SubgraphResult
from codegraph_cli.integrations.graphify.parser import (
    ensure_graph_artifacts,
    parse_graph_json,
    parse_graph_report,
)
from codegraph_cli.integrations.graphify.runner import GraphifyRunner
from codegraph_cli.llm.explainer import ExplainerService
from codegraph_cli.llm.openai_client import OpenAICompatibleClient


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


class CodeGraphOrchestrator:
    """Coordinates pre-flight checks, hidden graph caching, context pruning, and LLM calls."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        runner: GraphifyRunner | None = None,
        context_builder: ContextBuilder | None = None,
        explainer: ExplainerService | None = None,
    ) -> None:
        self.settings = settings or load_settings()
        self.runner = runner or GraphifyRunner(
            executable=self.settings.graphify_bin,
            timeout=self.settings.graphify_timeout,
        )
        self.context_builder = context_builder or ContextBuilder(
            max_tokens=self.settings.max_context_tokens,
        )
        self._explainer = explainer

    def _get_explainer(self) -> ExplainerService:
        """Lazily construct the explainer so offline commands never require API keys."""
        if self._explainer is not None:
            return self._explainer
        api_key = self.settings.require_llm_api_key()
        client = OpenAICompatibleClient(
            api_key=api_key,
            base_url=self.settings.llm_base_url,
            model=self.settings.llm_model,
            temperature=self.settings.llm_temperature,
            max_tokens=self.settings.llm_max_tokens,
        )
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
        if result.report_path.is_file():
            result.report = parse_graph_report(result.report_path)
        return result

    def ask(
        self,
        repo_path: Path,
        question: str,
        *,
        raw: bool = False,
    ) -> QueryResponse:
        """Answer a codebase question using Graphify and optionally the LLM Explainer."""
        self.runner.ensure_available()
        output_dir = self._output_dir(repo_path)
        graph_path, report_path = ensure_graph_artifacts(repo_path, output_dir=output_dir)
        parse_graph_json(graph_path)
        report = parse_graph_report(report_path)

        subgraph = self.runner.query(repo_path, question, output_dir=output_dir)
        if raw:
            return QueryResponse(subgraph=subgraph)

        explainer = self._get_explainer()
        payload = self.context_builder.build_ask_payload(question, subgraph, report)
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

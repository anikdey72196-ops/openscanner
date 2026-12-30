"""9-stage Security & Bug-Audit Orchestrator for ``openscanner audit``."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from codegraph_cli.context.builder import ContextBuilder
from codegraph_cli.context.prompts import DEEP_SPECIALIST_PROMPTS
from codegraph_cli.core.config import Settings, load_settings
from codegraph_cli.core.exceptions import AuditError, CodeGraphError, GraphNotBuiltError
from codegraph_cli.core.orchestrator import CodeGraphOrchestrator
from codegraph_cli.core.patcher import (
    FilePatch,
    apply_file_patch,
    parse_unified_diff,
    resolve_repo_file,
)
from codegraph_cli.integrations.graph.analysis import (
    SubgraphSlice,
    classify_project,
    compute_blast_radius,
    generate_scoped_checklist,
    identify_entry_points,
    slice_subgraph,
)
from codegraph_cli.integrations.graph.models import GraphData
from codegraph_cli.integrations.graph.parser import ensure_graph_artifacts, parse_graph_json
from codegraph_cli.llm.auditor import AuditLLMService
from codegraph_cli.llm.factory import create_llm_client
from codegraph_cli.models.audit import (
    AuditFinding,
    AuditMode,
    AuditPlan,
    AuditReport,
    AuditTarget,
    AuditTrack,
    DeepObjective,
    ProjectProfile,
    Severity,
    SpecialistRole,
)

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}

_NO_FINDINGS_NOTE = (
    "No static issues found in scanned slices. "
    "This does not prove the codebase is secure."
)
_AUTH_KEYWORDS = (
    "auth",
    "login",
    "session",
    "token",
    "otp",
    "csrf",
    "biometric",
    "idor",
    "oauth",
    "password",
    "account takeover",
)

_MAX_SOURCE_FILES_PER_SLICE = 3
_MAX_SOURCE_CHARS_PER_FILE = 4000
_MAX_PATCH_FILE_CHARS = 12000

ConfirmScanCallback = Callable[[AuditPlan], tuple[bool, AuditTrack]]
SelectFixesCallback = Callable[[list[AuditFinding]], list[str]]
ApproveFilePatchCallback = Callable[[AuditFinding, FilePatch], bool]
ProgressCallback = Callable[[str], None]


@dataclass(slots=True)
class _PlannedSlice:
    target: AuditTarget
    graph_slice: SubgraphSlice
    objective: DeepObjective | None = None


@dataclass(slots=True)
class AuditRunResult:
    """Result returned by :meth:`AuditOrchestrator.run`."""

    report: AuditReport
    aborted: bool = False
    modified_files: list[Path] | None = None
    graph_refreshed: bool = False


class AuditOrchestrator:
    """Coordinates the 9-stage graph-first Security & Bug-Audit Pipeline."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        graph_orchestrator: CodeGraphOrchestrator | None = None,
        context_builder: ContextBuilder | None = None,
        auditor: AuditLLMService | None = None,
        max_depth: int = 3,
        max_nodes_per_slice: int = 40,
        max_slices_per_track: int = 12,
        max_targets: int | None = None,
        mode: AuditMode = "standard",
    ) -> None:
        self.settings = settings or load_settings()
        self.graph_orch = graph_orchestrator or CodeGraphOrchestrator(settings=self.settings)
        self.context_builder = context_builder or ContextBuilder(
            max_tokens=self.settings.max_context_tokens
        )
        self._auditor = auditor
        self.max_depth = max_depth
        self.max_nodes_per_slice = max_nodes_per_slice
        self.max_slices_per_track = max_slices_per_track
        self.max_targets = max_targets
        self.mode: AuditMode = mode

    def _get_auditor(self) -> AuditLLMService:
        """Lazily construct the audit LLM service so ``--raw`` needs zero API keys."""
        if self._auditor is not None:
            return self._auditor
        client = create_llm_client(self.settings)
        self._auditor = AuditLLMService(client)
        return self._auditor

    # ── Stage 1: Check Graph ───────────────────────────────────────────────
    def prepare_graph(
        self,
        repo_path: Path,
        *,
        progress: ProgressCallback | None = None,
    ) -> GraphData:
        """Load existing graph artifacts or build the repository graph first."""
        output_dir = self.graph_orch.cache_path(repo_path)
        try:
            graph_path, _ = ensure_graph_artifacts(repo_path, output_dir=output_dir)
            if progress:
                progress("Loaded existing knowledge graph.")
            return parse_graph_json(graph_path)
        except GraphNotBuiltError:
            if progress:
                progress("Building knowledge graph...")
            result = self.graph_orch.build(repo_path, no_viz=True)
            if result.graph is not None:
                return result.graph
            return parse_graph_json(result.graph_path)

    # ── Stage 2: Classify Project ──────────────────────────────────────────
    def classify(self, repo_path: Path, graph: GraphData) -> ProjectProfile:
        """Fingerprint repository type, languages, frameworks, manifests, and entry points."""
        return classify_project(repo_path, graph)

    # ── Stage 3: Build Scoped Plan & Slices ────────────────────────────────
    def _build_slices_for_track(
        self,
        graph: GraphData,
        profile: ProjectProfile,
        categories: list[str],
        track_label: Literal["security", "logic_bug"],
    ) -> tuple[list[_PlannedSlice], list[str]]:
        if not categories or not graph.nodes:
            return [], []

        blast_map = compute_blast_radius(graph)
        entry_nodes = identify_entry_points(graph, project_type=profile.project_type)
        slices: list[SubgraphSlice] = [
            slice_subgraph(
                graph,
                node.id,
                max_depth=self.max_depth,
                max_nodes=self.max_nodes_per_slice,
                blast_radius_map=blast_map,
            )
            for node in entry_nodes
        ]
        # Prioritize highest blast radius first, deterministic tie-break on entry_point name.
        slices.sort(key=lambda s: (-s.blast_radius, s.entry_point))

        warnings: list[str] = []
        seen_warnings: set[str] = set()
        for sl in slices:
            for warn in sl.extra_warnings:
                if warn not in seen_warnings:
                    seen_warnings.add(warn)
                    warnings.append(warn)

        planned: list[_PlannedSlice] = []
        # Iterate highest blast-radius entry points first so tight caps still cover every category.
        for sl in slices:
            for category in categories:
                if len(planned) >= self.max_slices_per_track:
                    break
                planned.append(
                    _PlannedSlice(
                        target=AuditTarget(
                            category=category,
                            track=track_label,
                            entry_point=sl.entry_point,
                            subgraph_nodes=sl.node_ids,
                            blast_radius=sl.blast_radius,
                            truncated=sl.truncated,
                        ),
                        graph_slice=sl,
                    )
                )
            if len(planned) >= self.max_slices_per_track:
                break

        if len(categories) * len(slices) > self.max_slices_per_track:
            warnings.append(
                f"{track_label} sweep capped at {self.max_slices_per_track} slices "
                f"(out of {len(categories) * len(slices)} entry x category pairs)."
            )
        return planned, warnings

    def build_plan(
        self,
        repo_path: Path,
        graph: GraphData,
        track: AuditTrack = "all",
    ) -> tuple[AuditPlan, list[_PlannedSlice], list[_PlannedSlice]]:
        """Execute Stages 2 and 3 to construct the pre-scan :class:`AuditPlan`."""
        profile = self.classify(repo_path, graph)
        sec_categories, bug_categories = generate_scoped_checklist(profile, track=track)

        sec_planned, sec_warnings = self._build_slices_for_track(
            graph, profile, sec_categories, "security"
        )
        bug_planned, bug_warnings = self._build_slices_for_track(
            graph, profile, bug_categories, "logic_bug"
        )

        warnings = _dedupe(sec_warnings + bug_warnings)
        if self.max_targets is not None:
            total_before = len(sec_planned) + len(bug_planned)
            if total_before > self.max_targets:
                sec_planned = sec_planned[: self.max_targets]
                remaining = max(0, self.max_targets - len(sec_planned))
                bug_planned = bug_planned[:remaining]
                warnings.append(
                    f"Total audit targets capped at {self.max_targets} "
                    f"(out of {total_before} planned targets)."
                )

        all_targets = [p.target for p in sec_planned] + [p.target for p in bug_planned]
        estimated_tokens = self.context_builder.estimate_audit_tokens(all_targets)

        objectives: list[DeepObjective] = []
        if self.mode == "deep":
            objectives = self._build_deep_objectives(sec_planned, bug_planned)

        plan = AuditPlan(
            project_profile=profile,
            track=track,
            mode=self.mode,
            security_categories=sec_categories,
            logic_bug_categories=bug_categories,
            targets=all_targets,
            objectives=objectives,
            estimated_tokens=estimated_tokens,
            warnings=warnings,
        )
        return plan, sec_planned, bug_planned

    def _build_deep_objectives(
        self,
        sec_planned: list[_PlannedSlice],
        bug_planned: list[_PlannedSlice],
    ) -> list[DeepObjective]:
        """Build dependency-tracked specialist objectives kept outside LLM chat history."""
        objectives: list[DeepObjective] = []
        auth_ids_by_entry: dict[str, list[str]] = {}
        counter = 0

        for item in sec_planned:
            counter += 1
            role = _assign_specialist(item.target)
            obj_id = f"OBJ-{counter:03d}"
            deps = (
                []
                if role == "auth"
                else list(auth_ids_by_entry.get(item.target.entry_point, []))
            )
            obj = DeepObjective(
                id=obj_id,
                specialist=role,
                category=item.target.category,
                entry_point=item.target.entry_point,
                depends_on=deps,
            )
            if role == "auth":
                auth_ids_by_entry.setdefault(item.target.entry_point, []).append(obj_id)
            item.objective = obj
            objectives.append(obj)

        for item in bug_planned:
            counter += 1
            role = _assign_specialist(item.target)
            obj_id = f"OBJ-{counter:03d}"
            deps = list(auth_ids_by_entry.get(item.target.entry_point, []))
            obj = DeepObjective(
                id=obj_id,
                specialist=role,
                category=item.target.category,
                entry_point=item.target.entry_point,
                depends_on=deps,
            )
            item.objective = obj
            objectives.append(obj)

        return objectives

    def raw_dump(self, repo_path: Path, *, track: AuditTrack = "all") -> AuditPlan:
        """Zero-LLM static entry-point, classification, checklist, and blast-radius dump."""
        graph = self.prepare_graph(repo_path)
        plan, _, _ = self.build_plan(repo_path, graph, track=track)
        return plan

    # ── Source reading helper (strictly contained in repo_path) ────────────
    def _read_slice_sources(self, repo_path: Path, sl: SubgraphSlice) -> str:
        chunks: list[str] = []
        for rel in sl.source_files[:_MAX_SOURCE_FILES_PER_SLICE]:
            try:
                file_path = resolve_repo_file(repo_path, rel)
            except AuditError:
                continue
            if not file_path.is_file():
                continue
            try:
                content = file_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            excerpt = content[:_MAX_SOURCE_CHARS_PER_FILE]
            if len(content) > _MAX_SOURCE_CHARS_PER_FILE:
                excerpt += "\n... [file excerpt truncated]"
            chunks.append(f"### {rel}\n```\n{excerpt}\n```")
        return "\n\n".join(chunks)

    def _read_patch_sources(
        self,
        repo_path: Path,
        finding: AuditFinding,
    ) -> list[tuple[str, str]]:
        sections: list[tuple[str, str]] = []
        seen: set[str] = set()
        for ref in finding.call_chain:
            rel = ref.split(":", 1)[0].strip()
            if not rel or rel in seen:
                continue
            seen.add(rel)
            try:
                file_path = resolve_repo_file(repo_path, rel)
            except AuditError:
                continue
            if not file_path.is_file():
                continue
            try:
                content = file_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            sections.append((rel, content[:_MAX_PATCH_FILE_CHARS]))
            if len(sections) >= 3:
                break
        return sections

    # ── Stages 5 & 8: Slice-by-slice audit runner ──────────────────────────
    def _run_sweep(
        self,
        repo_path: Path,
        profile: ProjectProfile,
        planned: list[_PlannedSlice],
        *,
        objective_summaries: dict[str, str] | None = None,
        progress: ProgressCallback | None = None,
    ) -> tuple[list[AuditFinding], list[str]]:
        auditor = self._get_auditor()
        findings: list[AuditFinding] = []
        warnings: list[str] = []
        summaries = objective_summaries if objective_summaries is not None else {}

        ordered = (
            sorted(
                planned,
                key=lambda item: (
                    0 if item.objective and item.objective.specialist == "auth" else 1
                ),
            )
            if self.mode == "deep"
            else planned
        )

        for idx, item in enumerate(ordered, start=1):
            target = item.target
            sl = item.graph_slice
            obj = item.objective
            role_prefix = ""
            prior_notes: list[str] = []
            if self.mode == "deep" and obj is not None:
                role_prefix = DEEP_SPECIALIST_PROMPTS.get(obj.specialist, "")
                prior_notes = [
                    summaries[dep_id] for dep_id in obj.depends_on if dep_id in summaries
                ]
            if progress:
                role_tag = f"[{obj.specialist}] " if obj is not None else ""
                progress(
                    f"[{idx}/{len(ordered)}] {role_tag}Auditing '{target.category}' "
                    f"on {target.entry_point}..."
                )
            source_context = self._read_slice_sources(repo_path, sl)
            payload = self.context_builder.build_audit_payload(
                profile,
                target,
                sl.render_text(),
                source_context=source_context,
                warnings=sl.extra_warnings,
                system_prompt_prefix=role_prefix,
                prior_notes=prior_notes or None,
            )
            if payload.truncated and not target.truncated:
                target = target.model_copy(update={"truncated": True})
                warnings.append(
                    f"Context for '{target.category}' on '{target.entry_point}' "
                    "was truncated to fit MAX_CONTEXT_TOKENS."
                )

            try:
                slice_findings = auditor.audit_slice(
                    payload,
                    target,
                    default_call_chain=sl.call_chain,
                    default_graph_facts=sl.verified_graph_facts,
                    has_ambiguous_edges=sl.ambiguous_edge_count > 0,
                    has_inferred_edges=sl.inferred_edge_count > 0,
                    edge_confidence_map=sl.edge_confidence_map(),
                    next_finding_num=len(findings) + 1,
                )
                findings.extend(slice_findings)
                if obj is not None:
                    obj.status = "done"
                    if slice_findings:
                        obj.summary = (
                            f"{obj.id} ({obj.specialist}/{target.category}): "
                            f"{len(slice_findings)} finding(s)"
                        )
                    else:
                        obj.summary = (
                            f"{obj.id} ({obj.specialist}/{target.category}): "
                            "no static issues found in slice"
                        )
                    summaries[obj.id] = obj.summary
            except CodeGraphError as exc:
                if obj is not None:
                    obj.status = "skipped"
                    obj.summary = f"{obj.id} skipped: {exc}"
                warnings.append(
                    f"Skipped slice '{target.entry_point}' ({target.category}): {exc}"
                )

        return findings, warnings

    # ── Stage 6: User-approved fix gate ────────────────────────────────────
    def _apply_approved_fixes(
        self,
        repo_path: Path,
        findings: list[AuditFinding],
        *,
        select_fixes: SelectFixesCallback | None,
        approve_file_patch: ApproveFilePatchCallback | None,
        warnings: list[str],
        progress: ProgressCallback | None = None,
    ) -> list[Path]:
        if not findings or select_fixes is None or approve_file_patch is None:
            return []

        selected_ids = set(select_fixes(findings))
        if not selected_ids:
            return []

        auditor = self._get_auditor()
        modified: list[Path] = []
        for finding in findings:
            if finding.id not in selected_ids:
                continue
            file_sections = self._read_patch_sources(repo_path, finding)
            if not file_sections:
                warnings.append(f"No readable source files found to patch for {finding.id}.")
                continue
            if progress:
                progress(f"Generating patch diff for {finding.id}...")
            try:
                patch_payload = self.context_builder.build_patch_payload(finding, file_sections)
                diff_text = auditor.generate_patch_diff(patch_payload)
                finding.patch_diff = diff_text
                file_patches = parse_unified_diff(diff_text)
            except CodeGraphError as exc:
                warnings.append(f"Failed to prepare patch for {finding.id}: {exc}")
                continue

            for fp in file_patches:
                if not approve_file_patch(finding, fp):
                    continue
                try:
                    written = apply_file_patch(repo_path, fp)
                    modified.append(written)
                except AuditError as exc:
                    warnings.append(f"Could not apply patch to '{fp.path}' ({finding.id}): {exc}")
        return modified

    # ── Stage 7: Incremental Graph Refresh ─────────────────────────────────
    def refresh_graph(
        self,
        repo_path: Path,
        *,
        paths: list[Path] | None = None,
        progress: ProgressCallback | None = None,
    ) -> GraphData:
        """Incrementally refresh the repository graph after user-approved patches."""
        if progress:
            progress("Refreshing knowledge graph incrementally after applied fixes...")
        if paths and hasattr(self.graph_orch, "refresh_files"):
            result = self.graph_orch.refresh_files(repo_path, paths, no_viz=True)
        else:
            result = self.graph_orch.build(repo_path, update=True, no_viz=True)
        if result.graph is not None:
            return result.graph
        return parse_graph_json(result.graph_path)

    # ── Full 9-Stage Pipeline ──────────────────────────────────────────────
    def run(
        self,
        repo_path: Path,
        *,
        track: AuditTrack = "all",
        confirm_scan: ConfirmScanCallback | None = None,
        select_fixes: SelectFixesCallback | None = None,
        approve_file_patch: ApproveFilePatchCallback | None = None,
        progress: ProgressCallback | None = None,
    ) -> AuditRunResult:
        """Execute all 9 stages of ``openscanner audit``."""
        # Stage 1: Check / build graph
        graph = self.prepare_graph(repo_path, progress=progress)

        # Stages 2 & 3: Classify project & build scoped checklist/slices
        plan, sec_planned, bug_planned = self.build_plan(repo_path, graph, track=track)
        warnings = list(plan.warnings)

        # Stage 4: Pre-scan permission gate
        selected_track = track
        if confirm_scan is not None:
            approved, chosen_track = confirm_scan(plan)
            if not approved:
                return AuditRunResult(
                    report=AuditReport(
                        project_profile=plan.project_profile,
                        mode=self.mode,
                        findings=[],
                        no_findings_note="Audit cancelled at pre-scan permission gate.",
                        warnings=_dedupe(
                            warnings + ["Audit cancelled at pre-scan permission gate."]
                        ),
                    ),
                    aborted=True,
                )
            if chosen_track != track:
                selected_track = chosen_track
                plan, sec_planned, bug_planned = self.build_plan(
                    repo_path, graph, track=selected_track
                )
                warnings = list(plan.warnings)

        # Stage 5: Subgraph slicing & security vulnerability check
        objective_summaries: dict[str, str] = {}
        security_findings: list[AuditFinding] = []
        if selected_track in ("security", "all"):
            sec_found, sec_warn = self._run_sweep(
                repo_path,
                plan.project_profile,
                sec_planned,
                objective_summaries=objective_summaries,
                progress=progress,
            )
            security_findings.extend(sec_found)
            warnings.extend(sec_warn)

        # Stage 6: Report & user-approved fix gate (per-file diff approval)
        modified_files = self._apply_approved_fixes(
            repo_path,
            security_findings,
            select_fixes=select_fixes,
            approve_file_patch=approve_file_patch,
            warnings=warnings,
            progress=progress,
        )

        # Stage 7: Incremental graph refresh immediately after any approved fix
        graph_refreshed = False
        if modified_files:
            graph = self.refresh_graph(repo_path, paths=modified_files, progress=progress)
            graph_refreshed = True
            # Re-classify and re-slice Stage 8 against the refreshed graph.
            profile_after = self.classify(repo_path, graph)
            _, bug_categories = generate_scoped_checklist(profile_after, track=selected_track)
            bug_planned, refresh_warn = self._build_slices_for_track(
                graph, profile_after, bug_categories, "logic_bug"
            )
            if self.mode == "deep":
                self._build_deep_objectives([], bug_planned)
            warnings.extend(refresh_warn)
            plan = plan.model_copy(update={"project_profile": profile_after})

        # Stage 8: Post-fix logic bug, edge-case & architecture sweep
        bug_findings: list[AuditFinding] = []
        if selected_track in ("bugs", "all"):
            bug_found, bug_warn = self._run_sweep(
                repo_path,
                plan.project_profile,
                bug_planned,
                objective_summaries=objective_summaries,
                progress=progress,
            )
            bug_findings.extend(bug_found)
            warnings.extend(bug_warn)

        # Stage 9: Final unified report
        all_findings = security_findings + bug_findings
        all_findings.sort(
            key=lambda f: (
                _SEVERITY_RANK.get(f.severity, 9),
                -f.blast_radius,
                f.id,
            )
        )
        report = AuditReport(
            project_profile=plan.project_profile,
            mode=self.mode,
            no_findings_note=_NO_FINDINGS_NOTE if not all_findings else None,
            findings=all_findings,
            warnings=_dedupe(warnings),
        )
        return AuditRunResult(
            report=report,
            aborted=False,
            modified_files=modified_files,
            graph_refreshed=graph_refreshed,
        )


def _assign_specialist(target: AuditTarget) -> SpecialistRole:
    """Route an audit target to the matching read-only static reviewer specialist."""
    if target.track == "logic_bug":
        return "logic_race"
    cat_lower = target.category.lower()
    if any(kw in cat_lower for kw in _AUTH_KEYWORDS):
        return "auth"
    return "security_chain"


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out

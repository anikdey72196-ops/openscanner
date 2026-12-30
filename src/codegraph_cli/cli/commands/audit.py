"""``openscanner audit`` CLI command implementing the 9-stage audit pipeline."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Literal, cast

import typer

from codegraph_cli.cli import ui
from codegraph_cli.core.audit_orchestrator import AuditOrchestrator
from codegraph_cli.core.exceptions import CodeGraphError
from codegraph_cli.core.patcher import FilePatch
from codegraph_cli.models.audit import AuditFinding, AuditOutputFormat, AuditPlan, AuditTrack

TrackChoice = Literal["security", "bugs", "all"]
OutputChoice = Literal["terminal", "json", "md"]


def _resolve_debug(ctx: typer.Context, debug: bool) -> bool:
    parent_debug = bool(ctx.obj.get("debug")) if isinstance(ctx.obj, dict) else False
    return debug or parent_debug


def _prompt_pre_scan(plan: AuditPlan) -> tuple[bool, AuditTrack]:
    """Stage 4 interactive permission gate before any LLM calls."""
    ui.print_audit_plan(plan)
    approved = typer.confirm(
        f"Proceed with LLM audit (~{plan.estimated_tokens:,} estimated tokens)?",
        default=False,
    )
    if not approved:
        return False, plan.track

    raw_track = typer.prompt(
        "Select audit track [security/bugs/all]",
        default=plan.track,
    ).strip().lower()
    if raw_track not in {"security", "bugs", "all"}:
        typer.echo(f"Unrecognized track '{raw_track}'; keeping '{plan.track}'.")
        return True, plan.track
    return True, cast(AuditTrack, raw_track)


def _prompt_select_fixes(findings: list[AuditFinding]) -> list[str]:
    """Stage 6 security findings preview and user fix selection."""
    ui.print_audit_findings(findings, heading="Stage 6: Security Findings (Pre-Fix Gate)")
    selection = typer.prompt(
        "Enter finding IDs to generate patch diffs (comma-separated, 'all', or Enter to skip)",
        default="",
        show_default=False,
    ).strip()
    if not selection:
        return []
    if selection.lower() == "all":
        return [f.id for f in findings]
    valid_ids = {f.id.upper(): f.id for f in findings}
    chosen: list[str] = []
    for token in selection.split(","):
        key = token.strip().upper()
        if key in valid_ids and valid_ids[key] not in chosen:
            chosen.append(valid_ids[key])
    return chosen


def _prompt_approve_patch(finding: AuditFinding, file_patch: FilePatch) -> bool:
    """Stage 6 explicit per-file unified diff approval before writing to disk."""
    ui.print_patch_diff(finding.id, file_patch)
    return typer.confirm(
        f"Apply patch to '{file_patch.path}' for {finding.id}?",
        default=False,
    )


def audit_command(
    ctx: typer.Context,
    path: Annotated[
        Path,
        typer.Option(
            "--path",
            "-p",
            help="Target repository path to audit.",
            exists=True,
            file_okay=False,
            dir_okay=True,
            resolve_path=True,
        ),
    ] = Path("."),
    track: Annotated[
        TrackChoice,
        typer.Option(
            "--track",
            "-t",
            help="Audit track: security, bugs, or all.",
            case_sensitive=False,
        ),
    ] = "all",
    yes: Annotated[
        bool,
        typer.Option(
            "--yes",
            "-y",
            help=(
                "Skip Stage 4 pre-scan confirmation "
                "(for non-interactive CI; never auto-applies patches)."
            ),
        ),
    ] = False,
    raw: Annotated[
        bool,
        typer.Option(
            "--raw",
            help="Zero-LLM static entry-point, project profile, checklist, and blast-radius dump.",
        ),
    ] = False,
    output: Annotated[
        OutputChoice,
        typer.Option(
            "--output",
            "-o",
            help="Output format: terminal, json, or md.",
            case_sensitive=False,
        ),
    ] = "terminal",
    out_file: Annotated[
        Path | None,
        typer.Option(
            "--out-file",
            help="Optional file path to write JSON or Markdown report output.",
        ),
    ] = None,
    max_slices: Annotated[
        int,
        typer.Option(
            "--max-slices",
            min=1,
            help="Maximum (entry-point x category) slices to audit per track.",
        ),
    ] = 12,
    max_targets: Annotated[
        int | None,
        typer.Option(
            "--max-targets",
            min=1,
            help="Maximum total audit targets across all tracks.",
        ),
    ] = None,
    deep: Annotated[
        bool,
        typer.Option(
            "--deep",
            help="Opt-in deep static audit with fresh-context specialist reviewers.",
        ),
    ] = False,
    debug: Annotated[
        bool,
        typer.Option("--debug", help="Show full stack traces on failure."),
    ] = False,
) -> None:
    """Run the 9-stage graph-first Security & Bug-Audit Pipeline."""
    show_debug = _resolve_debug(ctx, debug)
    normalized_track = cast(AuditTrack, track.lower())
    normalized_output = cast(AuditOutputFormat, output.lower())

    try:
        orchestrator = AuditOrchestrator(
            max_slices_per_track=max_slices,
            max_targets=max_targets,
            mode="deep" if deep else "standard",
        )
        if raw:
            with ui.status("Scanning repository graph and computing blast radius..."):
                plan = orchestrator.raw_dump(path, track=normalized_track)
            if normalized_output == "json":
                payload = plan.model_dump_json(indent=2)
                _emit_text(payload, out_file, "Audit Plan Saved")
            elif normalized_output == "md":
                md = ui.format_audit_plan_markdown(plan)
                _emit_text(md, out_file, "Audit Plan Saved")
            else:
                ui.print_audit_raw(plan)
            return

        confirm_cb = None if yes else _prompt_pre_scan
        select_fixes_cb = None if yes else _prompt_select_fixes
        approve_patch_cb = None if yes else _prompt_approve_patch

        result = orchestrator.run(
            path,
            track=normalized_track,
            confirm_scan=confirm_cb,
            select_fixes=select_fixes_cb,
            approve_file_patch=approve_patch_cb,
            progress=lambda msg: ui.console.print(f"[dim]{msg}[/dim]"),
        )
    except CodeGraphError as exc:
        ui.print_error(str(exc), show_traceback=show_debug)
        raise typer.Exit(code=1) from exc

    if result.aborted:
        ui.print_panel("Audit Cancelled", "No LLM audit calls were executed.", style="yellow")
        return

    if result.modified_files:
        files_text = "\n".join(f"- {p}" for p in result.modified_files)
        refresh_note = " (graph refreshed incrementally)" if result.graph_refreshed else ""
        ui.print_panel(
            f"Patches Applied{refresh_note}",
            files_text,
            style="green",
        )

    if normalized_output == "json":
        payload = result.report.model_dump_json(indent=2)
        _emit_text(payload, out_file, "Audit Report Saved")
    elif normalized_output == "md":
        md = ui.format_audit_report_markdown(result.report)
        _emit_text(md, out_file, "Audit Report Saved")
    else:
        ui.print_audit_report(result.report)


def _emit_text(content: str, out_file: Path | None, saved_title: str) -> None:
    if out_file is not None:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(content, encoding="utf-8")
        ui.print_panel(saved_title, f"Wrote output to {out_file}", style="green")
        return
    typer.echo(content)

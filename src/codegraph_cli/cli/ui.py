"""Rich terminal rendering helpers (spinners, Markdown panels, error panels)."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

from codegraph_cli.core.patcher import FilePatch
from codegraph_cli.integrations.graph.models import BuildResult
from codegraph_cli.models.audit import AuditFinding, AuditPlan, AuditReport, Severity

console = Console()
err_console = Console(stderr=True)


@contextmanager
def status(message: str) -> Iterator[None]:
    """Show a terminal spinner while a blocking operation runs."""
    with console.status(f"[bold cyan]{message}[/bold cyan]", spinner="dots"):
        yield


def print_error(message: str, *, show_traceback: bool = False) -> None:
    """Render a clean red error panel, optionally followed by a full traceback."""
    err_console.print(Panel(message, title="Error", border_style="red"))
    if show_traceback:
        err_console.print_exception()


def print_panel(title: str, content: str, *, style: str = "cyan") -> None:
    """Render plain text inside a styled Rich panel."""
    console.print(Panel(content or "(no output)", title=title, border_style=style))


def print_markdown(title: str, content: str, *, style: str = "green") -> None:
    """Render Markdown content inside a styled Rich panel."""
    console.print(
        Panel(
            Markdown(content or "_No explanation returned._"),
            title=title,
            border_style=style,
        )
    )


def print_build_summary(result: BuildResult) -> None:
    """Render a compact summary table after ``openscanner build``."""
    heading = "Code Graph Updated" if result.update else "Code Graph Built"
    table = Table(title=heading, show_header=False, border_style="green")
    table.add_column("Field", style="bold cyan")
    table.add_column("Value")
    table.add_row("Repository", str(result.repo_path))
    table.add_row("Mode", "incremental update" if result.update else "full build")
    table.add_row("Graph", str(result.graph_path))
    table.add_row("Report", str(result.report_path))
    if result.graph is not None:
        table.add_row("Nodes", str(result.graph.node_count))
        table.add_row("Edges", str(result.graph.edge_count))
    if result.chronicle_path is not None:
        table.add_row("Chronicle", str(result.chronicle_path))
    if result.chronicle_report is not None:
        rep = result.chronicle_report
        delta = (
            f"+{rep.get('created', 0)} created, "
            f"{rep.get('evolved', 0)} evolved, "
            f"{rep.get('corrected', 0)} corrected, "
            f"{rep.get('retired', 0)} retired, "
            f"{rep.get('unchanged', 0)} unchanged"
        )
        table.add_row("Chronicle Delta", delta)
    console.print(table)
    if result.stdout:
        console.print(result.stdout)


def print_chronicle_summary(data: dict[str, Any]) -> None:
    """Render a summary table for ``openscanner chronicle summary``."""
    table = Table(title="Chronicle Summary", show_header=False, border_style="cyan")
    table.add_column("Field", style="bold cyan")
    table.add_column("Value")
    if "path" in data:
        table.add_row("Chronicle File", str(data["path"]))
    table.add_row("Schema", str(data.get("schema", "")))
    table.add_row(
        "Entities",
        f"{data.get('entity_active', 0)} active / {data.get('entity_retired', 0)} retired "
        f"({data.get('entity_count', 0)} unique, {data.get('entity_entries', 0)} entries)",
    )
    table.add_row(
        "Relations",
        f"{data.get('relation_active', 0)} active / {data.get('relation_retired', 0)} retired "
        f"({data.get('relation_count', 0)} unique, {data.get('relation_entries', 0)} entries)",
    )
    table.add_row("Revisions", str(data.get("revisions", 0)))
    console.print(table)


def print_chronicle_trace(selector: str, rows: list[dict[str, Any]]) -> None:
    """Render evolution rows for ``openscanner chronicle trace``."""
    if not rows:
        print_panel("Trace", f"No chronicle entries matched '{selector}'.", style="yellow")
        return
    table = Table(title=f"Trace: {selector}", border_style="cyan")
    table.add_column("Kind", style="bold")
    table.add_column("Item")
    table.add_column("Event Window")
    table.add_column("Recorded Window")
    table.add_column("Revision")
    table.add_column("Confidence")
    for row in rows:
        event_win = f"{row.get('event_start') or '-'} .. {row.get('event_end') or 'open'}"
        rec_win = f"{row.get('recorded_start') or '-'} .. {row.get('recorded_end') or 'open'}"
        rs = row.get("rev_start")
        re_ = row.get("rev_end")
        rev_win = "-" if rs is None else f"{rs} .. {'open' if re_ is None else re_}"
        conf = str(row.get("confidence") or "-")
        table.add_row(
            str(row.get("kind", "")),
            str(row.get("item", "")),
            event_win,
            rec_win,
            rev_win,
            conf,
        )
    console.print(table)


def print_chronicle_proof(selector: str, rows: list[dict[str, Any]]) -> None:
    """Render source proofs for ``openscanner chronicle proof``."""
    if not rows:
        print_panel("Proof", f"No chronicle entries matched '{selector}'.", style="yellow")
        return
    for row in rows:
        header = f"{row.get('kind')}: {row.get('item')}"
        source = row.get("source")
        file_path = row.get("file")
        line = row.get("line")
        subtitle = " | ".join(
            part
            for part in (
                f"{file_path}:L{line}" if file_path and line else file_path,
                str(source) if source else None,
            )
            if part
        )
        title = f"{header} ({subtitle})" if subtitle else header
        lines = row.get("lines")
        if not lines:
            reason = row.get("reason") or "no source lines available"
            print_panel(title, reason, style="yellow")
            continue
        snippet = "\n".join(f"{item['n']:>5} | {item['text']}" for item in lines)
        console.print(
            Panel(
                Syntax(snippet, "text", word_wrap=False),
                title=title,
                border_style="green",
            )
        )


_SEVERITY_STYLES: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
}


def print_audit_plan(plan: AuditPlan, *, title: str = "Stage 4: Audit Pre-Scan Plan") -> None:
    """Render detected project profile, entry points, checklists, and token estimate."""
    profile = plan.project_profile
    table = Table(title=title, show_header=False, border_style="cyan")
    table.add_column("Field", style="bold cyan")
    table.add_column("Value")
    table.add_row("Project Type", profile.project_type)
    if profile.domains:
        table.add_row("Domains", ", ".join(profile.domains))
    table.add_row("Languages", ", ".join(profile.languages) or "none detected")
    table.add_row("Frameworks", ", ".join(profile.frameworks) or "none detected")
    table.add_row("Manifests", ", ".join(profile.manifest_files) or "none detected")
    table.add_row("Track", plan.track)
    table.add_row("Mode", plan.mode)
    if plan.objectives:
        table.add_row("Objectives", str(len(plan.objectives)))
    table.add_row("Entry Points", str(len(profile.entry_points)))
    table.add_row("Security Checks", ", ".join(plan.security_categories) or "-")
    table.add_row("Logic Bug Checks", ", ".join(plan.logic_bug_categories) or "-")
    table.add_row("Planned Slices", str(len(plan.targets)))
    table.add_row("Estimated Tokens", f"~{plan.estimated_tokens:,}")
    console.print(table)

    if plan.warnings:
        print_panel("Plan Warnings", "\n".join(f"- {w}" for w in plan.warnings), style="yellow")


def print_audit_raw(plan: AuditPlan) -> None:
    """Render the zero-LLM ``openscanner audit --raw`` static dump."""
    print_audit_plan(plan, title="OpenScanner Audit Static Plan (--raw, zero LLM)")

    ep_table = Table(title="Entry Points & Blast Radius", border_style="green")
    ep_table.add_column("#", justify="right", style="dim")
    ep_table.add_column("Track")
    ep_table.add_column("Category")
    ep_table.add_column("Entry Point")
    ep_table.add_column("Nodes", justify="right")
    ep_table.add_column("Blast Radius", justify="right")
    ep_table.add_column("Truncated")
    for idx, target in enumerate(plan.targets, start=1):
        ep_table.add_row(
            str(idx),
            target.track,
            target.category,
            target.entry_point,
            str(len(target.subgraph_nodes)),
            str(target.blast_radius),
            "yes" if target.truncated else "no",
        )
    if plan.targets:
        console.print(ep_table)
    else:
        print_panel("Targets", "No entry points or audit targets were detected.", style="yellow")


def print_audit_findings(
    findings: list[AuditFinding],
    *,
    heading: str = "Audit Findings",
    empty_message: str = "No static issues found in scanned slices. This does not prove the codebase is secure.",
) -> None:
    """Render a summary table and detailed evidence panels for audit findings."""
    if not findings:
        print_panel(heading, empty_message, style="green")
        return

    table = Table(title=heading, border_style="cyan")
    table.add_column("ID", style="bold")
    table.add_column("Track")
    table.add_column("Severity")
    table.add_column("Confidence")
    table.add_column("Category")
    table.add_column("Blast Radius", justify="right")
    table.add_column("Entry / Chain")
    for item in findings:
        sev_style = _SEVERITY_STYLES.get(item.severity, "white")
        chain_preview = item.call_chain[0] if item.call_chain else "-"
        table.add_row(
            item.id,
            item.track,
            f"[{sev_style}]{item.severity.value}[/{sev_style}]",
            item.confidence.value,
            item.category,
            str(item.blast_radius),
            chain_preview,
        )
    console.print(table)

    for item in findings:
        sev_style = _SEVERITY_STYLES.get(item.severity, "cyan")
        lines = [
            f"**Severity:** {item.severity.value} | **Confidence:** {item.confidence.value} "
            f"| **Blast Radius:** {item.blast_radius}",
            "",
            "**Call Chain:** " + (" -> ".join(f"`{hop}`" for hop in item.call_chain) or "n/a"),
            "",
            "**Verified Graph Facts:**",
        ]
        if item.verified_graph_facts:
            lines.extend(f"- {fact}" for fact in item.verified_graph_facts)
        else:
            lines.append("- (none recorded)")
        lines.extend(["", "**AI Interpretation:**", item.interpretation])
        lines.extend(["", "**Gaps & Uncertainties:**"])
        if item.gaps_and_uncertainties:
            lines.extend(f"- {gap}" for gap in item.gaps_and_uncertainties)
        else:
            lines.append("- (none reported)")
        lines.extend(["", "**Recommended Fix:**", item.recommended_fix])
        print_markdown(
            f"{item.id} — {item.category}",
            "\n".join(lines),
            style=sev_style if item.severity in {Severity.CRITICAL, Severity.HIGH} else "yellow",
        )


def print_patch_diff(finding_id: str, file_patch: FilePatch) -> None:
    """Render a colorized unified diff panel for Stage 6 per-file approval."""
    console.print(
        Panel(
            Syntax(file_patch.diff_text, "diff", word_wrap=False),
            title=f"Proposed Patch: {finding_id} -> {file_patch.path}",
            border_style="yellow",
        )
    )


def print_audit_report(report: AuditReport) -> None:
    """Render the Stage 9 unified terminal report."""
    profile = report.project_profile
    summary = Table(title="Stage 9: Final Audit Summary", show_header=False, border_style="cyan")
    summary.add_column("Field", style="bold cyan")
    summary.add_column("Value")
    summary.add_row("Project Type", profile.project_type)
    summary.add_row("Mode", report.mode)
    if profile.domains:
        summary.add_row("Domains", ", ".join(profile.domains))
    summary.add_row("Languages", ", ".join(profile.languages) or "none detected")
    summary.add_row("Frameworks", ", ".join(profile.frameworks) or "none detected")
    counts = {sev: 0 for sev in Severity}
    for item in report.findings:
        counts[item.severity] += 1
    summary.add_row(
        "Findings",
        f"{len(report.findings)} total "
        f"(CRITICAL={counts[Severity.CRITICAL]}, HIGH={counts[Severity.HIGH]}, "
        f"MEDIUM={counts[Severity.MEDIUM]}, LOW={counts[Severity.LOW]})",
    )
    summary.add_row("Warnings", str(len(report.warnings)))
    console.print(summary)
    print_panel("Disclaimer", report.static_only_disclaimer, style="dim")

    if report.warnings:
        print_panel("Warnings", "\n".join(f"- {w}" for w in report.warnings), style="yellow")

    print_audit_findings(
        report.findings,
        heading="Findings",
        empty_message=(
            report.no_findings_note
            or "No static issues found in scanned slices. This does not prove the codebase is secure."
        ),
    )


def format_audit_plan_markdown(plan: AuditPlan) -> str:
    """Serialize an :class:`AuditPlan` as Markdown for ``--raw --output md``."""
    p = plan.project_profile
    lines = [
        "# OpenScanner Audit Plan",
        "",
        f"- **Project Type:** `{p.project_type}`",
        *([f"- **Domains:** {', '.join(p.domains)}"] if p.domains else []),
        f"- **Languages:** {', '.join(p.languages) or 'none detected'}",
        f"- **Frameworks:** {', '.join(p.frameworks) or 'none detected'}",
        f"- **Manifests:** {', '.join(p.manifest_files) or 'none detected'}",
        f"- **Track:** `{plan.track}`",
        f"- **Mode:** `{plan.mode}`",
        *([f"- **Objectives:** {len(plan.objectives)}"] if plan.objectives else []),
        f"- **Estimated Tokens:** ~{plan.estimated_tokens:,}",
        "",
        "## Planned Slices",
        "",
        "| # | Track | Category | Entry Point | Nodes | Blast Radius | Truncated |",
        "| --- | --- | --- | --- | ---: | ---: | --- |",
    ]
    for idx, t in enumerate(plan.targets, start=1):
        trunc = "yes" if t.truncated else "no"
        lines.append(
            f"| {idx} | {t.track} | {t.category} | `{t.entry_point}` | "
            f"{len(t.subgraph_nodes)} | {t.blast_radius} | {trunc} |"
        )
    if plan.warnings:
        lines.extend(["", "## Warnings", ""])
        lines.extend(f"- {w}" for w in plan.warnings)
    return "\n".join(lines) + "\n"


def format_audit_report_markdown(report: AuditReport) -> str:
    """Serialize an :class:`AuditReport` as Markdown for ``--output md``."""
    p = report.project_profile
    lines = [
        "# OpenScanner Security & Bug-Audit Report",
        "",
        f"> {report.static_only_disclaimer}",
        "",
        "## Project Profile",
        "",
        f"- **Project Type:** `{p.project_type}`",
        f"- **Mode:** `{report.mode}`",
        *([f"- **Domains:** {', '.join(p.domains)}"] if p.domains else []),
        f"- **Languages:** {', '.join(p.languages) or 'none detected'}",
        f"- **Frameworks:** {', '.join(p.frameworks) or 'none detected'}",
        f"- **Manifests:** {', '.join(p.manifest_files) or 'none detected'}",
        f"- **Entry Points:** {len(p.entry_points)}",
        "",
        "## Findings",
        "",
    ]
    if not report.findings:
        note = (
            report.no_findings_note
            or "No static issues found in scanned slices. This does not prove the codebase is secure."
        )
        lines.append(f"_{note}_")
    for f in report.findings:
        chain = " -> ".join(f"`{hop}`" for hop in f.call_chain) or "n/a"
        lines.extend(
            [
                f"### {f.id}: {f.category}",
                "",
                f"- **Track:** `{f.track}`",
                f"- **Severity:** `{f.severity.value}`",
                f"- **Confidence:** `{f.confidence.value}`",
                f"- **Blast Radius:** {f.blast_radius}",
                f"- **Call Chain:** {chain}",
                "",
                "**Verified Graph Facts**",
                "",
            ]
        )
        lines.extend(f"- {fact}" for fact in f.verified_graph_facts)
        lines.extend(["", "**AI Interpretation**", "", f.interpretation, ""])
        lines.extend(["**Gaps & Uncertainties**", ""])
        if f.gaps_and_uncertainties:
            lines.extend(f"- {gap}" for gap in f.gaps_and_uncertainties)
        else:
            lines.append("- (none reported)")
        lines.append("")
        lines.extend(["**Recommended Fix**", "", f.recommended_fix, ""])
        if f.patch_diff:
            lines.extend(["**Proposed Diff**", "", "```diff", f.patch_diff.rstrip(), "```", ""])
    if report.warnings:
        lines.extend(["## Warnings", ""])
        lines.extend(f"- {w}" for w in report.warnings)
    return "\n".join(lines) + "\n"

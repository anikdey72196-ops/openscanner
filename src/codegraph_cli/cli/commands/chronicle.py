"""``openscanner chronicle`` CLI subcommands for dual-clock graph evolution."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from codegraph_cli.cli import ui
from codegraph_cli.core.exceptions import CodeGraphError
from codegraph_cli.core.orchestrator import CodeGraphOrchestrator
from codegraph_cli.integrations.graph.chronicle import MergeStrategy

chronicle_app = typer.Typer(
    name="chronicle",
    help="Track and query how the knowledge graph evolves across commits and time.",
    no_args_is_help=True,
)


def _resolve_debug(ctx: typer.Context, debug: bool) -> bool:
    parent_debug = bool(ctx.obj.get("debug")) if isinstance(ctx.obj, dict) else False
    return debug or parent_debug


def _write_or_echo_graph(graph: dict[str, object], out: Path | None) -> None:
    encoded = json.dumps(graph, indent=2, ensure_ascii=False)
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(encoded, encoding="utf-8")
        ui.print_panel(
            "Snapshot Saved",
            f"Wrote {len(graph.get('nodes', []))} entities and "
            f"{len(graph.get('links', []))} relations to {out}",
            style="green",
        )
        return
    typer.echo(encoded)


@chronicle_app.command("summary", help="Show active, retired, entry, and revision counts.")
def summary_command(
    ctx: typer.Context,
    repo: Annotated[
        Path,
        typer.Option(
            "--repo",
            "-r",
            help="Target repository path.",
            exists=True,
            file_okay=False,
            dir_okay=True,
            resolve_path=True,
        ),
    ] = Path("."),
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON output.")] = False,
    debug: Annotated[bool, typer.Option("--debug", help="Show full stack traces.")] = False,
) -> None:
    try:
        data = CodeGraphOrchestrator().chronicle_summary(repo)
    except CodeGraphError as exc:
        ui.print_error(str(exc), show_traceback=_resolve_debug(ctx, debug))
        raise typer.Exit(code=1) from exc

    if as_json:
        typer.echo(json.dumps(data, indent=2, ensure_ascii=False))
        return
    ui.print_chronicle_summary(data)


@chronicle_app.command("record", help="Append a graph.json snapshot into chronicle.json.")
def record_command(
    ctx: typer.Context,
    graph_file: Annotated[
        Path | None,
        typer.Argument(
            help="Optional graph.json path (defaults to the repo's cached graph.json).",
            exists=True,
            file_okay=True,
            dir_okay=False,
            resolve_path=True,
        ),
    ] = None,
    repo: Annotated[
        Path,
        typer.Option(
            "--repo",
            "-r",
            help="Target repository path.",
            exists=True,
            file_okay=False,
            dir_okay=True,
            resolve_path=True,
        ),
    ] = Path("."),
    strategy: Annotated[
        str,
        typer.Option(
            "--strategy",
            help=f"Merge strategy ({', '.join(MergeStrategy.ALL)}).",
        ),
    ] = MergeStrategy.LATEST_WRITE,
    event_time: Annotated[
        str | None,
        typer.Option("--event-time", help="Override event timestamp (ISO-8601)."),
    ] = None,
    commit: Annotated[
        str | None,
        typer.Option("--commit", help="Override git commit SHA stamp."),
    ] = None,
    partial: Annotated[
        bool,
        typer.Option(
            "--partial",
            help="Treat snapshot as partial (do not retire unseen entities/relations).",
        ),
    ] = False,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON output.")] = False,
    debug: Annotated[bool, typer.Option("--debug", help="Show full stack traces.")] = False,
) -> None:
    try:
        log_path, report = CodeGraphOrchestrator().chronicle_record(
            repo,
            graph_path=graph_file,
            strategy=strategy,
            event_time=event_time,
            commit=commit,
            full_scope=not partial,
        )
    except CodeGraphError as exc:
        ui.print_error(str(exc), show_traceback=_resolve_debug(ctx, debug))
        raise typer.Exit(code=1) from exc

    if as_json:
        typer.echo(json.dumps({"chronicle_path": str(log_path), **report}, indent=2))
        return
    ui.print_panel(
        "Chronicle Recorded",
        f"Path: {log_path}\n"
        f"Strategy: {strategy}\n"
        f"Created: {report['created']} | Restored: {report['restored']} | "
        f"Evolved: {report['evolved']} | Corrected: {report['corrected']} | "
        f"Retired: {report['retired']} | Unchanged: {report['unchanged']} | "
        f"Retained: {report['retained']}",
        style="green",
    )


@chronicle_app.command("snapshot", help="Reconstruct the graph at an event and record time.")
def snapshot_command(
    ctx: typer.Context,
    event_at: Annotated[
        str | None,
        typer.Argument(help="Event-time ISO-8601 instant (defaults to now)."),
    ] = None,
    recorded: Annotated[
        str | None,
        typer.Option("--recorded", help="Record-time ISO-8601 instant (defaults to now)."),
    ] = None,
    repo: Annotated[
        Path,
        typer.Option(
            "--repo",
            "-r",
            help="Target repository path.",
            exists=True,
            file_okay=False,
            dir_okay=True,
            resolve_path=True,
        ),
    ] = Path("."),
    db: Annotated[
        Path | None,
        typer.Option(
            "--db",
            help="Optional indexed SQLite database packed by `chronicle pack`.",
        ),
    ] = None,
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Write reconstructed graph JSON to this file."),
    ] = None,
    debug: Annotated[bool, typer.Option("--debug", help="Show full stack traces.")] = False,
) -> None:
    try:
        graph = CodeGraphOrchestrator().chronicle_snapshot(
            repo,
            event_at=event_at,
            recorded_at=recorded,
            store=db,
        )
    except CodeGraphError as exc:
        ui.print_error(str(exc), show_traceback=_resolve_debug(ctx, debug))
        raise typer.Exit(code=1) from exc

    _write_or_echo_graph(graph, out)


@chronicle_app.command("revision", help="Reconstruct the graph exactly at a git commit SHA.")
def revision_command(
    ctx: typer.Context,
    sha: Annotated[str, typer.Argument(help="Full or unique short git commit SHA.")],
    repo: Annotated[
        Path,
        typer.Option(
            "--repo",
            "-r",
            help="Target repository path.",
            exists=True,
            file_okay=False,
            dir_okay=True,
            resolve_path=True,
        ),
    ] = Path("."),
    db: Annotated[
        Path | None,
        typer.Option(
            "--db",
            help="Optional indexed SQLite database packed by `chronicle pack`.",
        ),
    ] = None,
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Write reconstructed graph JSON to this file."),
    ] = None,
    debug: Annotated[bool, typer.Option("--debug", help="Show full stack traces.")] = False,
) -> None:
    try:
        graph = CodeGraphOrchestrator().chronicle_revision(repo, sha, store=db)
    except CodeGraphError as exc:
        ui.print_error(str(exc), show_traceback=_resolve_debug(ctx, debug))
        raise typer.Exit(code=1) from exc

    _write_or_echo_graph(graph, out)


@chronicle_app.command("trace", help="Show evolution entries for an entity or relation.")
def trace_command(
    ctx: typer.Context,
    selector: Annotated[
        str,
        typer.Argument(help="Entity id/label (exact) or relation key substring."),
    ],
    repo: Annotated[
        Path,
        typer.Option(
            "--repo",
            "-r",
            help="Target repository path.",
            exists=True,
            file_okay=False,
            dir_okay=True,
            resolve_path=True,
        ),
    ] = Path("."),
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON output.")] = False,
    debug: Annotated[bool, typer.Option("--debug", help="Show full stack traces.")] = False,
) -> None:
    try:
        rows = CodeGraphOrchestrator().chronicle_trace(repo, selector)
    except CodeGraphError as exc:
        ui.print_error(str(exc), show_traceback=_resolve_debug(ctx, debug))
        raise typer.Exit(code=1) from exc

    if as_json:
        typer.echo(json.dumps(rows, indent=2, ensure_ascii=False))
        return
    ui.print_chronicle_trace(selector, rows)


@chronicle_app.command("proof", help="Show source lines backing matching chronicle entries.")
def proof_command(
    ctx: typer.Context,
    selector: Annotated[
        str,
        typer.Argument(help="Entity id/label (exact) or relation key substring."),
    ],
    repo: Annotated[
        Path,
        typer.Option(
            "--repo",
            "-r",
            help="Target repository path.",
            exists=True,
            file_okay=False,
            dir_okay=True,
            resolve_path=True,
        ),
    ] = Path("."),
    revision: Annotated[
        str | None,
        typer.Option("--revision", help="Read source lines from this commit's git blob."),
    ] = None,
    event_at: Annotated[
        str | None,
        typer.Option("--event-at", help="Cite entries visible at this event-time instant."),
    ] = None,
    recorded: Annotated[
        str | None,
        typer.Option("--recorded", help="Record-time instant paired with --event-at."),
    ] = None,
    context: Annotated[
        int,
        typer.Option("--context", "-C", help="Extra context lines around each snippet."),
    ] = 0,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON output.")] = False,
    debug: Annotated[bool, typer.Option("--debug", help="Show full stack traces.")] = False,
) -> None:
    try:
        rows = CodeGraphOrchestrator().chronicle_proof(
            repo,
            selector,
            sha=revision,
            event_at=event_at,
            recorded_at=recorded,
            context=context,
        )
    except CodeGraphError as exc:
        ui.print_error(str(exc), show_traceback=_resolve_debug(ctx, debug))
        raise typer.Exit(code=1) from exc

    if as_json:
        typer.echo(json.dumps(rows, indent=2, ensure_ascii=False))
        return
    ui.print_chronicle_proof(selector, rows)


@chronicle_app.command(
    "pack",
    help="Pack chronicle.json into an indexed SQLite database for streamed queries.",
)
def pack_command(
    ctx: typer.Context,
    db_path: Annotated[Path, typer.Argument(help="Destination SQLite database path.")],
    repo: Annotated[
        Path,
        typer.Option(
            "--repo",
            "-r",
            help="Target repository path.",
            exists=True,
            file_okay=False,
            dir_okay=True,
            resolve_path=True,
        ),
    ] = Path("."),
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON output.")] = False,
    debug: Annotated[bool, typer.Option("--debug", help="Show full stack traces.")] = False,
) -> None:
    try:
        data = CodeGraphOrchestrator().chronicle_pack(repo, db_path)
    except CodeGraphError as exc:
        ui.print_error(str(exc), show_traceback=_resolve_debug(ctx, debug))
        raise typer.Exit(code=1) from exc

    if as_json:
        typer.echo(json.dumps({"db_path": str(db_path), **data}, indent=2))
        return
    ui.print_panel(
        "Chronicle Packed",
        f"Database: {db_path}\nEntries: {data['entries']}\nRevisions: {data['revisions']}",
        style="green",
    )

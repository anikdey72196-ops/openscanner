"""``openscanner build`` CLI command."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from codegraph_cli.cli import ui
from codegraph_cli.core.exceptions import CodeGraphError
from codegraph_cli.core.orchestrator import CodeGraphOrchestrator


def _resolve_debug(ctx: typer.Context, debug: bool) -> bool:
    parent_debug = bool(ctx.obj.get("debug")) if isinstance(ctx.obj, dict) else False
    return debug or parent_debug


def build_command(
    ctx: typer.Context,
    repo: Annotated[
        Path,
        typer.Argument(
            help="Target repository path to index into the knowledge graph.",
            exists=True,
            file_okay=False,
            dir_okay=True,
            resolve_path=True,
        ),
    ] = Path("."),
    update: Annotated[
        bool,
        typer.Option(
            "--update",
            "-u",
            help="Run incremental update instead of a full build.",
        ),
    ] = False,
    no_viz: Annotated[
        bool,
        typer.Option(
            "--no-viz",
            help="Pass --no-viz to skip HTML graph visualization.",
        ),
    ] = False,
    track: Annotated[
        bool,
        typer.Option(
            "--track",
            help="Record this build snapshot into the dual-clock chronicle log.",
        ),
    ] = False,
    debug: Annotated[
        bool,
        typer.Option("--debug", help="Show full stack traces on failure."),
    ] = False,
) -> None:
    """Build or incrementally update the repository knowledge graph."""
    show_debug = _resolve_debug(ctx, debug)
    try:
        orchestrator = CodeGraphOrchestrator()
        action = "Updating" if update else "Building"
        with ui.status(f"{action} knowledge graph for {repo}..."):
            result = orchestrator.build(repo, update=update, no_viz=no_viz, track=track)
    except CodeGraphError as exc:
        ui.print_error(str(exc), show_traceback=show_debug)
        raise typer.Exit(code=1) from exc

    ui.print_build_summary(result)

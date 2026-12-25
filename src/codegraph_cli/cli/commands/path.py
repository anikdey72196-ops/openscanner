"""``openscanner path`` CLI command."""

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


def path_command(
    ctx: typer.Context,
    source: Annotated[
        str,
        typer.Argument(help="Source symbol or module name."),
    ],
    target: Annotated[
        str,
        typer.Argument(help="Target symbol or module name."),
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
    raw: Annotated[
        bool,
        typer.Option(
            "--raw",
            help="Print raw Graphify dependency trace offline without invoking the LLM.",
        ),
    ] = False,
    debug: Annotated[
        bool,
        typer.Option("--debug", help="Show full stack traces on failure."),
    ] = False,
) -> None:
    """Trace the dependency path between two symbols or modules."""
    show_debug = _resolve_debug(ctx, debug)
    try:
        orchestrator = CodeGraphOrchestrator()
        message = (
            f"Tracing path {source} -> {target}..."
            if raw
            else f"Tracing and explaining path {source} -> {target}..."
        )
        with ui.status(message):
            response = orchestrator.trace_path(repo, source, target, raw=raw)
    except CodeGraphError as exc:
        ui.print_error(str(exc), show_traceback=show_debug)
        raise typer.Exit(code=1) from exc

    if raw:
        ui.print_panel(f"Path: {source} -> {target}", response.subgraph.raw_output)
    else:
        ui.print_markdown(f"Path Explanation: {source} -> {target}", response.explanation or "")

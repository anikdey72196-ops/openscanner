"""``openscanner ask`` CLI command."""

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


def ask_command(
    ctx: typer.Context,
    question: Annotated[
        str,
        typer.Argument(help="Natural-language question about the codebase."),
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
            help="Print raw Graphify query output offline without invoking the LLM.",
        ),
    ] = False,
    debug: Annotated[
        bool,
        typer.Option("--debug", help="Show full stack traces on failure."),
    ] = False,
) -> None:
    """Ask a natural-language question against the repository knowledge graph."""
    show_debug = _resolve_debug(ctx, debug)
    try:
        orchestrator = CodeGraphOrchestrator()
        message = "Querying graph..." if raw else "Querying graph and generating explanation..."
        with ui.status(message):
            response = orchestrator.ask(repo, question, raw=raw)
    except CodeGraphError as exc:
        ui.print_error(str(exc), show_traceback=show_debug)
        raise typer.Exit(code=1) from exc

    if raw:
        ui.print_panel("Graphify Query Output", response.subgraph.raw_output)
    else:
        ui.print_markdown("Explanation", response.explanation or "")

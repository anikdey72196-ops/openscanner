"""``openscanner clean`` CLI command."""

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


def clean_command(
    ctx: typer.Context,
    repo: Annotated[
        Path,
        typer.Option(
            "--repo",
            "-r",
            help="Target repository whose cached graph should be inspected or removed.",
            exists=True,
            file_okay=False,
            dir_okay=True,
            resolve_path=True,
        ),
    ] = Path("."),
    all_repos: Annotated[
        bool,
        typer.Option(
            "--all",
            "-a",
            help="Remove cached graphs for all repositories in the cache directory.",
        ),
    ] = False,
    show_path: Annotated[
        bool,
        typer.Option(
            "--path",
            help="Print the cache directory path without deleting anything.",
        ),
    ] = False,
    debug: Annotated[
        bool,
        typer.Option("--debug", help="Show full stack traces on failure."),
    ] = False,
) -> None:
    """Inspect or remove cached Graphify artifacts stored outside your repository."""
    show_debug = _resolve_debug(ctx, debug)
    try:
        orchestrator = CodeGraphOrchestrator()
        if show_path:
            target = orchestrator.cache_path(None if all_repos else repo)
            typer.echo(str(target))
            return

        result = orchestrator.clean_cache(repo, all_repos=all_repos)
    except CodeGraphError as exc:
        ui.print_error(str(exc), show_traceback=show_debug)
        raise typer.Exit(code=1) from exc

    if result.removed:
        scope = "all cached graphs" if result.all_repos else "cached graph"
        ui.print_panel("Cache Cleared", f"Removed {scope}:\n{result.target_dir}", style="green")
    else:
        ui.print_panel("Cache Status", f"No cached graph found at:\n{result.target_dir}")

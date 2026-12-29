"""Typer application root initialization and command registration."""

from __future__ import annotations

import typer

from codegraph_cli import __version__
from codegraph_cli.cli.commands.ask import ask_command
from codegraph_cli.cli.commands.audit import audit_command
from codegraph_cli.cli.commands.build import build_command
from codegraph_cli.cli.commands.chronicle import chronicle_app
from codegraph_cli.cli.commands.clean import clean_command
from codegraph_cli.cli.commands.path import path_command

app = typer.Typer(
    name="openscanner",
    help=(
        "OpenScanner — build a code knowledge graph with a Context Engine "
        "and provider-agnostic LLM Explainer."
    ),
    no_args_is_help=True,
    add_completion=False,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"openscanner {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    ctx: typer.Context,
    debug: bool = typer.Option(
        False,
        "--debug",
        help="Show full stack traces on failure.",
    ),
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Show the openscanner version and exit.",
    ),
) -> None:
    """openscanner root command."""
    ctx.ensure_object(dict)
    ctx.obj["debug"] = debug


app.command(name="build", help="Build or incrementally update the knowledge graph.")(build_command)
app.command(name="audit", help="Run the 9-stage graph-first security and bug audit.")(audit_command)
app.command(name="ask", help="Ask a natural-language question about the codebase.")(ask_command)
app.command(name="path", help="Trace the dependency path between two symbols.")(path_command)
app.command(name="clean", help="Inspect or delete cached graphs outside your repository.")(
    clean_command
)
app.add_typer(
    chronicle_app,
    name="chronicle",
    help="Track and query dual-clock knowledge graph evolution.",
)


def run() -> None:
    """Console-script entry point that displays ``openscanner`` in command usage."""
    app(prog_name="openscanner")


if __name__ == "__main__":
    run()

"""Rich terminal rendering helpers (spinners, Markdown panels, error panels)."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.table import Table

from codegraph_cli.integrations.graphify.models import BuildResult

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
    console.print(table)
    if result.stdout:
        console.print(result.stdout)

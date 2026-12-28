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

from codegraph_cli.integrations.graph.models import BuildResult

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

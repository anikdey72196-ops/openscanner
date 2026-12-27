"""``openscanner web`` CLI command to launch the beginner-friendly website."""

from __future__ import annotations

import threading
import webbrowser
from typing import Annotated

import typer

from codegraph_cli.cli import ui
from codegraph_cli.core.exceptions import CodeGraphError
from codegraph_cli.web.server import create_server


def _resolve_debug(ctx: typer.Context, debug: bool) -> bool:
    parent_debug = bool(ctx.obj.get("debug")) if isinstance(ctx.obj, dict) else False
    return debug or parent_debug


def web_command(
    ctx: typer.Context,
    host: Annotated[
        str,
        typer.Option("--host", help="Host interface to bind the web server to."),
    ] = "127.0.0.1",
    port: Annotated[
        int,
        typer.Option("--port", "-p", min=1, max=65535, help="Port number for the web server."),
    ] = 8765,
    open_browser: Annotated[
        bool,
        typer.Option(
            "--open/--no-open",
            help="Automatically open the website in your default browser.",
        ),
    ] = True,
    debug: Annotated[
        bool,
        typer.Option("--debug", help="Show server request logs and full tracebacks on error."),
    ] = False,
) -> None:
    """Start the OpenScanner website for beginners who prefer a visual interface."""
    show_debug = _resolve_debug(ctx, debug)
    url = f"http://{host}:{port}"
    try:
        server = create_server(host=host, port=port, debug=show_debug)
    except OSError as exc:
        ui.print_error(
            f"Could not start web server at {url}: {exc}\nTry a different port with --port.",
            show_traceback=show_debug,
        )
        raise typer.Exit(code=1) from exc
    except CodeGraphError as exc:
        ui.print_error(str(exc), show_traceback=show_debug)
        raise typer.Exit(code=1) from exc

    ui.print_panel(
        "OpenScanner Web Ready",
        f"Open in your browser: {url}\nPress Ctrl+C to stop the server.",
        style="green",
    )

    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        typer.echo("\nStopping OpenScanner web server.")
    finally:
        server.server_close()

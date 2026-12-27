"""Zero-dependency HTTP server powering the OpenScanner beginner web interface."""

from __future__ import annotations

import json
import mimetypes
import re
import shutil
import sys
import tempfile
import traceback
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from codegraph_cli import __version__
from codegraph_cli.core.config import Settings, load_settings
from codegraph_cli.core.exceptions import (
    CodeGraphError,
    ConfigError,
    GraphNotBuiltError,
    ProjectValidationError,
)
from codegraph_cli.core.validator import (
    AUDIO_EXTENSIONS,
    MAX_ARCHIVE_BYTES,
    MAX_EXTRACTED_BYTES,
    PHOTO_EXTENSIONS,
    VIDEO_EXTENSIONS,
)
from codegraph_cli.web.workspace import WebWorkspaceManager

STATIC_DIR = Path(__file__).resolve().parent / "static"
_MAX_JSON_BYTES = 1 * 1024 * 1024
_MAX_UPLOAD_BYTES = MAX_ARCHIVE_BYTES + 1024

_PROJECT_ROUTE_RE = re.compile(r"^/api/projects/([a-zA-Z0-9_-]+)(?:/(build|graph|ask|path))?$")

_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "img-src 'self' data:; "
        "style-src 'self'; "
        "script-src 'self'; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'"
    ),
}


def _llm_configured(settings: Settings) -> bool:
    return settings.has_llm_configured()


def _resolve_graph_bin(executable: str) -> str | None:
    found = shutil.which(executable)
    if found:
        return found
    if executable == "graphify":
        scripts_dir = Path(sys.executable).resolve().parent
        for candidate in (scripts_dir / "graphify.exe", scripts_dir / "graphify"):
            if candidate.is_file():
                return str(candidate)
    return None


def _graph_available(manager: WebWorkspaceManager) -> bool:
    return _resolve_graph_bin(manager.orchestrator.runner.executable) is not None


def _make_handler(manager: WebWorkspaceManager, *, debug: bool = False):
    class OpenScannerHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            if debug:
                super().log_message(format, *args)

        def _send_headers_common(self, content_type: str, content_length: int) -> None:
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(content_length))
            self.send_header("Cache-Control", "no-store")
            for header, value in _SECURITY_HEADERS.items():
                self.send_header(header, value)

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self._send_headers_common("application/json; charset=utf-8", len(body))
            self.end_headers()
            self.wfile.write(body)

        def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self._send_headers_common(content_type, len(body))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            raw_len = self.headers.get("Content-Length")
            if not raw_len:
                return {}
            try:
                length = int(raw_len)
            except ValueError as exc:
                raise CodeGraphError("Invalid Content-Length header.") from exc
            if length < 0 or length > _MAX_JSON_BYTES:
                raise CodeGraphError("Request payload is too large.")
            raw = self.rfile.read(length) if length else b""
            if not raw:
                return {}
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise CodeGraphError("Invalid JSON request body.") from exc
            if not isinstance(parsed, dict):
                raise CodeGraphError("Expected a JSON object.")
            return parsed

        def _read_upload_to_temp(self) -> Path:
            raw_len = self.headers.get("Content-Length")
            if not raw_len:
                raise ProjectValidationError(
                    "Uploaded file is empty or missing Content-Length.",
                    report={"valid": False, "reasons": ["Uploaded file is empty."]},
                )
            try:
                length = int(raw_len)
            except ValueError as exc:
                raise ProjectValidationError(
                    "Invalid upload Content-Length header.",
                    report={"valid": False, "reasons": ["Invalid upload header."]},
                ) from exc
            if length <= 0:
                raise ProjectValidationError(
                    "Uploaded file is empty.",
                    report={"valid": False, "reasons": ["Uploaded file is empty."]},
                )
            if length > _MAX_UPLOAD_BYTES:
                self.close_connection = True
                max_mb = MAX_ARCHIVE_BYTES // (1024 * 1024)
                raise ProjectValidationError(
                    f"Upload exceeds maximum allowed size ({max_mb} MB).",
                    report={
                        "valid": False,
                        "reasons": [f"Upload exceeds {max_mb} MB limit."],
                    },
                )

            fd, tmp_name = tempfile.mkstemp(prefix="openscanner-upload-", suffix=".bin")
            tmp_path = Path(tmp_name)
            remaining = length
            try:
                with open(fd, "wb") as out:
                    while remaining > 0:
                        chunk = self.rfile.read(min(65536, remaining))
                        if not chunk:
                            break
                        out.write(chunk)
                        remaining -= len(chunk)
            except Exception:
                tmp_path.unlink(missing_ok=True)
                raise
            return tmp_path

        def _serve_static(self, rel_path: str) -> None:
            static_root = STATIC_DIR.resolve()
            clean_rel = "index.html" if rel_path in {"", "/"} else rel_path.lstrip("/")
            if clean_rel.startswith("static/"):
                clean_rel = clean_rel[len("static/") :]
            target = (static_root / clean_rel).resolve()
            if not target.is_relative_to(static_root) or not target.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})
                return
            mime, _ = mimetypes.guess_type(str(target))
            if target.suffix == ".js":
                mime = "application/javascript; charset=utf-8"
            elif target.suffix == ".css":
                mime = "text/css; charset=utf-8"
            elif target.suffix == ".html":
                mime = "text/html; charset=utf-8"
            self._send_bytes(
                HTTPStatus.OK,
                mime or "application/octet-stream",
                target.read_bytes(),
            )

        def _handle_error(self, exc: Exception) -> None:
            if isinstance(exc, ProjectValidationError):
                self._send_json(
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                    {
                        "error": str(exc),
                        "validation": exc.report,
                    },
                )
                return
            if isinstance(exc, GraphNotBuiltError):
                self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                return
            if isinstance(exc, ConfigError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            if isinstance(exc, CodeGraphError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            if debug:
                traceback.print_exc()
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "Unexpected server error while handling request."},
            )

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = unquote(parsed.path)
            try:
                if path == "/api/status":
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "version": __version__,
                            "graph_available": _graph_available(manager),
                            "llm_configured": _llm_configured(manager.settings),
                            "llm_provider": manager.settings.resolved_llm_provider(),
                            "llm_model": manager.settings.resolved_llm_model(),
                            "available_providers": manager.settings.configured_providers(),
                            "limits": {
                                "max_archive_mb": MAX_ARCHIVE_BYTES // (1024 * 1024),
                                "max_extracted_mb": MAX_EXTRACTED_BYTES // (1024 * 1024),
                                "blocked_video_count": len(VIDEO_EXTENSIONS),
                                "blocked_photo_count": len(PHOTO_EXTENSIONS),
                                "blocked_audio_count": len(AUDIO_EXTENSIONS),
                            },
                        },
                    )
                    return

                if path == "/api/projects":
                    projects = [manager.project_summary(p) for p in manager.list_projects()]
                    self._send_json(HTTPStatus.OK, {"projects": projects})
                    return

                match = _PROJECT_ROUTE_RE.match(path)
                if match and match.group(2) == "graph":
                    payload = manager.get_graph_payload(match.group(1))
                    self._send_json(HTTPStatus.OK, payload)
                    return

                if match and match.group(2) is None:
                    record = manager.get_project(match.group(1))
                    self._send_json(HTTPStatus.OK, {"project": manager.project_summary(record)})
                    return

                if path.startswith("/api/"):
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "API route not found."})
                    return

                self._serve_static(path)
            except Exception as exc:  # noqa: BLE001
                self._handle_error(exc)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = unquote(parsed.path)
            try:
                if path == "/api/projects/upload":
                    raw_name = self.headers.get("X-Filename") or "project.zip"
                    filename = unquote(raw_name)
                    tmp_path = self._read_upload_to_temp()
                    try:
                        record = manager.register_zip_upload(tmp_path, filename)
                    finally:
                        tmp_path.unlink(missing_ok=True)
                    self._send_json(
                        HTTPStatus.CREATED,
                        {"project": manager.project_summary(record)},
                    )
                    return

                if path == "/api/projects/validate-local":
                    body = self._read_json()
                    report = manager.validate_local_folder(str(body.get("path", "")))
                    status = HTTPStatus.OK if report.valid else HTTPStatus.UNPROCESSABLE_ENTITY
                    self._send_json(status, {"validation": report.model_dump()})
                    return

                if path == "/api/projects/add-local":
                    body = self._read_json()
                    record = manager.register_local_folder(str(body.get("path", "")))
                    self._send_json(
                        HTTPStatus.CREATED,
                        {"project": manager.project_summary(record)},
                    )
                    return

                if path == "/api/projects/sample":
                    record = manager.create_sample_project()
                    self._send_json(
                        HTTPStatus.CREATED,
                        {"project": manager.project_summary(record)},
                    )
                    return

                match = _PROJECT_ROUTE_RE.match(path)
                if match:
                    project_id = match.group(1)
                    action = match.group(2)
                    body = self._read_json()
                    if action == "build":
                        update = bool(body.get("update", False))
                        result = manager.build_project(project_id, update=update)
                        self._send_json(HTTPStatus.OK, result)
                        return
                    if action == "ask":
                        question = str(body.get("question", ""))
                        raw = bool(body.get("raw", False))
                        result = manager.ask_project(project_id, question, raw=raw)
                        self._send_json(HTTPStatus.OK, result)
                        return
                    if action == "path":
                        source = str(body.get("source", ""))
                        target = str(body.get("target", ""))
                        raw = bool(body.get("raw", False))
                        result = manager.trace_project_path(project_id, source, target, raw=raw)
                        self._send_json(HTTPStatus.OK, result)
                        return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "API route not found."})
            except Exception as exc:  # noqa: BLE001
                self._handle_error(exc)

        def do_DELETE(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = unquote(parsed.path)
            try:
                match = _PROJECT_ROUTE_RE.match(path)
                if match and match.group(2) is None:
                    result = manager.delete_project(match.group(1))
                    self._send_json(HTTPStatus.OK, result)
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "API route not found."})
            except Exception as exc:  # noqa: BLE001
                self._handle_error(exc)

    return OpenScannerHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    *,
    settings: Settings | None = None,
    manager: WebWorkspaceManager | None = None,
    debug: bool = False,
) -> ThreadingHTTPServer:
    """Create and return a configured :class:`ThreadingHTTPServer` without blocking."""
    resolved_settings = settings or load_settings()
    if resolved_settings.graph_bin == "graphify" and shutil.which("graphify") is None:
        sibling = _resolve_graph_bin("graphify")
        if sibling:
            resolved_settings = resolved_settings.model_copy(update={"graph_bin": sibling})
    resolved_manager = manager or WebWorkspaceManager(resolved_settings)
    handler = _make_handler(resolved_manager, debug=debug)
    return ThreadingHTTPServer((host, port), handler)


def run_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    *,
    debug: bool = False,
) -> None:
    """Start the OpenScanner web server and block until interrupted."""
    server = create_server(host=host, port=port, debug=debug)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

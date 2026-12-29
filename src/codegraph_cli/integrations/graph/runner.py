"""Safe subprocess adapter around the knowledge graph CLI binary.

Redirects all graph output to an external background directory so no
unnecessary files are created inside the user's repo.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

from codegraph_cli.core.exceptions import GraphError
from codegraph_cli.integrations.graph.models import BuildResult, SubgraphResult
from codegraph_cli.integrations.graph.parser import (
    GRAPH_DIR_NAME,
    GRAPH_JSON_NAME,
    GRAPH_REPORT_NAME,
)

_INSTALL_HINT = (
    "Ensure the graph engine binary is installed on PATH or set GRAPH_BIN in your .env file."
)


class GraphRunner:
    """Executes graph CLI commands safely with argument lists and timeouts."""

    def __init__(self, executable: str = "graphify", timeout: int = 120) -> None:
        self.executable = executable
        self.timeout = timeout

    def _resolve_executable(self) -> str | None:
        """Resolve the graph executable from ``PATH`` or next to ``sys.executable``."""
        resolved = shutil.which(self.executable)
        if resolved is not None:
            return resolved
        # In isolated installs (e.g. uv tool / pipx), dependency scripts live beside
        # sys.executable even when they are not exposed on the global PATH.
        if Path(self.executable).name != self.executable:
            return None
        bin_dir = Path(sys.executable).resolve().parent
        candidates = [self.executable]
        if os.name == "nt" and not Path(self.executable).suffix:
            candidates.extend(f"{self.executable}{ext}" for ext in (".exe", ".cmd", ".bat"))
        for name in candidates:
            candidate = bin_dir / name
            if candidate.is_file():
                return str(candidate)
        return None

    def ensure_available(self) -> str:
        """Verify the graph executable exists on ``PATH`` or beside ``sys.executable``."""
        resolved = self._resolve_executable()
        if resolved is None:
            raise GraphError(
                f"'{self.executable}' executable not found on PATH. {_INSTALL_HINT}"
            )
        return resolved

    def _build_env(self, output_dir: Path | None) -> dict[str, str] | None:
        if output_dir is None:
            return None
        resolved = output_dir.resolve()
        resolved.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ)
        env["GRAPHIFY_OUT"] = str(resolved)
        return env

    def _run(
        self,
        args: list[str],
        *,
        cwd: Path,
        output_dir: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        executable = self.executable
        if shutil.which(self.executable) is None:
            fallback = self._resolve_executable()
            if fallback is not None:
                executable = fallback
        cmd = [executable, *args]
        env = self._build_env(output_dir)
        run_kwargs: dict[str, object] = {
            "cwd": str(cwd),
            "capture_output": True,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "shell": False,
            "check": False,
            "timeout": self.timeout,
        }
        if env is not None:
            run_kwargs["env"] = env

        try:
            completed = subprocess.run(cmd, **run_kwargs)  # type: ignore[arg-type]
        except FileNotFoundError as exc:
            raise GraphError(
                f"'{self.executable}' executable not found on PATH. {_INSTALL_HINT}"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise GraphError(
                f"Graph command timed out after {self.timeout}s: {' '.join(cmd)}"
            ) from exc

        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout).strip() or "unknown error"
            raise GraphError(
                f"Graph command failed (exit {completed.returncode}): {detail}"
            )
        return completed

    def build(
        self,
        repo_path: Path,
        *,
        update: bool = False,
        no_viz: bool = False,
        output_dir: Path | None = None,
    ) -> BuildResult:
        """Build or incrementally update the graph writing artifacts to ``output_dir``."""
        args = ["update", "."] if update else ["."]
        # `update` rejects `--no-viz` in 0.9.x; remove graph.html after if requested.
        if no_viz and not update:
            args.append("--no-viz")

        completed = self._run(args, cwd=repo_path, output_dir=output_dir)
        graph_dir = output_dir.resolve() if output_dir is not None else repo_path / GRAPH_DIR_NAME
        graph_path = graph_dir / GRAPH_JSON_NAME
        report_path = graph_dir / GRAPH_REPORT_NAME
        stdout_parts = [completed.stdout.strip()] if completed.stdout.strip() else []
        stderr_parts = [completed.stderr.strip()] if completed.stderr.strip() else []

        # Full extract writes graph.json without GRAPH_REPORT.md in 0.9.x;
        # run `cluster-only --no-label` so ask/path have the report immediately.
        if not update and graph_path.is_file() and not report_path.is_file():
            cluster_args = ["cluster-only", ".", "--graph", str(graph_path), "--no-label"]
            if no_viz:
                cluster_args.append("--no-viz")
            cluster_completed = self._run(cluster_args, cwd=repo_path, output_dir=output_dir)
            if cluster_completed.stdout.strip():
                stdout_parts.append(cluster_completed.stdout.strip())
            if cluster_completed.stderr.strip():
                stderr_parts.append(cluster_completed.stderr.strip())

        if no_viz:
            html_file = graph_dir / "graph.html"
            if html_file.is_file():
                html_file.unlink(missing_ok=True)

        return BuildResult(
            repo_path=repo_path,
            update=update,
            no_viz=no_viz,
            stdout="\n".join(stdout_parts),
            stderr="\n".join(stderr_parts),
            graph_path=graph_path,
            report_path=report_path,
        )

    def refresh_files(
        self,
        repo_path: Path,
        paths: list[Path],
        *,
        no_viz: bool = True,
        output_dir: Path | None = None,
    ) -> BuildResult:
        """Validate modified ``paths`` inside ``repo_path`` and refresh the graph incrementally."""
        root = repo_path.resolve()
        validated: list[Path] = []
        for raw_path in paths:
            candidate = raw_path if raw_path.is_absolute() else root / raw_path
            resolved = candidate.resolve()
            try:
                resolved.relative_to(root)
            except ValueError as exc:
                raise GraphError(
                    f"Cannot refresh path outside repository root: '{raw_path}'."
                ) from exc
            validated.append(resolved)

        if not validated:
            raise GraphError("refresh_files requires at least one repository file path.")
        # Underlying graph CLI supports whole-repo incremental `update .` (no per-file flag).
        return self.build(root, update=True, no_viz=no_viz, output_dir=output_dir)

    def query(
        self,
        repo_path: Path,
        question: str,
        *,
        output_dir: Path | None = None,
    ) -> SubgraphResult:
        """Run ``query <question>`` against the background or local graph."""
        args = ["query", question]
        if output_dir is not None:
            args.extend(["--graph", str(output_dir.resolve() / GRAPH_JSON_NAME)])
        completed = self._run(args, cwd=repo_path, output_dir=output_dir)
        return SubgraphResult(
            kind="query",
            query=question,
            raw_output=completed.stdout.strip(),
            command=[self.executable, *args],
        )

    def path(
        self,
        repo_path: Path,
        source: str,
        target: str,
        *,
        output_dir: Path | None = None,
    ) -> SubgraphResult:
        """Run ``path <source> <target>`` against the background or local graph."""
        args = ["path", source, target]
        if output_dir is not None:
            args.extend(["--graph", str(output_dir.resolve() / GRAPH_JSON_NAME)])
        completed = self._run(args, cwd=repo_path, output_dir=output_dir)
        return SubgraphResult(
            kind="path",
            query=f"{source} -> {target}",
            raw_output=completed.stdout.strip(),
            source=source,
            target=target,
            command=[self.executable, *args],
        )

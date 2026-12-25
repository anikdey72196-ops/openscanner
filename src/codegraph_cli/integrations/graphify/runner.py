"""Safe subprocess adapter around the ``graphify`` CLI binary.

Redirects all Graphify output to an external background directory via
``GRAPHIFY_OUT`` so no unnecessary files are created inside the user's repo.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from codegraph_cli.core.exceptions import GraphifyError
from codegraph_cli.integrations.graphify.models import BuildResult, SubgraphResult
from codegraph_cli.integrations.graphify.parser import (
    GRAPH_DIR_NAME,
    GRAPH_JSON_NAME,
    GRAPH_REPORT_NAME,
)

_INSTALL_HINT = "Install it with `pip install graphifyy` or set GRAPHIFY_BIN in your .env file."


class GraphifyRunner:
    """Executes ``graphify`` CLI commands safely with argument lists and timeouts."""

    def __init__(self, executable: str = "graphify", timeout: int = 120) -> None:
        self.executable = executable
        self.timeout = timeout

    def ensure_available(self) -> str:
        """Verify the ``graphify`` executable exists in ``PATH``."""
        resolved = shutil.which(self.executable)
        if resolved is None:
            raise GraphifyError(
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
        cmd = [self.executable, *args]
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
            raise GraphifyError(
                f"'{self.executable}' executable not found on PATH. {_INSTALL_HINT}"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise GraphifyError(
                f"Graphify command timed out after {self.timeout}s: {' '.join(cmd)}"
            ) from exc

        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout).strip() or "unknown error"
            raise GraphifyError(
                f"Graphify command failed (exit {completed.returncode}): {detail}"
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
        """Run ``graphify .`` or ``graphify update .`` writing artifacts to ``output_dir``."""
        args = ["update", "."] if update else ["."]
        # `graphify update` rejects `--no-viz` in 0.9.x; remove graph.html after if requested.
        if no_viz and not update:
            args.append("--no-viz")

        completed = self._run(args, cwd=repo_path, output_dir=output_dir)
        graph_dir = output_dir.resolve() if output_dir is not None else repo_path / GRAPH_DIR_NAME
        graph_path = graph_dir / GRAPH_JSON_NAME
        report_path = graph_dir / GRAPH_REPORT_NAME
        stdout_parts = [completed.stdout.strip()] if completed.stdout.strip() else []
        stderr_parts = [completed.stderr.strip()] if completed.stderr.strip() else []

        # `graphify .` (extract) writes graph.json without GRAPH_REPORT.md in 0.9.x;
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

    def query(
        self,
        repo_path: Path,
        question: str,
        *,
        output_dir: Path | None = None,
    ) -> SubgraphResult:
        """Run ``graphify query <question>`` against the background or local graph."""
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
        """Run ``graphify path <source> <target>`` against the background or local graph."""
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

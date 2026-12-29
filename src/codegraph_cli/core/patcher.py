"""Safe, stdlib-only unified diff parser and applier with repo-root path containment."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from codegraph_cli.core.exceptions import AuditError

_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@dataclass(slots=True)
class DiffHunk:
    """A single ``@@ ... @@`` hunk inside a unified diff."""

    old_start: int
    old_count: int
    new_start: int
    new_count: int
    lines: list[str] = field(default_factory=list)


@dataclass(slots=True)
class FilePatch:
    """Parsed unified diff targeting a single repository-relative file."""

    path: str
    diff_text: str
    hunks: list[DiffHunk] = field(default_factory=list)
    is_new_file: bool = False
    is_delete_file: bool = False


def _normalize_diff_path(raw_header: str) -> str:
    cleaned = raw_header.strip().split("\t", 1)[0].strip()
    if cleaned in {"/dev/null", ""}:
        return "/dev/null"
    if cleaned.startswith(("a/", "b/")):
        cleaned = cleaned[2:]
    return cleaned.replace("\\", "/")


def parse_unified_diff(diff_text: str) -> list[FilePatch]:
    """Parse a multi-file unified diff string into :class:`FilePatch` entries."""
    lines = diff_text.splitlines()
    patches: list[FilePatch] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("--- "):
            if i + 1 >= len(lines) or not lines[i + 1].startswith("+++ "):
                raise AuditError(
                    f"Malformed unified diff near line {i + 1}: missing '+++ ' header."
                )
            old_path = _normalize_diff_path(lines[i][4:])
            new_path = _normalize_diff_path(lines[i + 1][4:])
            target_path = new_path if new_path != "/dev/null" else old_path
            if target_path == "/dev/null":
                raise AuditError("Unified diff entry has /dev/null for both old and new paths.")

            raw_chunk: list[str] = [lines[i], lines[i + 1]]
            i += 2
            hunks: list[DiffHunk] = []
            while i < len(lines):
                if lines[i].startswith("--- ") or lines[i].startswith("diff --git "):
                    break
                header_match = _HUNK_HEADER_RE.match(lines[i])
                if header_match:
                    old_start = int(header_match.group(1))
                    old_count = int(header_match.group(2) or "1")
                    new_start = int(header_match.group(3))
                    new_count = int(header_match.group(4) or "1")
                    hunk = DiffHunk(
                        old_start=old_start,
                        old_count=old_count,
                        new_start=new_start,
                        new_count=new_count,
                    )
                    raw_chunk.append(lines[i])
                    i += 1
                    while i < len(lines):
                        hl = lines[i]
                        if (
                            hl.startswith("--- ")
                            or hl.startswith("diff --git ")
                            or hl.startswith("@@ ")
                        ):
                            break
                        if hl.startswith((" ", "+", "-")):
                            hunk.lines.append(hl)
                            raw_chunk.append(hl)
                            i += 1
                        elif hl.startswith("\\ No newline"):
                            raw_chunk.append(hl)
                            i += 1
                        else:
                            # Stop cleanly on trailing commentary/blank lines after hunks.
                            break
                    hunks.append(hunk)
                else:
                    i += 1

            patches.append(
                FilePatch(
                    path=target_path,
                    diff_text="\n".join(raw_chunk) + "\n",
                    hunks=hunks,
                    is_new_file=old_path == "/dev/null",
                    is_delete_file=new_path == "/dev/null",
                )
            )
            continue
        i += 1

    if not patches:
        raise AuditError("No valid file patches found in unified diff.")
    return patches


def resolve_repo_file(repo_path: Path, rel_path: str) -> Path:
    """Resolve ``rel_path`` safely inside ``repo_path`` (blocks path traversal)."""
    if not rel_path or rel_path.startswith("/") or Path(rel_path).is_absolute():
        raise AuditError(f"Refusing to patch absolute path outside repository: '{rel_path}'.")
    root = repo_path.resolve()
    target = (root / rel_path).resolve()
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise AuditError(
            f"Refusing to patch path outside repository root: '{rel_path}'."
        ) from exc
    return target


def apply_file_patch(repo_path: Path, patch: FilePatch) -> Path:
    """Apply a single verified :class:`FilePatch` to disk and return the modified path."""
    target = resolve_repo_file(repo_path, patch.path)
    if patch.is_delete_file:
        raise AuditError(f"Refusing automated file deletion for '{patch.path}'.")
    if not patch.hunks:
        raise AuditError(f"Patch for '{patch.path}' contains no hunks.")

    if patch.is_new_file:
        new_lines: list[str] = []
        for hunk in patch.hunks:
            for entry in hunk.lines:
                if entry.startswith("+"):
                    new_lines.append(entry[1:])
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("\n".join(new_lines) + ("\n" if new_lines else ""), encoding="utf-8")
        return target

    if not target.is_file():
        raise AuditError(f"Target file does not exist for patch: '{patch.path}'.")

    original_text = target.read_text(encoding="utf-8")
    had_trailing_newline = original_text.endswith("\n")
    eol = "\r\n" if "\r\n" in original_text else "\n"
    source_lines = original_text.splitlines()

    result_lines = list(source_lines)
    line_offset = 0
    for hunk in patch.hunks:
        expected_idx = max(0, hunk.old_start - 1 + line_offset)
        old_chunk = [ln[1:] for ln in hunk.lines if ln.startswith((" ", "-"))]
        new_chunk = [ln[1:] for ln in hunk.lines if ln.startswith((" ", "+"))]

        match_idx = _find_hunk_position(result_lines, old_chunk, expected_idx)
        if match_idx is None:
            raise AuditError(
                f"Patch hunk at line {hunk.old_start} does not match current content of "
                f"'{patch.path}'. Refusing to write."
            )
        end_idx = match_idx + len(old_chunk)
        result_lines[match_idx:end_idx] = new_chunk
        line_offset += len(new_chunk) - len(old_chunk)

    updated = eol.join(result_lines)
    if had_trailing_newline or updated:
        updated += eol
    target.write_text(updated, encoding="utf-8")
    return target


def _find_hunk_position(
    lines: list[str],
    old_chunk: list[str],
    expected_idx: int,
) -> int | None:
    if not old_chunk:
        return min(expected_idx, len(lines))
    end_expected = expected_idx + len(old_chunk)
    if end_expected <= len(lines) and lines[expected_idx:end_expected] == old_chunk:
        return expected_idx
    # Allow small drift if an earlier line shifted, only if match is unique.
    matches = [
        idx
        for idx in range(0, len(lines) - len(old_chunk) + 1)
        if lines[idx : idx + len(old_chunk)] == old_chunk
    ]
    if len(matches) == 1:
        return matches[0]
    return None

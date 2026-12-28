"""Dual-clock graph chronicle for OpenScanner.

``graph.json`` only represents the latest snapshot of a repository. This module
adds an optional append-only log (``chronicle.json`` in OpenScanner's external
cache directory) that tracks how symbols and dependencies evolve across two
independent time axes without changing ``graph.json``:

* **event time** -- when a fact was true in the repository (typically the HEAD
  committer timestamp).
* **record time** -- when OpenScanner captured the fact.

A third, date-independent **revision axis** stamps snapshots with a git commit
SHA so :func:`at_revision` reconstructs the exact graph even when commit dates
collide or arrive out of order.

Facts are never deleted. A fact removed in a full snapshot has its
``event_end`` closed (retired); a same-timestamp belief replacement has its
``recorded_end`` closed (corrected). Prior versions remain queryable.

File format (``schema: "openscanner-chronicle-v1"``)::

    {
      "schema": "openscanner-chronicle-v1",
      "entities": {"<entity id>": [<entry>, ...]},
      "relations": {"<source>\\x1f<target>\\x1f<relation>": [<entry>, ...]},
      "revisions": [{"seq": 0, "sha": "...", "short": "...", ...}]
    }

Stdlib-only and deterministic: wall-clock reads go through :func:`clock_iso`,
which honours ``OPENSCANNER_CLOCK`` for reproducible builds and tests.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from codegraph_cli.core.exceptions import GraphError

SCHEMA = "openscanner-chronicle-v1"

# ASCII Unit Separator cannot appear in node IDs, relation labels, or paths.
_KEY_SEP = "\x1f"

# Bookkeeping fields ignored during change detection so pure line-number shifts
# or internal markers do not create noisy entries. Full payloads are still
# preserved in ``data`` for faithful snapshot reconstruction.
_IGNORED_MARKERS = frozenset({"_origin", "_src", "_tgt"})
_IGNORED_ENTITY_KEYS = _IGNORED_MARKERS | {"id", "source_location"}
_IGNORED_RELATION_KEYS = _IGNORED_MARKERS | {"source", "target", "source_location"}

# Deterministic extraction outranks inferred relations during trust merges.
_TRUST_RANK = {"EXTRACTED": 2, "INFERRED": 1}


class MergeStrategy:
    """Policy used when an incoming snapshot disagrees with a live entry."""

    LATEST_WRITE = "latest-write"  # newest recorded entry always wins
    TRUST = "trust"  # higher confidence/weight wins; tie -> incoming
    LATEST_EVENT = "latest-event"  # newer event_start wins; tie -> incoming

    ALL = (LATEST_WRITE, TRUST, LATEST_EVENT)


def clock_iso() -> str:
    """Return current record time as UTC ISO-8601 (honours ``OPENSCANNER_CLOCK``)."""
    override = os.environ.get("OPENSCANNER_CLOCK")
    if override:
        try:
            dt = datetime.fromisoformat(override)
        except ValueError:
            dt = None
        if dt is not None:
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            return dt.astimezone(UTC).isoformat()
    return datetime.now(UTC).isoformat()


def git_commit_time(path: str | Path) -> str | None:
    """Return HEAD committer timestamp for the repo containing ``path`` as UTC ISO."""
    p = Path(path)
    cwd = str(p if p.is_dir() else p.parent)
    try:
        out = subprocess.run(
            ["git", "-C", cwd, "show", "-s", "--format=%cI", "HEAD"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    stamp = out.stdout.strip()
    if not stamp:
        return None
    try:
        dt = datetime.fromisoformat(stamp)
    except ValueError:
        return None
    return dt.astimezone(UTC).isoformat()


def git_head_sha(path: str | Path) -> str | None:
    """Return full HEAD commit SHA for the repo containing ``path``, or ``None``."""
    p = Path(path)
    cwd = str(p if p.is_dir() else p.parent)
    try:
        out = subprocess.run(
            ["git", "-C", cwd, "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    sha = out.stdout.strip()
    return sha if (out.returncode == 0 and sha) else None


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    """Write compact JSON atomically via temp file + ``os.replace``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    target = path.resolve() if path.is_symlink() else path
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _edges_of(graph: dict[str, Any]) -> list[dict[str, Any]]:
    if "links" in graph:
        return list(graph.get("links") or [])
    return list(graph.get("edges") or [])


def relation_key(edge: dict[str, Any]) -> str:
    """Return composite key ``source\\x1ftarget\\x1frelation`` for an edge dict."""
    src = edge.get("_src", edge.get("source", ""))
    tgt = edge.get("_tgt", edge.get("target", ""))
    rel = edge.get("relation", "")
    return f"{src}{_KEY_SEP}{tgt}{_KEY_SEP}{rel}"


def _fingerprint(data: dict[str, Any], drop: frozenset[str]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if k not in drop}


def _is_active_belief(entry: dict[str, Any]) -> bool:
    return entry.get("recorded_end") is None


def _live_entry(entries: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Return the entry that is active on both the event and record axes."""
    for entry in entries:
        if entry.get("recorded_end") is None and entry.get("event_end") is None:
            return entry
    return None


def _trust_score(data: dict[str, Any]) -> tuple[int, float]:
    conf = _TRUST_RANK.get(str(data.get("confidence", "")), 0)
    try:
        weight = float(data.get("weight", 0.0))
    except (TypeError, ValueError):
        weight = 0.0
    return (conf, weight)


def incoming_wins(
    current_data: dict[str, Any],
    incoming_data: dict[str, Any],
    strategy: str,
) -> bool:
    """Decide whether ``incoming_data`` replaces ``current_data`` under ``strategy``."""
    if strategy == MergeStrategy.TRUST:
        return _trust_score(incoming_data) >= _trust_score(current_data)
    if strategy == MergeStrategy.LATEST_EVENT:
        return str(incoming_data.get("_event_start") or "") >= str(
            current_data.get("_event_start") or ""
        )
    return True


@dataclass
class RecordReport:
    """Counters summarizing changes applied by :func:`record`."""

    created: int = 0
    restored: int = 0
    evolved: int = 0
    corrected: int = 0
    unchanged: int = 0
    retired: int = 0
    retained: int = 0

    def as_dict(self) -> dict[str, int]:
        return {
            "created": self.created,
            "restored": self.restored,
            "evolved": self.evolved,
            "corrected": self.corrected,
            "unchanged": self.unchanged,
            "retired": self.retired,
            "retained": self.retained,
        }


def empty_chronicle() -> dict[str, Any]:
    """Return a new, empty chronicle store."""
    return {"schema": SCHEMA, "entities": {}, "relations": {}, "revisions": []}


def load_chronicle(path: str | Path) -> dict[str, Any]:
    """Load ``chronicle.json`` or return an empty store when absent."""
    p = Path(path)
    if not p.exists():
        return empty_chronicle()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise GraphError(f"Failed to parse chronicle file at {p}: {exc}") from exc
    if not isinstance(data, dict) or "entities" not in data or "relations" not in data:
        raise GraphError(f"{p} is not a valid OpenScanner chronicle file.")
    data.setdefault("schema", SCHEMA)
    data.setdefault("revisions", [])
    return data


def save_chronicle(path: str | Path, chronicle: dict[str, Any]) -> None:
    """Persist ``chronicle`` atomically to ``path``."""
    _write_json_atomic(Path(path), chronicle)


def _make_entry(
    data: dict[str, Any],
    event_time: str,
    recorded_time: str,
    rev_seq: int | None = None,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "event_start": event_time,
        "event_end": None,
        "recorded_start": recorded_time,
        "recorded_end": None,
        "data": data,
    }
    if rev_seq is not None:
        entry["rev_start"] = rev_seq
        entry["rev_end"] = None
    return entry


def _close_revision(entry: dict[str, Any], rev_seq: int | None) -> None:
    if rev_seq is not None and "rev_start" in entry and entry.get("rev_end") is None:
        entry["rev_end"] = rev_seq


def _record_bucket(
    bucket: dict[str, list[dict[str, Any]]],
    incoming: dict[str, dict[str, Any]],
    *,
    event_time: str,
    recorded_time: str,
    strategy: str,
    full_scope: bool,
    drop: frozenset[str],
    report: RecordReport,
    rev_seq: int | None = None,
) -> None:
    for key, data in incoming.items():
        entries = bucket.setdefault(key, [])
        cur = _live_entry(entries)
        new_fp = _fingerprint(data, drop)
        if cur is None:
            is_restore = len(entries) > 0
            entries.append(_make_entry(data, event_time, recorded_time, rev_seq))
            if is_restore:
                report.restored += 1
            else:
                report.created += 1
            continue
        cur_fp = _fingerprint(cur["data"], drop)
        if cur_fp == new_fp:
            report.unchanged += 1
            continue
        cur_ctx = {**cur["data"], "_event_start": cur.get("event_start")}
        inc_ctx = {**data, "_event_start": event_time}
        if not incoming_wins(cur_ctx, inc_ctx, strategy):
            report.retained += 1
            continue
        if event_time > str(cur.get("event_start") or ""):
            cur["event_end"] = event_time
            _close_revision(cur, rev_seq)
            entries.append(_make_entry(data, event_time, recorded_time, rev_seq))
            report.evolved += 1
        else:
            cur["recorded_end"] = recorded_time
            _close_revision(cur, rev_seq)
            entries.append(_make_entry(data, event_time, recorded_time, rev_seq))
            report.corrected += 1

    if full_scope:
        for key, entries in bucket.items():
            if key in incoming:
                continue
            cur = _live_entry(entries)
            if cur is not None:
                cur["event_end"] = event_time
                _close_revision(cur, rev_seq)
                report.retired += 1


def record(
    chronicle: dict[str, Any],
    graph: dict[str, Any],
    *,
    event_time: str | None = None,
    recorded_time: str | None = None,
    strategy: str = MergeStrategy.LATEST_WRITE,
    full_scope: bool = True,
    commit: str | None = None,
) -> RecordReport:
    """Append a graph snapshot into ``chronicle`` in place."""
    if strategy not in MergeStrategy.ALL:
        valid = ", ".join(MergeStrategy.ALL)
        raise GraphError(f"Unknown merge strategy {strategy!r}. Choose one of: {valid}.")

    recorded_time = recorded_time or clock_iso()
    event_time = event_time or recorded_time
    report = RecordReport()

    rev_seq: int | None = None
    if commit:
        revisions = chronicle.setdefault("revisions", [])
        rev_seq = len(revisions)
        revisions.append(
            {
                "seq": rev_seq,
                "sha": commit,
                "short": commit[:12],
                "event_time": event_time,
                "recorded_time": recorded_time,
            }
        )

    entities_in = {
        str(n["id"]): n
        for n in graph.get("nodes", [])
        if isinstance(n, dict) and n.get("id")
    }
    relations_in = {relation_key(e): e for e in _edges_of(graph) if isinstance(e, dict)}

    _record_bucket(
        chronicle["entities"],
        entities_in,
        event_time=event_time,
        recorded_time=recorded_time,
        strategy=strategy,
        full_scope=full_scope,
        drop=_IGNORED_ENTITY_KEYS,
        report=report,
        rev_seq=rev_seq,
    )
    _record_bucket(
        chronicle["relations"],
        relations_in,
        event_time=event_time,
        recorded_time=recorded_time,
        strategy=strategy,
        full_scope=full_scope,
        drop=_IGNORED_RELATION_KEYS,
        report=report,
        rev_seq=rev_seq,
    )
    return report


def _within(start: str | None, end: str | None, instant: str) -> bool:
    if start is not None and instant < start:
        return False
    if end is not None and instant >= end:
        return False
    return True


def _is_visible(entry: dict[str, Any], event_at: str, recorded_at: str) -> bool:
    return _within(entry.get("event_start"), entry.get("event_end"), event_at) and _within(
        entry.get("recorded_start"), entry.get("recorded_end"), recorded_at
    )


def snapshot(
    chronicle: dict[str, Any],
    *,
    event_at: str | None = None,
    recorded_at: str | None = None,
) -> dict[str, Any]:
    """Reconstruct the graph visible at ``(event_at, recorded_at)``."""
    now = clock_iso()
    event_at = event_at or now
    recorded_at = recorded_at or now

    nodes: list[dict[str, Any]] = []
    for entries in chronicle.get("entities", {}).values():
        hits = [e for e in entries if _is_visible(e, event_at, recorded_at)]
        if hits:
            chosen = max(hits, key=lambda e: str(e.get("recorded_start") or ""))
            nodes.append(dict(chosen["data"]))

    links: list[dict[str, Any]] = []
    for entries in chronicle.get("relations", {}).values():
        hits = [e for e in entries if _is_visible(e, event_at, recorded_at)]
        if hits:
            chosen = max(hits, key=lambda e: str(e.get("recorded_start") or ""))
            links.append(dict(chosen["data"]))

    return {"nodes": nodes, "links": links, "directed": True, "multigraph": False}


def _resolve_rev_seq(chronicle: dict[str, Any], sha: str) -> int:
    revisions = chronicle.get("revisions", [])
    matches = [
        r
        for r in revisions
        if r.get("sha") == sha or (len(sha) >= 4 and str(r.get("sha", "")).startswith(sha))
    ]
    if not matches:
        raise KeyError(f"no recorded revision matches {sha!r}")
    shas = {str(r["sha"]) for r in matches}
    if len(shas) > 1:
        matched = ", ".join(sorted(s[:12] for s in shas))
        raise ValueError(f"ambiguous revision {sha!r}: matches {matched}")
    return max(int(r["seq"]) for r in matches)


def _rev_visible(entry: dict[str, Any], seq: int) -> bool:
    start = entry.get("rev_start")
    if start is None:
        return False
    end = entry.get("rev_end")
    return int(start) <= seq and (end is None or seq < int(end))


def at_revision(chronicle: dict[str, Any], sha: str) -> dict[str, Any]:
    """Reconstruct the graph exactly as recorded at git commit ``sha``."""
    seq = _resolve_rev_seq(chronicle, sha)

    def materialize(bucket: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for entries in bucket.values():
            hits = [e for e in entries if _rev_visible(e, seq)]
            if hits:
                chosen = max(hits, key=lambda e: int(e.get("rev_start", -1)))
                out.append(dict(chosen["data"]))
        return out

    return {
        "nodes": materialize(chronicle.get("entities", {})),
        "links": materialize(chronicle.get("relations", {})),
        "directed": True,
        "multigraph": False,
    }


def _trace_row(kind: str, item: str, entry: dict[str, Any]) -> dict[str, Any]:
    data = entry.get("data") or {}
    return {
        "kind": kind,
        "item": item,
        "event_start": entry.get("event_start"),
        "event_end": entry.get("event_end"),
        "recorded_start": entry.get("recorded_start"),
        "recorded_end": entry.get("recorded_end"),
        "rev_start": entry.get("rev_start"),
        "rev_end": entry.get("rev_end"),
        "confidence": data.get("confidence"),
        "relation": data.get("relation"),
        "active": _is_active_belief(entry),
    }


def trace(chronicle: dict[str, Any], selector: str) -> list[dict[str, Any]]:
    """Return evolution rows matching ``selector`` (entity id/label or relation substring)."""
    rows: list[dict[str, Any]] = []
    for eid, entries in chronicle.get("entities", {}).items():
        label = entries[-1]["data"].get("label") if entries else None
        if selector == eid or selector == label:
            for entry in entries:
                rows.append(_trace_row("entity", eid, entry))
    for key, entries in chronicle.get("relations", {}).items():
        if selector in key:
            display = key.replace(_KEY_SEP, " -> ")
            for entry in entries:
                rows.append(_trace_row("relation", display, entry))
    rows.sort(key=lambda r: (str(r["item"]), str(r["recorded_start"] or "")))
    return rows


def _parse_line_span(loc: str | None) -> tuple[int, int] | None:
    if not loc:
        return None
    nums = re.findall(r"\d+", str(loc))
    if not nums:
        return None
    start = int(nums[0])
    end = int(nums[1]) if len(nums) > 1 else start
    if end < start:
        start, end = end, start
    return (start, end)


def _blob_lines_at(repo_root: str | Path, rel_path: str, sha: str) -> list[str] | None:
    try:
        out = subprocess.run(
            ["git", "-C", str(repo_root), "show", f"{sha}:./{rel_path}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    return out.stdout.splitlines()


def _worktree_lines(repo_root: str | Path, rel_path: str) -> list[str] | None:
    path = Path(repo_root) / rel_path
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None


def _pick_entry(
    entries: list[dict[str, Any]],
    *,
    rev_seq: int | None,
    event_at: str | None,
    recorded_at: str | None,
) -> dict[str, Any] | None:
    if rev_seq is not None:
        hits = [e for e in entries if _rev_visible(e, rev_seq)]
        if hits:
            return max(hits, key=lambda e: int(e.get("rev_start", -1)))
        return None
    if event_at is not None or recorded_at is not None:
        now = clock_iso()
        hits = [e for e in entries if _is_visible(e, event_at or now, recorded_at or now)]
        if hits:
            return max(hits, key=lambda e: str(e.get("recorded_start") or ""))
        return None
    return _live_entry(entries)


def _iter_targets(
    chronicle: dict[str, Any],
    selector: str,
) -> Iterator[tuple[str, str, list[dict[str, Any]]]]:
    for eid, entries in chronicle.get("entities", {}).items():
        label = entries[-1]["data"].get("label") if entries else None
        if selector == eid or selector == label:
            yield ("entity", str(label or eid), entries)
    for key, entries in chronicle.get("relations", {}).items():
        if selector in key:
            yield ("relation", key.replace(_KEY_SEP, " -> "), entries)


def proof(
    chronicle: dict[str, Any],
    selector: str,
    *,
    repo_root: str | Path,
    sha: str | None = None,
    event_at: str | None = None,
    recorded_at: str | None = None,
    context: int = 0,
    max_items: int = 50,
) -> list[dict[str, Any]]:
    """Return source lines backing each chronicle entry matching ``selector``."""
    rev_seq: int | None = None
    full_sha = sha or ""
    if sha is not None:
        rev_seq = _resolve_rev_seq(chronicle, sha)
        full_sha = next(
            (str(r["sha"]) for r in chronicle.get("revisions", []) if int(r["seq"]) == rev_seq),
            sha,
        )

    results: list[dict[str, Any]] = []
    for kind, label, entries in _iter_targets(chronicle, selector):
        if len(results) >= max_items:
            break
        entry = _pick_entry(entries, rev_seq=rev_seq, event_at=event_at, recorded_at=recorded_at)
        if entry is None:
            results.append(
                {
                    "kind": kind,
                    "item": label,
                    "file": None,
                    "line": None,
                    "lines": None,
                    "source": None,
                    "reason": "not present in this view",
                }
            )
            continue

        data = entry["data"]
        rel = data.get("source_file") or data.get("file")
        span = _parse_line_span(data.get("source_location"))
        row: dict[str, Any] = {
            "kind": kind,
            "item": label,
            "file": rel,
            "line": span[0] if span else None,
            "lines": None,
            "source": full_sha[:12] if sha is not None else "worktree",
        }
        if not rel or span is None:
            row["reason"] = "no source location recorded"
            results.append(row)
            continue

        src_lines = (
            _blob_lines_at(repo_root, str(rel), full_sha)
            if sha is not None
            else _worktree_lines(repo_root, str(rel))
        )
        if src_lines is None:
            row["reason"] = (
                "file absent at that revision" if sha is not None else "file not found in work tree"
            )
            results.append(row)
            continue

        start, end = span
        lo = max(1, start - max(context, 0))
        hi = min(len(src_lines), end + max(context, 0))
        if lo > len(src_lines):
            row["reason"] = "line past end of file at that revision"
            results.append(row)
            continue

        row["lines"] = [{"n": n, "text": src_lines[n - 1]} for n in range(lo, hi + 1)]
        results.append(row)
    return results


_SQLITE_SCHEMA = """
CREATE TABLE revisions (
    seq INTEGER PRIMARY KEY, sha TEXT, short TEXT,
    event_time TEXT, recorded_time TEXT
);
CREATE TABLE entries (
    kind TEXT, item TEXT,
    src TEXT, tgt TEXT,
    event_start TEXT, event_end TEXT,
    recorded_start TEXT, recorded_end TEXT,
    rev_start INTEGER, rev_end INTEGER,
    data TEXT
);
CREATE INDEX ix_rev ON entries (kind, rev_start, rev_end);
CREATE INDEX ix_event ON entries (kind, event_start, event_end, recorded_start, recorded_end);
CREATE INDEX ix_src ON entries (src);
CREATE INDEX ix_tgt ON entries (tgt);
"""


def pack_sqlite(chronicle: dict[str, Any], db_path: str | Path) -> dict[str, int]:
    """Pack ``chronicle`` into a fresh indexed SQLite database at ``db_path``."""
    p = Path(db_path)
    if p.exists():
        p.unlink()
    p.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(p))
    try:
        con.executescript(_SQLITE_SCHEMA)
        con.executemany(
            "INSERT INTO revisions VALUES (?,?,?,?,?)",
            [
                (
                    r.get("seq"),
                    r.get("sha"),
                    r.get("short"),
                    r.get("event_time"),
                    r.get("recorded_time"),
                )
                for r in chronicle.get("revisions", [])
            ],
        )
        rows = 0
        insert = "INSERT INTO entries VALUES (?,?,?,?,?,?,?,?,?,?,?)"
        for kind, bucket in (
            ("entity", chronicle.get("entities", {})),
            ("relation", chronicle.get("relations", {})),
        ):
            batch: list[tuple[Any, ...]] = []
            for item, entries in bucket.items():
                if kind == "relation":
                    parts = item.split(_KEY_SEP)
                    src = parts[0] if len(parts) > 0 else None
                    tgt = parts[1] if len(parts) > 1 else None
                else:
                    src = tgt = None
                for entry in entries:
                    batch.append(
                        (
                            kind,
                            item,
                            src,
                            tgt,
                            entry.get("event_start"),
                            entry.get("event_end"),
                            entry.get("recorded_start"),
                            entry.get("recorded_end"),
                            entry.get("rev_start"),
                            entry.get("rev_end"),
                            json.dumps(entry["data"], separators=(",", ":")),
                        )
                    )
                    if len(batch) >= 2000:
                        con.executemany(insert, batch)
                        rows += len(batch)
                        batch = []
            if batch:
                con.executemany(insert, batch)
                rows += len(batch)
        con.commit()
    finally:
        con.close()
    return {"entries": rows, "revisions": len(chronicle.get("revisions", []))}


def _resolve_rev_seq_sqlite(con: sqlite3.Connection, sha: str) -> int:
    rows = con.execute(
        "SELECT seq, sha FROM revisions WHERE sha = ? OR (length(?) >= 4 AND sha LIKE ?)",
        (sha, sha, sha + "%"),
    ).fetchall()
    if not rows:
        raise KeyError(f"no recorded revision matches {sha!r}")
    shas = {str(r[1]) for r in rows}
    if len(shas) > 1:
        matched = ", ".join(sorted(s[:12] for s in shas))
        raise ValueError(f"ambiguous revision {sha!r}: matches {matched}")
    return max(int(r[0]) for r in rows)


def _collapse_rows(rows: Any) -> list[dict[str, Any]]:
    chosen: dict[str, str] = {}
    for item, data_json, _rank in rows:
        chosen[str(item)] = str(data_json)
    return [json.loads(payload) for payload in chosen.values()]


def at_revision_sqlite(db_path: str | Path, sha: str) -> dict[str, Any]:
    """Indexed SQLite equivalent of :func:`at_revision`."""
    con = sqlite3.connect(str(db_path))
    try:
        seq = _resolve_rev_seq_sqlite(con, sha)

        def materialize(kind: str) -> list[dict[str, Any]]:
            cur = con.execute(
                "SELECT item, data, rev_start FROM entries "
                "WHERE kind = ? AND rev_start IS NOT NULL AND rev_start <= ? "
                "AND (rev_end IS NULL OR ? < rev_end) "
                "ORDER BY item, rev_start",
                (kind, seq, seq),
            )
            return _collapse_rows(cur)

        return {
            "nodes": materialize("entity"),
            "links": materialize("relation"),
            "directed": True,
            "multigraph": False,
        }
    finally:
        con.close()


def snapshot_sqlite(
    db_path: str | Path,
    *,
    event_at: str | None = None,
    recorded_at: str | None = None,
) -> dict[str, Any]:
    """Indexed SQLite equivalent of :func:`snapshot`."""
    now = clock_iso()
    event_at = event_at or now
    recorded_at = recorded_at or now
    con = sqlite3.connect(str(db_path))
    try:
        def materialize(kind: str) -> list[dict[str, Any]]:
            cur = con.execute(
                "SELECT item, data, recorded_start FROM entries "
                "WHERE kind = ? "
                "AND (event_start IS NULL OR event_start <= ?) "
                "AND (event_end IS NULL OR ? < event_end) "
                "AND (recorded_start IS NULL OR recorded_start <= ?) "
                "AND (recorded_end IS NULL OR ? < recorded_end) "
                "ORDER BY item, recorded_start",
                (kind, event_at, event_at, recorded_at, recorded_at),
            )
            return _collapse_rows(cur)

        return {
            "nodes": materialize("entity"),
            "links": materialize("relation"),
            "directed": True,
            "multigraph": False,
        }
    finally:
        con.close()


def _sql_filter(
    rev_seq: int | None,
    event_at: str | None,
    recorded_at: str | None,
) -> tuple[str, list[Any], str]:
    if rev_seq is not None:
        return (
            "rev_start IS NOT NULL AND rev_start <= ? AND (rev_end IS NULL OR ? < rev_end)",
            [rev_seq, rev_seq],
            "rev_start",
        )
    if event_at is not None or recorded_at is not None:
        now = clock_iso()
        ev = event_at or now
        rec = recorded_at or now
        return (
            "(event_start IS NULL OR event_start <= ?) "
            "AND (event_end IS NULL OR ? < event_end) "
            "AND (recorded_start IS NULL OR recorded_start <= ?) "
            "AND (recorded_end IS NULL OR ? < recorded_end)",
            [ev, ev, rec, rec],
            "recorded_start",
        )
    return ("event_end IS NULL AND recorded_end IS NULL", [], "recorded_start")


def related(
    chronicle: dict[str, Any],
    entity_id: str,
    *,
    sha: str | None = None,
    event_at: str | None = None,
    recorded_at: str | None = None,
) -> dict[str, Any]:
    """Return the incident subgraph for ``entity_id`` in the chosen temporal view."""
    rev_seq = _resolve_rev_seq(chronicle, sha) if sha is not None else None

    def pick(entries: list[dict[str, Any]]) -> dict[str, Any] | None:
        return _pick_entry(entries, rev_seq=rev_seq, event_at=event_at, recorded_at=recorded_at)

    edges: list[dict[str, Any]] = []
    peer_ids: set[str] = set()
    for key, entries in chronicle.get("relations", {}).items():
        parts = key.split(_KEY_SEP)
        if len(parts) < 2 or (parts[0] != entity_id and parts[1] != entity_id):
            continue
        entry = pick(entries)
        if entry is None:
            continue
        edges.append(dict(entry["data"]))
        peer_ids.add(parts[1] if parts[0] == entity_id else parts[0])

    own_entries = chronicle.get("entities", {}).get(entity_id)
    own = pick(own_entries) if own_entries else None
    peers: list[dict[str, Any]] = []
    for pid in sorted(peer_ids):
        pe = chronicle.get("entities", {}).get(pid)
        chosen = pick(pe) if pe else None
        if chosen is not None:
            peers.append(dict(chosen["data"]))
    return {
        "entity": dict(own["data"]) if own else None,
        "relations": edges,
        "peers": peers,
    }


def related_sqlite(
    db_path: str | Path,
    entity_id: str,
    *,
    sha: str | None = None,
    event_at: str | None = None,
    recorded_at: str | None = None,
) -> dict[str, Any]:
    """Indexed SQLite equivalent of :func:`related`."""
    con = sqlite3.connect(str(db_path))
    try:
        rev_seq = _resolve_rev_seq_sqlite(con, sha) if sha is not None else None
        clause, params, rank = _sql_filter(rev_seq, event_at, recorded_at)

        def pick_latest(cur: Any) -> dict[str, str]:
            out: dict[str, str] = {}
            for item, data_json, _rank in cur:
                out[str(item)] = str(data_json)
            return out

        rel_rows = con.execute(
            f"SELECT item, data, {rank} FROM entries "
            f"WHERE kind = 'relation' AND (src = ? OR tgt = ?) AND {clause} "
            f"ORDER BY item, {rank}",
            [entity_id, entity_id, *params],
        )
        chosen_rels = pick_latest(rel_rows)
        edges = [json.loads(payload) for payload in chosen_rels.values()]
        peer_ids: set[str] = set()
        for key in chosen_rels:
            parts = key.split(_KEY_SEP)
            if len(parts) >= 2:
                peer_ids.add(parts[1] if parts[0] == entity_id else parts[0])

        ids = [entity_id, *sorted(peer_ids)]
        placeholders = ",".join("?" * len(ids))
        ent_rows = con.execute(
            f"SELECT item, data, {rank} FROM entries "
            f"WHERE kind = 'entity' AND item IN ({placeholders}) AND {clause} "
            f"ORDER BY item, {rank}",
            [*ids, *params],
        )
        chosen_ents = pick_latest(ent_rows)
        own_data = chosen_ents.get(entity_id)
        peers = [json.loads(chosen_ents[pid]) for pid in sorted(peer_ids) if pid in chosen_ents]
        return {
            "entity": json.loads(own_data) if own_data else None,
            "relations": edges,
            "peers": peers,
        }
    finally:
        con.close()


def summary(chronicle: dict[str, Any]) -> dict[str, Any]:
    """Return active, retired, version, and revision counts for ``chronicle``."""

    def tally(bucket: dict[str, list[dict[str, Any]]]) -> tuple[int, int, int]:
        items = len(bucket)
        entries = sum(len(v) for v in bucket.values())
        active = sum(
            1
            for v in bucket.values()
            if any(e.get("recorded_end") is None and e.get("event_end") is None for e in v)
        )
        return items, entries, active

    e_items, e_entries, e_active = tally(chronicle.get("entities", {}))
    r_items, r_entries, r_active = tally(chronicle.get("relations", {}))
    return {
        "schema": chronicle.get("schema", SCHEMA),
        "entity_count": e_items,
        "entity_entries": e_entries,
        "entity_active": e_active,
        "entity_retired": e_items - e_active,
        "relation_count": r_items,
        "relation_entries": r_entries,
        "relation_active": r_active,
        "relation_retired": r_items - r_active,
        "revisions": len(chronicle.get("revisions", [])),
    }

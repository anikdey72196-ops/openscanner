"""Deterministic token estimation and priority-preserving text truncation."""

from __future__ import annotations

import math

CHARS_PER_TOKEN = 4
DEFAULT_TRUNCATION_SUFFIX = "\n... [truncated to fit token budget]"


def estimate_tokens(text: str) -> int:
    """Deterministically estimate tokens using a 4-characters-per-token heuristic."""
    if not text:
        return 0
    return max(1, math.ceil(len(text) / CHARS_PER_TOKEN))


def prune_text(
    text: str,
    max_tokens: int,
    *,
    suffix: str = DEFAULT_TRUNCATION_SUFFIX,
) -> str:
    """Trim ``text`` so ``estimate_tokens(result) <= max_tokens``.

    Breaks cleanly on newline boundaries whenever doing so retains at least half
    of the available window.
    """
    if max_tokens <= 0 or not text:
        return ""
    if estimate_tokens(text) <= max_tokens:
        return text

    max_chars = max_tokens * CHARS_PER_TOKEN
    if len(suffix) >= max_chars:
        return text[:max_chars]

    budget_chars = max_chars - len(suffix)
    candidate = text[:budget_chars]

    last_newline = candidate.rfind("\n")
    if last_newline >= budget_chars // 2:
        candidate = candidate[:last_newline]

    return candidate.rstrip() + suffix


def prune_sections_with_meta(
    sections: list[tuple[str, str]],
    max_tokens: int,
) -> tuple[str, bool]:
    """Combine ``(heading, body)`` sections within ``max_tokens`` and report truncation.

    Earlier sections (primary subgraph/path results) keep full priority; later
    sections (background report excerpts or secondary snippets) are trimmed or omitted first.
    """
    if max_tokens <= 0 or not sections:
        non_empty = any(body.strip() for _, body in sections)
        return "", non_empty

    rendered: list[str] = []
    truncated = False

    for heading, body in sections:
        body_clean = body.strip()
        if not body_clean:
            continue

        current_text = "\n\n".join(rendered)
        prefix_tokens = estimate_tokens(current_text + ("\n\n" if rendered else ""))
        remaining = max_tokens - prefix_tokens
        if remaining <= 0:
            truncated = True
            break

        header = f"## {heading}\n"
        header_tokens = estimate_tokens(header)
        if header_tokens >= remaining:
            truncated = True
            break

        available_for_body = remaining - header_tokens
        pruned_body = prune_text(body_clean, available_for_body)
        if not pruned_body:
            truncated = True
            continue
        if pruned_body != body_clean:
            truncated = True

        candidate = f"{header}{pruned_body}"
        joined = f"{current_text}\n\n{candidate}" if rendered else candidate
        if estimate_tokens(joined) > max_tokens:
            # Guard against rounding across concatenated boundaries.
            tighter_budget = available_for_body - (estimate_tokens(joined) - max_tokens)
            pruned_body = prune_text(body_clean, max(0, tighter_budget))
            if not pruned_body:
                truncated = True
                break
            truncated = True
            candidate = f"{header}{pruned_body}"

        rendered.append(candidate)

    return "\n\n".join(rendered), truncated


def prune_sections(sections: list[tuple[str, str]], max_tokens: int) -> str:
    """Combine ``(heading, body)`` sections in priority order within ``max_tokens``.

    Earlier sections (primary subgraph/path results) keep full priority; later
    sections (background report excerpts) are trimmed or omitted first.
    """
    text, _ = prune_sections_with_meta(sections, max_tokens)
    return text

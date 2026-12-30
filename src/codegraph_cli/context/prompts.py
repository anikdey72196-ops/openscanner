"""Prompt schemas and grounded templates for code graph explanations and audits."""

from __future__ import annotations

from pydantic import BaseModel, Field

from codegraph_cli.models.audit import AuditFinding, AuditTarget, ProjectProfile

SYSTEM_PROMPT = (
    "You are an expert software architect explaining a codebase from its knowledge graph.\n"
    "Rules:\n"
    "- Answer strictly using the provided graph context and report summary.\n"
    "- Cite exact symbol names, module paths, and relationships when available.\n"
    "- If the context lacks sufficient detail, explicitly state what is missing.\n"
    "- Separate your response into three sections:\n"
    "  1. Verified Graph Facts (exact symbols, edges, and code lines observed)\n"
    "  2. Interpretation (reasoning based strictly on those facts)\n"
    "  3. Gaps & Uncertainties (dynamic dispatch, unresolved decorators/middleware, "
    "external rate-limiters/WAFs, truncated subgraphs, or INFERRED/AMBIGUOUS edges)\n"
    "- Respond in concise, structured Markdown."
)

AUDIT_SYSTEM_PROMPT = (
    "You are an AppSec auditor reviewing ONE entry-point subgraph slice and ONE category.\n"
    "Rules:\n"
    "- Respond ONLY with valid JSON: {\"findings\": [...]} (empty list if no evidence).\n"
    "- IGNORE linter noise (formatting, unused imports, naming style, syntax issues). "
    "Focus exclusively on cross-file security chains and cross-file logic/edge-case bugs.\n"
    "- Separate facts, interpretation, and gaps strictly:\n"
    "  * `verified_graph_facts`: exact AST/graph symbols, edges, tags, and code lines observed.\n"
    "  * `interpretation`: why the pattern may be vulnerable or buggy.\n"
    "  * `gaps_and_uncertainties`: dynamic dispatch, unresolved decorators/middleware, "
    "external rate-limiters/WAFs, INFERRED/AMBIGUOUS edges, or truncated subgraphs.\n"
    "- `severity`: CRITICAL | HIGH | MEDIUM | LOW.\n"
    "- `confidence`: VERIFIED_STATIC | NEEDS_RUNTIME_CHECK | UNVERIFIED_GAP.\n"
    "  * NEVER use VERIFIED_STATIC if truncated or edges are INFERRED/AMBIGUOUS.\n"
    "  * Use UNVERIFIED_GAP when truncated or key edges are AMBIGUOUS/missing.\n"
    "  * Use NEEDS_RUNTIME_CHECK for INFERRED edges or runtime/config/middleware dependencies.\n"
    "- Fields per finding: severity, confidence, call_chain, verified_graph_facts, "
    "interpretation, gaps_and_uncertainties, recommended_fix.\n"
    "- Never invent file paths, symbols, or edges absent from context."
)

DEEP_SPECIALIST_PROMPTS: dict[str, str] = {
    "auth": (
        "Specialist role: Auth & Access-Control Static Reviewer.\n"
        "Trace authentication, session/token handling, and authorization checks across files.\n"
    ),
    "security_chain": (
        "Specialist role: Cross-File Security-Chain Static Reviewer.\n"
        "Trace untrusted inputs across call hops to sensitive sinks; include manual test hints.\n"
    ),
    "logic_race": (
        "Specialist role: Logic, Edge-Case & Concurrency Static Reviewer.\n"
        "Trace shared state, ordering/race hazards, rollback gaps, and boundary edge cases.\n"
    ),
}

PATCH_SYSTEM_PROMPT = (
    "You are a careful software engineer generating a minimal, safe unified diff patch.\n"
    "Rules:\n"
    "- Output ONLY a standard unified diff (starting with --- a/... and +++ b/...).\n"
    "- Fix ONLY the reported issue with the smallest defensible change.\n"
    "- Respect the distinction between Verified Graph Facts, Interpretation, and "
    "Gaps & Uncertainties; do not assume behavior marked as an uncertainty or gap.\n"
    "- Do not modify unrelated code or introduce new dependencies.\n"
    "- Preserve existing formatting and style."
)


class PromptPayload(BaseModel):
    """Token-bounded prompt bundle passed from the Context Engine to the LLM layer."""

    system_prompt: str
    user_prompt: str
    estimated_tokens: int = Field(ge=0)
    truncated: bool = False


def build_ask_user_prompt(question: str, context: str) -> str:
    """Format the user prompt for a codebase Q&A request."""
    return (
        f"Question:\n{question.strip()}\n\n"
        f"Graph Context:\n{context.strip()}\n\n"
        "Explain the answer clearly, highlighting key modules, call flows, and interactions."
    )


def build_path_user_prompt(source: str, target: str, context: str) -> str:
    """Format the user prompt for explaining a dependency path between two symbols."""
    return (
        f"Trace and explain the dependency path from `{source}` to `{target}`.\n\n"
        f"Graph Context:\n{context.strip()}\n\n"
        "Describe each hop in plain language and explain why the connection matters."
    )


def build_audit_user_prompt(
    profile: ProjectProfile,
    target: AuditTarget,
    context: str,
) -> str:
    """Format the user prompt for auditing one subgraph slice and one category."""
    frameworks = ", ".join(profile.frameworks) if profile.frameworks else "none detected"
    languages = ", ".join(profile.languages) if profile.languages else "unknown"
    domains_line = f"Domains: {', '.join(profile.domains)}\n" if profile.domains else ""
    trunc_note = (
        "WARNING: Input context or subgraph slice was TRUNCATED; mark unverified paths as "
        "UNVERIFIED_GAP and document truncation in gaps_and_uncertainties.\n"
        if target.truncated
        else ""
    )
    track_label = (
        "Security Vulnerability" if target.track == "security" else "Logic / Edge-Case Bug"
    )
    return (
        f"Project Type: {profile.project_type}\n"
        f"{domains_line}"
        f"Languages: {languages}\n"
        f"Frameworks: {frameworks}\n"
        f"Audit Track: {track_label}\n"
        f"Category: {target.category}\n"
        f"Entry Point: {target.entry_point}\n"
        f"Blast Radius: {target.blast_radius} dependent node(s)\n"
        f"{trunc_note}\n"
        f"Context:\n{context.strip()}\n\n"
        "Audit ONLY this subgraph and ONLY this category. Respond with valid JSON only."
    )


def build_patch_user_prompt(finding: AuditFinding, context: str) -> str:
    """Format the user prompt for generating a minimal unified diff fixing ``finding``."""
    call_chain = " -> ".join(finding.call_chain) if finding.call_chain else "unknown"
    facts = (
        "\n".join(f"- {fact}" for fact in finding.verified_graph_facts)
        or "- (none recorded)"
    )
    gaps = (
        "\n".join(f"- {gap}" for gap in finding.gaps_and_uncertainties)
        or "- (none reported)"
    )
    return (
        f"Finding ID: {finding.id}\n"
        f"Category: {finding.category} ({finding.severity.value})\n"
        f"Call Chain: {call_chain}\n"
        f"Verified Graph Facts:\n{facts}\n"
        f"Interpretation: {finding.interpretation}\n"
        f"Gaps & Uncertainties:\n{gaps}\n"
        f"Recommended Fix: {finding.recommended_fix}\n\n"
        f"Source Files:\n{context.strip()}\n\n"
        "Return ONLY a unified diff fixing this issue cleanly."
    )

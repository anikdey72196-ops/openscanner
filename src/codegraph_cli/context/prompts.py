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
    "- Respond in concise, structured Markdown."
)

AUDIT_SYSTEM_PROMPT = (
    "You are a senior application security engineer and static analysis auditor.\n"
    "You receive ONE entry-point subgraph slice and ONE audit category at a time.\n"
    "Rules:\n"
    "- Respond ONLY with a valid JSON object matching: {\"findings\": [...]}.\n"
    "- Return {\"findings\": []} if there is no concrete evidence for this category.\n"
    "- STRICTLY separate verified facts from AI interpretation:\n"
    "  * `verified_graph_facts`: ONLY exact AST/graph edges, symbol IDs, file paths, and tags "
    "(EXTRACTED/INFERRED/AMBIGUOUS) present in the provided context.\n"
    "  * `interpretation`: Your reasoning on why this pattern could be a risk or bug.\n"
    "  * `gaps_and_uncertainties`: Missing edges, dynamic dispatch, INFERRED/AMBIGUOUS edges, "
    "runtime/middleware/WAF assumptions, or truncation limits.\n"
    "- Allowed `severity`: CRITICAL, HIGH, MEDIUM, LOW.\n"
    "- Allowed `confidence`: VERIFIED_STATIC, NEEDS_RUNTIME_CHECK, UNVERIFIED_GAP.\n"
    "  * Use UNVERIFIED_GAP whenever the slice is truncated or key edges are AMBIGUOUS/missing.\n"
    "  * Use NEEDS_RUNTIME_CHECK when risk depends on runtime config, env vars, or middleware.\n"
    "- Each finding object must include: severity, confidence, call_chain (list[str]), "
    "verified_graph_facts (list[str]), interpretation (str), gaps_and_uncertainties (list[str]), "
    "recommended_fix (str).\n"
    "- Do NOT invent file paths, symbols, or edges absent from the context."
)

PATCH_SYSTEM_PROMPT = (
    "You are a careful software engineer generating a minimal, safe unified diff patch.\n"
    "Rules:\n"
    "- Output ONLY a standard unified diff (starting with --- a/... and +++ b/...).\n"
    "- Fix ONLY the reported issue with the smallest defensible change.\n"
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
    return (
        f"Finding ID: {finding.id}\n"
        f"Category: {finding.category} ({finding.severity.value})\n"
        f"Call Chain: {call_chain}\n"
        f"Interpretation: {finding.interpretation}\n"
        f"Recommended Fix: {finding.recommended_fix}\n\n"
        f"Source Files:\n{context.strip()}\n\n"
        "Return ONLY a unified diff fixing this issue cleanly."
    )

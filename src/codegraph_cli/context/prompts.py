"""Prompt schemas and grounded templates for code graph explanations."""

from __future__ import annotations

from pydantic import BaseModel, Field

SYSTEM_PROMPT = (
    "You are an expert software architect explaining a codebase from its knowledge graph.\n"
    "Rules:\n"
    "- Answer strictly using the provided graph context and report summary.\n"
    "- Cite exact symbol names, module paths, and relationships when available.\n"
    "- If the context lacks sufficient detail, explicitly state what is missing.\n"
    "- Respond in concise, structured Markdown."
)


class PromptPayload(BaseModel):
    """Token-bounded prompt bundle passed from the Context Engine to the LLM layer."""

    system_prompt: str
    user_prompt: str
    estimated_tokens: int = Field(ge=0)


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

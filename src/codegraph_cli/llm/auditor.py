"""Structured-output LLM service for ``openscanner audit`` and patch diff generation."""

from __future__ import annotations

import json
import re
from typing import Any

from codegraph_cli.context.prompts import PromptPayload
from codegraph_cli.core.exceptions import LLMError
from codegraph_cli.llm.base import LLMClient
from codegraph_cli.models.audit import AuditFinding, AuditTarget, ConfidenceLevel, Severity

_FENCE_RE = re.compile(r"```(?:json|diff|patch)?\s*(.*?)\s*```", re.DOTALL | re.IGNORECASE)


def _strip_code_fence(raw: str) -> str:
    text = raw.strip()
    match = _FENCE_RE.search(text)
    if match:
        return match.group(1).strip()
    return text


def _parse_json_object(raw: str) -> dict[str, Any]:
    cleaned = _strip_code_fence(raw)
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start == -1 or end <= start:
            raise LLMError("Audit LLM response did not contain valid JSON.") from None
        try:
            parsed = json.loads(cleaned[start : end + 1])
        except json.JSONDecodeError as exc:
            raise LLMError(f"Audit LLM response contained invalid JSON: {exc}") from exc

    if not isinstance(parsed, dict):
        raise LLMError("Audit LLM response JSON must be an object with a 'findings' list.")
    return parsed


def _coerce_severity(value: Any) -> Severity:
    if isinstance(value, Severity):
        return value
    raw = str(value or "MEDIUM").strip().upper()
    for sev in Severity:
        if sev.value == raw:
            return sev
    return Severity.MEDIUM


def _coerce_confidence(value: Any) -> ConfidenceLevel:
    if isinstance(value, ConfidenceLevel):
        return value
    raw = str(value or "NEEDS_RUNTIME_CHECK").strip().upper()
    for level in ConfidenceLevel:
        if level.value == raw:
            return level
    return ConfidenceLevel.NEEDS_RUNTIME_CHECK


def _to_str_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str) and value.strip():
        return [value.strip()]
    return []


class AuditLLMService:
    """Consumes token-bounded audit payloads and returns validated Pydantic findings/diffs."""

    def __init__(self, client: LLMClient) -> None:
        self.client = client

    def audit_slice(
        self,
        payload: PromptPayload,
        target: AuditTarget,
        *,
        default_call_chain: list[str] | None = None,
        default_graph_facts: list[str] | None = None,
        has_ambiguous_edges: bool = False,
        has_inferred_edges: bool = False,
        edge_confidence_map: dict[tuple[str, str], str] | None = None,
        next_finding_num: int = 1,
    ) -> list[AuditFinding]:
        """Run one subgraph+category audit and return validated :class:`AuditFinding` items."""
        try:
            raw_output = self.client.generate(payload)
        except LLMError:
            raise
        except Exception as exc:
            raise LLMError(f"Failed to execute audit request: {exc}") from exc

        data = _parse_json_object(raw_output)
        raw_findings = data.get("findings")
        if raw_findings is None:
            return []
        if not isinstance(raw_findings, list):
            raise LLMError("Audit LLM JSON field 'findings' must be a list.")

        findings: list[AuditFinding] = []
        prefix = "SEC" if target.track == "security" else "BUG"
        for offset, item in enumerate(raw_findings):
            if not isinstance(item, dict):
                continue

            confidence = _coerce_confidence(item.get("confidence"))
            gaps = _to_str_list(item.get("gaps_and_uncertainties"))

            if payload.truncated or target.truncated:
                confidence = ConfidenceLevel.UNVERIFIED_GAP
                trunc_msg = "Context or subgraph slice was truncated before analysis."
                if trunc_msg not in gaps:
                    gaps.append(trunc_msg)
            if has_ambiguous_edges and confidence == ConfidenceLevel.VERIFIED_STATIC:
                confidence = ConfidenceLevel.UNVERIFIED_GAP
                amb_msg = "One or more edges in the audited subgraph are AMBIGUOUS."
                if amb_msg not in gaps:
                    gaps.append(amb_msg)
            if has_inferred_edges and confidence == ConfidenceLevel.VERIFIED_STATIC:
                confidence = ConfidenceLevel.NEEDS_RUNTIME_CHECK
                inf_msg = "One or more edges in the audited subgraph are INFERRED."
                if inf_msg not in gaps:
                    gaps.append(inf_msg)

            call_chain = _to_str_list(item.get("call_chain")) or list(default_call_chain or [])
            if edge_confidence_map and len(call_chain) >= 2:
                for src, tgt in zip(call_chain, call_chain[1:], strict=False):
                    hop_tag = edge_confidence_map.get((src, tgt))
                    if hop_tag == "AMBIGUOUS":
                        if confidence == ConfidenceLevel.VERIFIED_STATIC:
                            confidence = ConfidenceLevel.UNVERIFIED_GAP
                        hop_msg = f"Call-chain edge '{src} -> {tgt}' is AMBIGUOUS."
                        if hop_msg not in gaps:
                            gaps.append(hop_msg)
                    elif hop_tag == "INFERRED":
                        if confidence == ConfidenceLevel.VERIFIED_STATIC:
                            confidence = ConfidenceLevel.NEEDS_RUNTIME_CHECK
                        hop_msg = f"Call-chain edge '{src} -> {tgt}' is INFERRED."
                        if hop_msg not in gaps:
                            gaps.append(hop_msg)
            graph_facts = _to_str_list(item.get("verified_graph_facts")) or list(
                default_graph_facts or []
            )
            interpretation = str(item.get("interpretation") or "").strip()
            if not interpretation:
                continue
            recommended_fix = str(
                item.get("recommended_fix") or "Review and harden this path."
            ).strip()

            finding_id = f"{prefix}-{next_finding_num + offset:03d}"
            findings.append(
                AuditFinding(
                    id=finding_id,
                    track=target.track,
                    category=target.category,
                    severity=_coerce_severity(item.get("severity")),
                    confidence=confidence,
                    blast_radius=target.blast_radius,
                    call_chain=call_chain,
                    verified_graph_facts=graph_facts,
                    interpretation=interpretation,
                    gaps_and_uncertainties=gaps,
                    recommended_fix=recommended_fix,
                )
            )
        return findings

    def generate_patch_diff(self, payload: PromptPayload) -> str:
        """Generate a unified diff string for a single finding."""
        try:
            raw = self.client.generate(payload)
        except LLMError:
            raise
        except Exception as exc:
            raise LLMError(f"Failed to generate patch diff: {exc}") from exc

        diff_text = _strip_code_fence(raw)
        if (
            not diff_text
            or "@@" not in diff_text
            or "--- " not in diff_text
            or "+++ " not in diff_text
        ):
            raise LLMError("LLM did not return a valid unified diff (expected ---/+++/@@ headers).")
        return diff_text

"""Pydantic v2 data contracts for ``openscanner audit``."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, Field

AuditTrack = Literal["security", "bugs", "all"]
AuditOutputFormat = Literal["terminal", "json", "md"]
AuditMode = Literal["standard", "deep"]
SpecialistRole = Literal["auth", "security_chain", "logic_race"]


class ConfidenceLevel(StrEnum):
    """Static verification confidence for an audit finding."""

    VERIFIED_STATIC = "VERIFIED_STATIC"  # Directly proven by AST/graph edges + code
    NEEDS_RUNTIME_CHECK = "NEEDS_RUNTIME_CHECK"  # Static pattern; depends on runtime/env/infra
    UNVERIFIED_GAP = "UNVERIFIED_GAP"  # Graph path incomplete (dynamic dispatch, missing edge)


class Severity(StrEnum):
    """Severity rating for an audit finding."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class ProjectProfile(BaseModel):
    """Detected project classification, stack, manifests, and entry points."""

    project_type: Literal[
        "web_app", "api", "mobile_app", "cli", "ml_ai", "library", "hybrid"
    ]
    languages: list[str]
    frameworks: list[str]
    manifest_files: list[str]
    entry_points: list[str]  # Symbol IDs or file:function paths
    domains: list[str] = Field(default_factory=list)  # e.g. ecommerce, auth_identity, payments


class AuditTarget(BaseModel):
    """A single (entry-point subgraph, vulnerability/bug category) audit slice."""

    category: str  # e.g., "SQL Injection", "IDOR", "Unhandled None Propagation"
    track: Literal["security", "logic_bug"]
    entry_point: str
    subgraph_nodes: list[str]
    blast_radius: int  # In-degree / dependent module count
    truncated: bool = False  # True if context optimizer had to prune nodes


class AuditFinding(BaseModel):
    """Structured finding separating verified graph facts from AI interpretation."""

    id: str
    track: Literal["security", "logic_bug"]
    category: str
    severity: Severity
    confidence: ConfidenceLevel
    blast_radius: int
    call_chain: list[str]  # Verified graph path: ["routes/auth.py:login", "db/users.py:get_user"]
    verified_graph_facts: list[str]  # Hard facts strictly from AST/graph
    interpretation: str  # AI analysis of why this is a risk
    gaps_and_uncertainties: list[str]  # Missing edges, dynamic calls, infra assumptions
    recommended_fix: str
    patch_diff: str | None = None  # Populated only if user requests a fix


class DeepObjective(BaseModel):
    """Out-of-context review objective for opt-in ``--deep`` static audit mode."""

    id: str
    specialist: SpecialistRole
    category: str
    entry_point: str
    depends_on: list[str] = Field(default_factory=list)
    status: Literal["pending", "done", "skipped"] = "pending"
    summary: str | None = None


class AuditPlan(BaseModel):
    """Pre-scan plan shown at Stage 4 permission gate and in ``--raw`` output."""

    project_profile: ProjectProfile
    track: AuditTrack
    mode: AuditMode = "standard"
    security_categories: list[str] = Field(default_factory=list)
    logic_bug_categories: list[str] = Field(default_factory=list)
    targets: list[AuditTarget] = Field(default_factory=list)
    objectives: list[DeepObjective] = Field(default_factory=list)
    estimated_tokens: int = Field(default=0, ge=0)
    warnings: list[str] = Field(default_factory=list)


class AuditReport(BaseModel):
    """Final unified report returned by ``openscanner audit``."""

    project_profile: ProjectProfile
    mode: AuditMode = "standard"
    static_only_disclaimer: str = (
        "Static graph analysis only. Cannot prove runtime execution, "
        "middleware/WAF behavior, or dynamic dispatch."
    )
    no_findings_note: str | None = None
    findings: list[AuditFinding]
    warnings: list[str] = Field(default_factory=list)  # Truncation flags, parser ambiguities

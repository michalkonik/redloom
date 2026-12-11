"""Shared domain enums and structured models for bounties-hunter."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class AutonomyMode(str, Enum):
    INTERACTIVE = "interactive"
    SEMI_AUTONOMOUS = "semi-autonomous"
    AUTONOMOUS = "autonomous"


class MissionStatus(str, Enum):
    INTAKE = "INTAKE"
    RUNNING = "RUNNING"
    PAUSED = "PAUSED"
    PAUSED_LOW_RAM = "PAUSED_LOW_RAM"
    REPORTING = "REPORTING"
    COMPLETE = "COMPLETE"
    STOPPED = "STOPPED"
    FAILED = "FAILED"


class HypothesisStatus(str, Enum):
    PENDING = "PENDING"
    ACTIVE = "ACTIVE"
    PROVEN = "PROVEN"
    DISCARDED = "DISCARDED"
    BLOCKED_APPROVAL = "BLOCKED_APPROVAL"
    EXHAUSTED = "EXHAUSTED"


class RiskLevel(str, Enum):
    PASSIVE = "PASSIVE"
    LOW = "LOW"
    INTRUSIVE = "INTRUSIVE"


class OutcomeClass(str, Enum):
    PROOF_A = "PROOF_A"
    PROOF_B = "PROOF_B"
    SIGNAL_GAIN = "SIGNAL_GAIN"
    NO_SIGNAL = "NO_SIGNAL"
    WAF_OR_RATE_LIMITED = "WAF_OR_RATE_LIMITED"
    AUTH_REQUIRED = "AUTH_REQUIRED"
    SYNTAX_OR_ENV_ERR = "SYNTAX_OR_ENV_ERR"
    TIMEOUT = "TIMEOUT"
    DUPLICATE_TRY = "DUPLICATE_TRY"
    SCOPE_BLOCKED = "SCOPE_BLOCKED"


class RatchetDecision(str, Enum):
    KEEP = "KEEP"
    DISCARD = "DISCARD"


class ResourceState(str, Enum):
    GREEN = "GREEN"
    YELLOW = "YELLOW"
    ORANGE = "ORANGE"
    RED = "RED"


class FindingTier(str, Enum):
    TIER_A = "TIER_A"
    TIER_B = "TIER_B"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class ApprovalStatus(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    EDITED = "EDITED"
    SKIPPED = "SKIPPED"


class Allowlist(BaseModel):
    mission_id: str
    owner_type: str = "own_environment"  # own_environment | authorized_third_party
    written_authorization_ref: str = ""
    non_destructive_only: bool = True
    cidrs: list[str] = Field(default_factory=list)
    hosts: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    urls: list[str] = Field(default_factory=list)
    ssids: list[str] = Field(default_factory=list)
    local_paths: list[str] = Field(default_factory=list)
    excluded_hosts: list[str] = Field(default_factory=list)
    max_rps: float = 5.0
    allow_intrusive: bool = True


class PlannedAction(BaseModel):
    hypothesis_id: int
    component: str
    tool: str
    target: str
    args: list[str] = Field(default_factory=list)
    expected_signal: str = ""
    risk_level: RiskLevel = RiskLevel.LOW
    rationale: str = ""


class StructuredToolResult(BaseModel):
    tool_name: str
    target: str
    args: list[str]
    exit_code: int
    duration_s: float
    raw_stdout: str = ""
    raw_stderr: str = ""
    artifact_path: str = ""
    artifact_sha256: str = ""
    discovered_assets: list[dict[str, Any]] = Field(default_factory=list)
    discovered_endpoints: list[str] = Field(default_factory=list)
    discovered_params: list[str] = Field(default_factory=list)
    candidate_findings: list[dict[str, Any]] = Field(default_factory=list)
    signals: dict[str, Any] = Field(default_factory=dict)
    error_kind: str = ""  # SYNTAX_ERR | RATE_LIMITED | TIMEOUT | AUTH_REQUIRED | TOOL_CRASH | ""
    summary_text: str = ""


class VerifiedFinding(BaseModel):
    tier: FindingTier
    severity: Severity
    title: str
    cve_cwe: str = ""
    affected_asset: str
    verifier_type: str
    proof_summary: str
    evidence_paths: list[str] = Field(default_factory=list)
    evidence_sha256: dict[str, str] = Field(default_factory=dict)
    root_cause: str = ""
    recommended_action: str = ""
    hypothesis_id: int | None = None
    try_id: int | None = None

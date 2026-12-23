from __future__ import annotations

import math
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

DecisionAction = Literal["allow", "deny", "require_approval"]
ApprovalStatus = Literal["pending", "approved", "rejected", "expired"]
Severity = Literal["low", "medium", "high", "critical"]


class ConditionClause(BaseModel):
    field: str
    op: Literal[
        "eq",
        "neq",
        "gt",
        "gte",
        "lt",
        "lte",
        "in",
        "not_in",
        "contains",
        "icontains",
        "matches",
        "exists",
    ]
    value: Any = None


class RuleMatch(BaseModel):
    tools: list[str] = Field(default_factory=lambda: ["*"])
    agents: list[str] = Field(default_factory=lambda: ["*"])
    roles: list[str] = Field(default_factory=lambda: ["*"])
    environments: list[str] = Field(default_factory=lambda: ["*"])
    all: list[ConditionClause] = Field(default_factory=list)
    any: list[ConditionClause] = Field(default_factory=list)


class ApprovalSpec(BaseModel):
    required_roles: list[str] = Field(default_factory=lambda: ["approver"])
    quorum: int = Field(default=1, ge=1, le=5)
    ttl_seconds: int = Field(default=3600, ge=30, le=604800)
    escalate_after_seconds: int | None = Field(default=None, ge=10, le=604800)
    escalate_to_roles: list[str] = Field(default_factory=list)


class PolicyRule(BaseModel):
    id: str
    name: str
    description: str = ""
    enabled: bool = True
    priority: int = 100
    severity: Severity = "medium"
    match: RuleMatch = Field(default_factory=RuleMatch)
    action: DecisionAction
    reason: str = "Matched policy rule."
    approval: ApprovalSpec = Field(default_factory=ApprovalSpec)


class SoDRule(BaseModel):
    id: str
    name: str
    description: str = ""
    enabled: bool = True
    prior_tool: str
    blocked_tool: str
    resource_field: str
    scope: Literal["agent", "session"] = "agent"
    window_hours: int = Field(default=168, ge=1, le=8760)
    action: Literal["deny", "require_approval"] = "deny"
    severity: Severity = "critical"
    reason: str = "Segregation of Duties violation: same actor cannot perform both actions on the same resource."
    approval: ApprovalSpec = Field(default_factory=lambda: ApprovalSpec(required_roles=["compliance", "cfo"], quorum=1))


class SpendLimitRule(BaseModel):
    id: str
    name: str
    description: str = ""
    enabled: bool = True
    tools: list[str] = Field(default_factory=list)
    amount_field: str = "amount"
    currency: str = "USD"
    scope: Literal["agent", "session", "global"] = "agent"
    window_hours: int = Field(default=24, ge=1, le=720)
    max_amount: float = Field(gt=0)
    action: Literal["deny", "require_approval"] = "require_approval"
    severity: Severity = "high"
    reason: str = "Cumulative spend limit exceeded within rolling window."
    approval: ApprovalSpec = Field(default_factory=lambda: ApprovalSpec(required_roles=["finance", "cfo"], quorum=1))


class RateLimitRule(BaseModel):
    id: str
    name: str
    description: str = ""
    enabled: bool = True
    tools: list[str] = Field(default_factory=lambda: ["*"])
    agents: list[str] = Field(default_factory=lambda: ["*"])
    max_calls: int = Field(default=60, ge=1, le=100000)
    window_seconds: int = Field(default=60, ge=1, le=86400)
    action: Literal["deny", "require_approval"] = "deny"
    severity: Severity = "high"
    reason: str = "Agent tool-call rate limit exceeded (circuit breaker triggered)."
    approval: ApprovalSpec = Field(default_factory=lambda: ApprovalSpec(required_roles=["security_admin", "sre"], quorum=1))


class PolicyDocument(BaseModel):
    version: str = "1.0"
    name: str = "default-policy"
    description: str = ""
    default_action: DecisionAction = "require_approval"
    default_reason: str = "No explicit policy rule matched; failing closed for review."
    hidden_tools: list[str] = Field(default_factory=list)
    redact_fields: list[str] = Field(
        default_factory=lambda: [
            "password",
            "secret",
            "token",
            "api_key",
            "apikey",
            "authorization",
            "ssn",
            "tax_id",
            "bank_account",
            "routing_number",
            "card_number",
            "cvv",
            "private_key",
        ]
    )
    custom_redact_patterns: list[str] = Field(default_factory=list)
    rules: list[PolicyRule] = Field(default_factory=list)
    sod_rules: list[SoDRule] = Field(default_factory=list)
    spend_limits: list[SpendLimitRule] = Field(default_factory=list)
    rate_limits: list[RateLimitRule] = Field(default_factory=list)


class EvaluationRequest(BaseModel):
    agent_id: str = Field(..., min_length=1, max_length=128)
    agent_role: str = Field(default="agent", max_length=64)
    session_id: str = Field(default="default", max_length=128)
    tenant_id: str | None = Field(default=None, max_length=64)
    environment: str = Field(default="production", max_length=64)
    tool: str = Field(..., min_length=1, max_length=160)
    arguments: dict[str, Any] = Field(default_factory=dict)
    continuation_token: str | None = None
    idempotency_key: str | None = Field(default=None, max_length=128)
    metadata: dict[str, Any] = Field(default_factory=dict)
    dry_run: bool = False


class EvaluationResponse(BaseModel):
    decision_id: str
    tenant_id: str = "default"
    action: DecisionAction
    status: Literal[
        "executed_allowed",
        "blocked",
        "pending_approval",
        "resumed_approved",
        "resumed_rejected",
        "expired",
    ]
    rule_id: str | None = None
    rule_name: str | None = None
    rule_type: Literal[
        "policy",
        "sod",
        "spend_limit",
        "rate_limit",
        "kill_switch",
        "break_glass",
        "identity",
        "default",
        "continuation",
    ] = "policy"
    severity: Severity = "medium"
    reason: str
    approval_id: str | None = None
    continuation_token: str | None = None
    required_roles: list[str] = Field(default_factory=list)
    quorum: int = 1
    audit_hash: str
    cumulative_spend: float | None = None
    idempotent_replay: bool = False
    evaluated_at: datetime


class ApprovalVote(BaseModel):
    reviewer: str
    role: str
    decision: Literal["approve", "reject"]
    note: str = ""
    decided_at: datetime


class ApprovalRecord(BaseModel):
    approval_id: str
    tenant_id: str = "default"
    decision_id: str
    agent_id: str
    agent_role: str
    session_id: str
    environment: str
    tool: str
    arguments_redacted: dict[str, Any]
    arguments_hash: str
    rule_id: str | None
    rule_name: str | None
    rule_type: str
    severity: Severity
    reason: str
    required_roles: list[str]
    quorum: int
    votes: list[ApprovalVote] = Field(default_factory=list)
    status: ApprovalStatus
    escalation_level: int = 0
    escalated_at: datetime | None = None
    escalation_after_seconds: int | None = None
    escalation_roles: list[str] = Field(default_factory=list)
    created_at: datetime
    expires_at: datetime
    resolved_at: datetime | None = None


class ApprovalDecisionRequest(BaseModel):
    reviewer: str = Field(default="", max_length=128)
    role: str = Field(default="approver", max_length=64)
    decision: Literal["approve", "reject"]
    note: str = Field(default="", max_length=500)


class AuditEvent(BaseModel):
    id: int
    tenant_id: str = "default"
    timestamp: datetime
    event_type: str
    decision_id: str | None = None
    approval_id: str | None = None
    agent_id: str | None = None
    agent_role: str | None = None
    session_id: str | None = None
    tool: str | None = None
    action: str | None = None
    rule_id: str | None = None
    severity: str | None = None
    actor: str | None = None
    reason: str = ""
    payload_redacted: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str
    event_hash: str


class AuditVerifyResult(BaseModel):
    valid: bool
    tenant_id: str = "default"
    total_events: int
    broken_at_id: int | None = None
    detail: str
    head_hash: str | None = None


class PolicyUpdateRequest(BaseModel):
    yaml_content: str = Field(..., min_length=1)
    updated_by: str = "admin"


class PolicyVersionRecord(BaseModel):
    id: int
    tenant_id: str
    version_num: int
    name: str
    sha256_hash: str
    updated_by: str
    is_active: bool
    created_at: datetime
    yaml_content: str


class FreezeAgentRequest(BaseModel):
    agent_id: str = Field(..., min_length=1, max_length=128)
    reason: str = Field(default="Manually frozen via kill switch.", max_length=500)


class BreakGlassRequest(BaseModel):
    agent_id: str = Field(..., min_length=1, max_length=128)
    tools: list[str] = Field(..., min_length=1)
    reason: str = Field(..., min_length=3, max_length=500)
    duration_seconds: int = Field(default=3600, ge=60, le=86400)


class TenantCreateRequest(BaseModel):
    tenant_id: str = Field(..., min_length=2, max_length=48, pattern=r"^[a-z0-9][a-z0-9_-]*$")
    name: str = Field(..., min_length=2, max_length=120)


class LoginRequest(BaseModel):
    email: str
    password: str
    tenant_id: str | None = None


class UserCreateRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=160)
    display_name: str = Field(..., min_length=1, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)
    roles: list[str] = Field(default_factory=lambda: ["approver"])
    tenant_id: str | None = None
    external_identities: list[str] = Field(default_factory=list)


class AgentRegisterRequest(BaseModel):
    agent_id: str = Field(..., min_length=2, max_length=128)
    display_name: str = Field(..., min_length=2, max_length=120)
    owner_department: str = Field(default="engineering", max_length=80)
    assigned_role: str = Field(default="agent", max_length=64)
    permitted_tools: list[str] = Field(default_factory=lambda: ["*"])
    authorized_operators: list[str] = Field(default_factory=list)
    max_tx_amount: float | None = Field(default=None, gt=0)
    environment: str = Field(default="production", max_length=64)
    bound_token_id: str | None = None
    expires_days: int | None = Field(default=None, ge=1, le=3650)
    tenant_id: str | None = None

    @field_validator("max_tx_amount")
    @classmethod
    def _must_be_finite_positive(cls, v: float | None) -> float | None:
        if v is None:
            return None
        if not math.isfinite(v) or v <= 0:
            raise ValueError("max_tx_amount must be a finite positive number (use null for unlimited).")
        return v


class ApiTokenCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    roles: list[str] = Field(default_factory=lambda: ["agent"])
    scopes: list[str] = Field(default_factory=lambda: ["evaluate"])
    ttl_days: int = Field(default=90, ge=1, le=3650)
    tenant_id: str | None = None
    bound_agent_id: str | None = None


class SimulateScenarioRequest(BaseModel):
    scenario: Literal[
        "erp_po_over_limit",
        "sod_self_approval",
        "cumulative_spend_breach",
        "payroll_exfiltration",
        "safe_read_lookup",
        "full_attack_chain",
    ] = "full_attack_chain"

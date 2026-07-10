"""Pydantic models for the Agent Authorization Gateway."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Effect(StrEnum):
    """Authorization decision an action can receive."""

    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"
    RESTRICT = "restrict"
    STEP_UP = "step_up"
    LOG = "log"


class AgentCreate(BaseModel):
    """Payload for registering a new agent."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., description="Human-readable agent name")
    description: str | None = Field(None, description="Optional description")
    identity: str = Field(..., description="External identity, e.g. sub or email")
    email: EmailStr | None = Field(None, description="Contact email for the agent")
    roles: list[str] = Field(default_factory=list, description="Enterprise roles")
    trust_level: int = Field(0, ge=0, le=100, description="Trust score 0-100")


class Agent(AgentCreate):
    """Registered agent record."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    created_at: datetime = Field(default_factory=_now)


class PolicyCondition(BaseModel):
    """Fields used to match an action request against a policy.

    A condition is satisfied when all supplied, non-null fields match.
    Use ``"*"`` to match any value. Lists match if any value is present.
    """

    model_config = ConfigDict(extra="forbid")

    agent_id: str | None = None
    agent_roles: list[str] | None = None
    tool: str | None = None
    action: str | None = None
    resource: str | None = None
    data_scope: str | None = None
    environment: str | None = None
    sensitivity: str | None = None
    risk_score_min: int | None = None
    risk_score_max: int | None = None


class PolicyEffectOverrides(BaseModel):
    """Extra parameters attached to an effect (e.g. allowed fields, MFA methods)."""

    model_config = ConfigDict(extra="allow")

    allowed_fields: list[str] | None = None
    denied_fields: list[str] | None = None
    mask: bool | None = None
    approver_roles: list[str] | None = None
    methods: list[str] | None = None
    note: str | None = None


class PolicyCreate(BaseModel):
    """Payload for creating a policy."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., description="Policy name")
    description: str | None = Field(None, description="Policy description")
    priority: int = Field(100, description="Lower numbers evaluate first")
    effect: Effect = Field(..., description="Result when this policy matches")
    condition: PolicyCondition = Field(..., description="Matching criteria")
    overrides: PolicyEffectOverrides | None = Field(None, description="Effect parameters")


class Policy(PolicyCreate):
    """Stored policy record."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    created_at: datetime = Field(default_factory=_now)


class ActionRequest(BaseModel):
    """An action an agent wants to perform."""

    model_config = ConfigDict(extra="allow")

    agent_id: str = Field(..., description="Agent identifier")
    tool: str = Field(..., description="Tool or SaaS being accessed")
    action: str = Field(..., description="Operation, e.g. read, delete, send")
    resource: str | None = Field(None, description="Target resource or record")
    data_scope: str | None = Field(None, description="Data classification, e.g. PII")
    environment: str | None = Field(None, description="Environment, e.g. prod")
    risk_score: int = Field(0, ge=0, le=100, description="Risk score 0-100")
    sensitivity: str | None = Field(None, description="Data sensitivity label")
    request_data: dict[str, Any] | None = Field(None, description="Optional payload")


class ActionContext(BaseModel):
    """Resolved context used by the policy engine."""

    model_config = ConfigDict(extra="forbid")

    agent_id: str
    agent_roles: list[str]
    tool: str
    action: str
    resource: str | None
    data_scope: str | None
    environment: str | None
    risk_score: int
    sensitivity: str | None


class Approval(BaseModel):
    """Pending approval record for an action."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    decision_id: str
    status: str = "pending"
    approver_roles: list[str] | None = None
    created_at: datetime = Field(default_factory=_now)
    resolved_at: datetime | None = None


class Decision(BaseModel):
    """Authorization decision for a single action."""

    model_config = ConfigDict(extra="forbid")

    decision_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    agent_id: str
    tool: str
    action: str
    resource: str | None = None
    effect: Effect
    reason: str
    matched_policy_id: str | None = None
    restrictions: dict[str, Any] | None = None
    step_up: dict[str, Any] | None = None
    approval: dict[str, Any] | None = None
    note: str | None = None
    timestamp: datetime = Field(default_factory=_now)

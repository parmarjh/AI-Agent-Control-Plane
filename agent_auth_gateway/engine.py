"""Policy evaluation engine."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from agent_auth_gateway.models import (
    ActionContext,
    ActionRequest,
    Agent,
    Approval,
    Decision,
    Effect,
    Policy,
    PolicyCondition,
    PolicyEffectOverrides,
)
from agent_auth_gateway.store import Store


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _matches_value(condition_value: str | list[str] | None, actual: str | None) -> bool:
    if condition_value is None:
        return True
    if condition_value == "*":
        return True
    if isinstance(condition_value, list) and "*" in condition_value:
        return True
    if actual is None:
        return False
    if isinstance(condition_value, list):
        return actual in condition_value
    return condition_value == actual


def _matches_role(condition_roles: list[str] | None, agent_roles: list[str]) -> bool:
    if condition_roles is None:
        return True
    if "*" in condition_roles:
        return True
    return any(role in agent_roles for role in condition_roles)


def _matches_risk(condition: PolicyCondition, risk_score: int) -> bool:
    if condition.risk_score_min is not None and risk_score < condition.risk_score_min:
        return False
    if condition.risk_score_max is not None and risk_score > condition.risk_score_max:
        return False
    return True


def _policy_matches(policy: Policy, context: ActionContext) -> bool:
    condition = policy.condition
    checks = [
        _matches_value(condition.agent_id, context.agent_id),
        _matches_role(condition.agent_roles, context.agent_roles),
        _matches_value(condition.tool, context.tool),
        _matches_value(condition.action, context.action),
        _matches_value(condition.resource, context.resource),
        _matches_value(condition.data_scope, context.data_scope),
        _matches_value(condition.environment, context.environment),
        _matches_value(condition.sensitivity, context.sensitivity),
        _matches_risk(condition, context.risk_score),
    ]
    return all(checks)


def _build_context(request: ActionRequest, agent: Agent) -> ActionContext:
    return ActionContext(
        agent_id=request.agent_id,
        agent_roles=agent.roles,
        tool=request.tool,
        action=request.action,
        resource=request.resource,
        data_scope=request.data_scope,
        environment=request.environment,
        risk_score=request.risk_score,
        sensitivity=request.sensitivity,
    )


def _build_effect_details(
    effect: Effect,
    overrides: PolicyEffectOverrides | None,
) -> dict[str, Any]:
    details: dict[str, Any] = {}
    if overrides is None:
        return details

    if effect == Effect.RESTRICT:
        details["restrictions"] = overrides.model_dump(
            include={"allowed_fields", "denied_fields", "mask", "note"},
            exclude_none=True,
        )

    if effect == Effect.STEP_UP:
        details["step_up"] = overrides.model_dump(
            include={"methods", "note"},
            exclude_none=True,
        )

    if effect == Effect.REQUIRE_APPROVAL:
        details["approval"] = overrides.model_dump(
            include={"approver_roles", "note"},
            exclude_none=True,
        )

    if effect in (Effect.ALLOW, Effect.DENY, Effect.LOG):
        if overrides.note:
            details["note"] = overrides.note

    return details


def _create_approval(
    store: Store,
    decision_id: str,
    overrides: PolicyEffectOverrides | None,
) -> Approval:
    approval = Approval(
        decision_id=decision_id,
        approver_roles=overrides.approver_roles if overrides else None,
    )
    store.add_approval(approval)
    return approval


def evaluate(
    request: ActionRequest,
    agent: Agent,
    store: Store,
    default_effect: Effect = Effect.DENY,
) -> Decision:
    """Evaluate an action request against all policies and return a decision."""
    context = _build_context(request, agent)
    policies = sorted(store.list_policies(), key=lambda p: p.priority)

    for policy in policies:
        if _policy_matches(policy, context):
            details = _build_effect_details(policy.effect, policy.overrides)
            decision = Decision(
                agent_id=request.agent_id,
                tool=request.tool,
                action=request.action,
                resource=request.resource,
                effect=policy.effect,
                reason=f"Matched policy '{policy.name}'",
                matched_policy_id=policy.id,
                timestamp=_now(),
                **details,
            )

            if policy.effect == Effect.REQUIRE_APPROVAL:
                approval = _create_approval(store, decision.decision_id, policy.overrides)
                decision.approval = {
                    "approval_id": approval.id,
                    "status": approval.status,
                    "approver_roles": approval.approver_roles or [],
                }

            store.add_decision(decision)
            return decision

    decision = Decision(
        agent_id=request.agent_id,
        tool=request.tool,
        action=request.action,
        resource=request.resource,
        effect=default_effect,
        reason="No matching policy",
        timestamp=_now(),
    )
    store.add_decision(decision)
    return decision

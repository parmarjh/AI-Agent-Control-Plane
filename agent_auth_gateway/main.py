"""FastAPI app for the Agent Authorization Gateway."""

from __future__ import annotations

import hmac
import os
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, HTTPException, Request, Security
from fastapi.security import APIKeyHeader, HTTPBearer

from agent_auth_gateway.engine import evaluate
from agent_auth_gateway.models import (
    ActionRequest,
    Agent,
    AgentCreate,
    Decision,
    Effect,
    Policy,
    PolicyCreate,
)
from agent_auth_gateway.store import Store

# Declared purely so that /docs renders an "Authorize" button for both accepted
# header styles; the tokens themselves are read from the raw request headers.
_api_key_scheme = APIKeyHeader(name="X-API-Key", auto_error=False)
_bearer_scheme = HTTPBearer(auto_error=False)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def get_default_effect() -> Effect:
    raw = os.environ.get("DEFAULT_EFFECT", "deny").lower()
    try:
        return Effect(raw)
    except ValueError:
        return Effect.DENY


def get_store(request: Request) -> Store:
    return request.app.state.store


def _extract_token_from_header(request: Request) -> str | None:
    api_key = request.headers.get("X-API-Key")
    if api_key:
        return api_key
    auth = request.headers.get("Authorization")
    if auth and auth.lower().startswith("bearer "):
        return auth[7:]
    return None


def require_admin(
    request: Request,
    _api_key: str | None = Security(_api_key_scheme),
    _bearer: object = Security(_bearer_scheme),
) -> None:
    expected = request.app.state.admin_token
    if expected is None:
        raise HTTPException(status_code=401, detail="Admin token not configured")
    provided = _extract_token_from_header(request)
    if not provided or not hmac.compare_digest(provided, expected):
        raise HTTPException(status_code=401, detail="Invalid admin token")


def require_agent(
    request: Request,
    _api_key: str | None = Security(_api_key_scheme),
    _bearer: object = Security(_bearer_scheme),
) -> None:
    expected = request.app.state.agent_token
    if expected is None:
        raise HTTPException(status_code=401, detail="Agent token not configured")
    provided = _extract_token_from_header(request)
    if not provided or not hmac.compare_digest(provided, expected):
        raise HTTPException(status_code=401, detail="Invalid agent token")


def create_app(store: Store | None = None) -> FastAPI:
    app = FastAPI(
        title="Agent Authorization Gateway",
        description="Runtime authorization for autonomous AI agent actions.",
        version="0.1.0",
    )
    app.state.store = store or Store()
    app.state.default_effect = get_default_effect()
    app.state.admin_token = os.environ.get("ADMIN_TOKEN")
    app.state.agent_token = os.environ.get("AGENT_TOKEN")

    @app.get("/")
    def root() -> dict[str, str]:
        return {
            "name": "Agent Authorization Gateway",
            "version": "0.1.0",
            "description": "Control what AI agents are allowed to do before they do it.",
        }

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post(
        "/agents",
        response_model=Agent,
        status_code=201,
        dependencies=[Depends(require_admin)],
    )
    def create_agent(payload: AgentCreate, store: Store = Depends(get_store)) -> Agent:
        agent = Agent(**payload.model_dump())
        store.add_agent(agent)
        return agent

    @app.get("/agents", response_model=list[Agent], dependencies=[Depends(require_admin)])
    def list_agents(store: Store = Depends(get_store)) -> list[Agent]:
        return store.list_agents()

    @app.get("/agents/{agent_id}", response_model=Agent, dependencies=[Depends(require_admin)])
    def get_agent(agent_id: str, store: Store = Depends(get_store)) -> Agent:
        agent = store.get_agent(agent_id)
        if agent is None:
            raise HTTPException(status_code=404, detail="Agent not found")
        return agent

    @app.delete("/agents/{agent_id}", status_code=204, dependencies=[Depends(require_admin)])
    def delete_agent(agent_id: str, store: Store = Depends(get_store)) -> None:
        if not store.delete_agent(agent_id):
            raise HTTPException(status_code=404, detail="Agent not found")

    @app.post(
        "/policies",
        response_model=Policy,
        status_code=201,
        dependencies=[Depends(require_admin)],
    )
    def create_policy(payload: PolicyCreate, store: Store = Depends(get_store)) -> Policy:
        policy = Policy(**payload.model_dump())
        store.add_policy(policy)
        return policy

    @app.get("/policies", response_model=list[Policy], dependencies=[Depends(require_admin)])
    def list_policies(store: Store = Depends(get_store)) -> list[Policy]:
        return store.list_policies()

    @app.get("/policies/{policy_id}", response_model=Policy, dependencies=[Depends(require_admin)])
    def get_policy(policy_id: str, store: Store = Depends(get_store)) -> Policy:
        policy = store.get_policy(policy_id)
        if policy is None:
            raise HTTPException(status_code=404, detail="Policy not found")
        return policy

    @app.delete("/policies/{policy_id}", status_code=204, dependencies=[Depends(require_admin)])
    def delete_policy(policy_id: str, store: Store = Depends(get_store)) -> None:
        if not store.delete_policy(policy_id):
            raise HTTPException(status_code=404, detail="Policy not found")

    @app.post(
        "/decisions",
        response_model=Decision,
        dependencies=[Depends(require_agent)],
    )
    def make_decision(
        request: ActionRequest,
        store: Store = Depends(get_store),
    ) -> Decision:
        agent = store.get_agent(request.agent_id)
        if agent is None:
            raise HTTPException(status_code=404, detail="Agent not found")

        default_effect: Effect = app.state.default_effect
        return evaluate(request, agent, store, default_effect=default_effect)

    @app.get("/decisions", response_model=list[Decision], dependencies=[Depends(require_admin)])
    def list_decisions(store: Store = Depends(get_store)) -> list[Decision]:
        return store.list_decisions()

    @app.get(
        "/decisions/{decision_id}",
        response_model=Decision,
        dependencies=[Depends(require_admin)],
    )
    def get_decision(decision_id: str, store: Store = Depends(get_store)) -> Decision:
        decision = store.get_decision(decision_id)
        if decision is None:
            raise HTTPException(status_code=404, detail="Decision not found")
        return decision

    @app.post(
        "/approvals/{approval_id}/approve",
        response_model=Decision,
        dependencies=[Depends(require_admin)],
    )
    def approve_action(
        approval_id: str,
        store: Store = Depends(get_store),
    ) -> Decision:
        approval = store.get_approval(approval_id)
        if approval is None:
            raise HTTPException(status_code=404, detail="Approval not found")

        decision = store.get_decision(approval.decision_id)
        if decision is None:
            raise HTTPException(status_code=404, detail="Decision not found")

        if approval.status != "pending":
            raise HTTPException(status_code=409, detail="Approval already resolved")

        approval.status = "approved"
        approval.resolved_at = _now()
        decision.effect = Effect.ALLOW
        decision.reason = "Approved by reviewer"
        decision.approval = {
            "approval_id": approval.id,
            "status": approval.status,
            "approver_roles": approval.approver_roles or [],
        }
        return decision

    @app.post(
        "/approvals/{approval_id}/deny",
        response_model=Decision,
        dependencies=[Depends(require_admin)],
    )
    def deny_action(
        approval_id: str,
        store: Store = Depends(get_store),
    ) -> Decision:
        approval = store.get_approval(approval_id)
        if approval is None:
            raise HTTPException(status_code=404, detail="Approval not found")

        decision = store.get_decision(approval.decision_id)
        if decision is None:
            raise HTTPException(status_code=404, detail="Decision not found")

        if approval.status != "pending":
            raise HTTPException(status_code=409, detail="Approval already resolved")

        approval.status = "denied"
        approval.resolved_at = _now()
        decision.effect = Effect.DENY
        decision.reason = "Denied by reviewer"
        decision.approval = {
            "approval_id": approval.id,
            "status": approval.status,
            "approver_roles": approval.approver_roles or [],
        }
        return decision

    @app.get("/audit", response_model=list[Decision], dependencies=[Depends(require_admin)])
    def audit_log(
        agent_id: str | None = None,
        tool: str | None = None,
        effect: Effect | None = None,
        store: Store = Depends(get_store),
    ) -> list[Decision]:
        decisions = store.list_decisions()
        if agent_id:
            decisions = [d for d in decisions if d.agent_id == agent_id]
        if tool:
            decisions = [d for d in decisions if d.tool == tool]
        if effect:
            decisions = [d for d in decisions if d.effect == effect]
        return decisions

    return app


app = create_app()

"""Tests for the Agent Authorization Gateway API."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from agent_auth_gateway.main import create_app
from agent_auth_gateway.store import Store


@pytest.fixture
def client() -> TestClient:
    app = create_app(store=Store())
    return TestClient(app)


def test_health(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_create_and_get_agent(client: TestClient) -> None:
    payload = {
        "name": "Research Agent",
        "identity": "research-agent-1",
        "email": "agent@example.com",
        "roles": ["researcher"],
        "trust_level": 50,
    }
    created = client.post("/agents", json=payload)
    assert created.status_code == 201
    data = created.json()
    assert data["name"] == "Research Agent"
    assert data["roles"] == ["researcher"]
    assert "id" in data

    response = client.get(f"/agents/{data['id']}")
    assert response.status_code == 200
    assert response.json()["id"] == data["id"]


def test_decision_defaults_to_deny(client: TestClient) -> None:
    agent = client.post("/agents", json={"name": "A", "identity": "a"}).json()
    response = client.post(
        "/decisions",
        json={
            "agent_id": agent["id"],
            "tool": "slack",
            "action": "send",
            "resource": "#general",
        },
    )
    assert response.status_code == 200
    decision = response.json()
    assert decision["effect"] == "deny"
    assert decision["agent_id"] == agent["id"]


def test_allow_policy(client: TestClient) -> None:
    agent = client.post("/agents", json={"name": "A", "identity": "a"}).json()
    client.post(
        "/policies",
        json={
            "name": "allow internal chat",
            "priority": 10,
            "effect": "allow",
            "condition": {"tool": "slack", "action": "send"},
        },
    )

    response = client.post(
        "/decisions",
        json={
            "agent_id": agent["id"],
            "tool": "slack",
            "action": "send",
            "resource": "#general",
        },
    )
    assert response.status_code == 200
    assert response.json()["effect"] == "allow"


def test_deny_policy_wildcards(client: TestClient) -> None:
    agent = client.post(
        "/agents",
        json={"name": "A", "identity": "a", "roles": ["user"]},
    ).json()
    client.post(
        "/policies",
        json={
            "name": "deny admin tool",
            "priority": 1,
            "effect": "deny",
            "condition": {"tool": "*", "action": "delete", "agent_roles": ["user"]},
        },
    )

    response = client.post(
        "/decisions",
        json={
            "agent_id": agent["id"],
            "tool": "s3",
            "action": "delete",
            "resource": "bucket-1",
        },
    )
    assert response.status_code == 200
    assert response.json()["effect"] == "deny"


def test_risk_score_threshold(client: TestClient) -> None:
    agent = client.post("/agents", json={"name": "A", "identity": "a"}).json()
    client.post(
        "/policies",
        json={
            "name": "high risk requires approval",
            "priority": 5,
            "effect": "require_approval",
            "condition": {"risk_score_min": 70},
            "overrides": {"approver_roles": ["security"]},
        },
    )

    response = client.post(
        "/decisions",
        json={
            "agent_id": agent["id"],
            "tool": "payment",
            "action": "send",
            "risk_score": 80,
        },
    )
    assert response.status_code == 200
    decision = response.json()
    assert decision["effect"] == "require_approval"
    assert decision["approval"]["approver_roles"] == ["security"]

    approval_id = decision["approval"]["approval_id"]
    approved = client.post(f"/approvals/{approval_id}/approve")
    assert approved.status_code == 200
    assert approved.json()["effect"] == "allow"


def test_restrict_policy(client: TestClient) -> None:
    agent = client.post("/agents", json={"name": "A", "identity": "a"}).json()
    client.post(
        "/policies",
        json={
            "name": "mask sensitive fields",
            "priority": 1,
            "effect": "restrict",
            "condition": {"data_scope": "PII"},
            "overrides": {"allowed_fields": ["name", "email"], "mask": True},
        },
    )

    response = client.post(
        "/decisions",
        json={
            "agent_id": agent["id"],
            "tool": "crm",
            "action": "read",
            "data_scope": "PII",
        },
    )
    assert response.status_code == 200
    decision = response.json()
    assert decision["effect"] == "restrict"
    assert decision["restrictions"]["allowed_fields"] == ["name", "email"]
    assert decision["restrictions"]["mask"] is True


def test_step_up_policy(client: TestClient) -> None:
    agent = client.post("/agents", json={"name": "A", "identity": "a"}).json()
    client.post(
        "/policies",
        json={
            "name": "production step up",
            "priority": 1,
            "effect": "step_up",
            "condition": {"environment": "prod", "action": "deploy"},
            "overrides": {"methods": ["mfa", "manager"]},
        },
    )

    response = client.post(
        "/decisions",
        json={
            "agent_id": agent["id"],
            "tool": "aws",
            "action": "deploy",
            "environment": "prod",
        },
    )
    assert response.status_code == 200
    decision = response.json()
    assert decision["effect"] == "step_up"
    assert decision["step_up"]["methods"] == ["mfa", "manager"]


def test_audit_log(client: TestClient) -> None:
    agent = client.post("/agents", json={"name": "A", "identity": "a"}).json()
    client.post("/policies", json={
        "name": "log crm reads",
        "priority": 1,
        "effect": "log",
        "condition": {"tool": "crm"},
    })
    client.post(
        "/decisions",
        json={
            "agent_id": agent["id"],
            "tool": "crm",
            "action": "read",
        },
    )

    response = client.get("/audit", params={"tool": "crm"})
    assert response.status_code == 200
    entries = response.json()
    assert len(entries) == 1
    assert entries[0]["effect"] == "log"

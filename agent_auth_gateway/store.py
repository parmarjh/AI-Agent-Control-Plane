"""In-memory store for the gateway."""

from __future__ import annotations

from agent_auth_gateway.models import Agent, Approval, Decision, Policy


class Store:
    """Thread-unsafe in-memory store for MVP."""

    def __init__(self) -> None:
        self.agents: dict[str, Agent] = {}
        self.policies: dict[str, Policy] = {}
        self.decisions: dict[str, Decision] = {}
        self.approvals: dict[str, Approval] = {}

    def add_agent(self, agent: Agent) -> None:
        self.agents[agent.id] = agent

    def get_agent(self, agent_id: str) -> Agent | None:
        return self.agents.get(agent_id)

    def list_agents(self) -> list[Agent]:
        return list(self.agents.values())

    def delete_agent(self, agent_id: str) -> bool:
        return self.agents.pop(agent_id, None) is not None

    def add_policy(self, policy: Policy) -> None:
        self.policies[policy.id] = policy

    def get_policy(self, policy_id: str) -> Policy | None:
        return self.policies.get(policy_id)

    def list_policies(self) -> list[Policy]:
        return list(self.policies.values())

    def delete_policy(self, policy_id: str) -> bool:
        return self.policies.pop(policy_id, None) is not None

    def add_decision(self, decision: Decision) -> None:
        self.decisions[decision.decision_id] = decision

    def get_decision(self, decision_id: str) -> Decision | None:
        return self.decisions.get(decision_id)

    def list_decisions(self) -> list[Decision]:
        return list(self.decisions.values())

    def add_approval(self, approval: Approval) -> None:
        self.approvals[approval.id] = approval

    def get_approval(self, approval_id: str) -> Approval | None:
        return self.approvals.get(approval_id)

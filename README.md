# AI Agent Control Plane

An authorization gateway that lets enterprises control AI agent actions before they happen.

This is the first MVP: a **runtime authorization gateway for autonomous AI agent actions**. Agents send an action request; the gateway evaluates it against policies and returns a decision before the action is executed.

## Supported decisions

Every action can be decided to:

- `allow` — proceed
- `deny` — block
- `require_approval` — hold until a human approves
- `restrict` — allow with data restrictions
- `step_up` — require additional verification
- `log` — allow and record for audit

## How it works

1. **Register an agent** with identity and roles.
2. **Create policies** that match agent attributes, tool, action, resource, data scope, environment, and risk score.
3. **Send an action request** from the agent.
4. The gateway evaluates the request against all matching policies and returns a decision: `allow`, `deny`, `require_approval`, `restrict`, `step_up`, or `log`.
5. **Approve or deny** pending decisions via the approval endpoints.
6. **Audit** all decisions via the audit log.

## Security

Management and approval endpoints are protected by API keys. There are two token types:

- `ADMIN_TOKEN` — required for all management and approval endpoints (`/agents`, `/policies`, `/decisions/*`, `/audit`, `/approvals/*`).
- `AGENT_TOKEN` — required for `POST /decisions`.

`/` and `/health` are public. Tokens are compared with `hmac.compare_digest` to avoid timing attacks.

This addresses the following security findings:

- **Authorization gateway management endpoints have no authentication** — fixed by requiring `ADMIN_TOKEN` on all management endpoints.
- **Approval endpoints lack authorization checks** — fixed by requiring `ADMIN_TOKEN` on `/approvals/{id}/approve` and `/approvals/{id}/deny`.
- **No authentication on any API endpoint** — fixed by requiring `ADMIN_TOKEN` or `AGENT_TOKEN` on all non-public endpoints.

## API endpoints

| Method | Path | Authentication | Description |
|--------|------|----------------|-------------|
| `GET`  | `/` | Public | Product info |
| `GET`  | `/health` | Public | Health check |
| `GET`  | `/docs` | Public | OpenAPI docs (Swagger UI) |
| `POST` | `/agents` | `ADMIN_TOKEN` | Register an agent |
| `GET`  | `/agents` | `ADMIN_TOKEN` | List agents |
| `GET`  | `/agents/{id}` | `ADMIN_TOKEN` | Get an agent |
| `POST` | `/policies` | `ADMIN_TOKEN` | Create a policy |
| `GET`  | `/policies` | `ADMIN_TOKEN` | List policies |
| `GET`  | `/policies/{id}` | `ADMIN_TOKEN` | Get a policy |
| `DELETE` | `/policies/{id}` | `ADMIN_TOKEN` | Delete a policy |
| `POST` | `/decisions` | `AGENT_TOKEN` | Evaluate an action |
| `GET`  | `/decisions` | `ADMIN_TOKEN` | List decisions |
| `GET`  | `/decisions/{id}` | `ADMIN_TOKEN` | Get a decision |
| `POST` | `/approvals/{id}/approve` | `ADMIN_TOKEN` | Approve a pending decision |
| `POST` | `/approvals/{id}/deny` | `ADMIN_TOKEN` | Deny a pending decision |
| `GET`  | `/audit` | `ADMIN_TOKEN` | Audit log with optional filters |

Tokens can be sent in either header:

- `X-API-Key: <token>`
- `Authorization: Bearer <token>`

Both are declared in the OpenAPI schema, so `/docs` shows an **Authorize** button for trying protected endpoints from the browser.

## Quickstart

Requires Python 3.12 and [uv](https://docs.astral.sh/uv/).

```bash
# Install dependencies
uv sync

# Run tests (uses test tokens from pytest fixtures)
uv run pytest tests

# Start the server with admin and agent tokens
ADMIN_TOKEN=your-admin-token AGENT_TOKEN=your-agent-token \
  uv run uvicorn agent_auth_gateway.main:app --host 0.0.0.0 --port 8000
```

## Automated end-to-end flow

`scripts/agent_flow.sh` runs the full authorization lifecycle against a running gateway and fails with a non-zero exit code if any decision is wrong:

```bash
ADMIN_TOKEN=your-admin-token AGENT_TOKEN=your-agent-token \
  ./scripts/agent_flow.sh http://localhost:8000
```

It registers an agent, creates an allow policy, checks `crm:read` returns `allow`, creates a high-risk approval policy, checks `payment:send` with risk 80 returns `require_approval`, approves it, and verifies the audit log. CI runs this same script against a freshly started server on every push and pull request.

## Deployment

The gateway is packaged as a container so it can run as a persistent service instead of an ad-hoc local process. Tokens come from the platform's secret store, so they stay stable across restarts.

```bash
# Local container
docker build -t agent-auth-gateway .
docker run -p 8000:8000 -e ADMIN_TOKEN=... -e AGENT_TOKEN=... agent-auth-gateway

# Fly.io (creates the app if needed, sets secrets, deploys, verifies with agent_flow.sh)
ADMIN_TOKEN=... AGENT_TOKEN=... ./scripts/deploy_fly.sh
```

After deploying, the public base URL is `https://<fly-app-name>.fly.dev`. Rotate tokens by piping them into `fly secrets import` (the deploy script does this, so values never reach argv or shell history) — never commit them or paste them into chat.

The image runs as the unprivileged `gateway` user (uid 10001). The deploy uses `--ha=false` (single machine) because the store is per-process and in-memory — running two machines would split state across them.

## Example

```bash
export ADMIN_TOKEN=your-admin-token
export AGENT_TOKEN=your-agent-token

# Register an agent
AGENT=$(curl -s -X POST http://localhost:8000/agents \
  -H "X-API-Key: $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"name":"Sales Agent","identity":"sales-1","roles":["sales"]}')
AGENT_ID=$(echo $AGENT | python3 -c "import sys,json; print(json.load(sys.stdin)['id'])")

# Allow sales agents to read CRM data
curl -s -X POST http://localhost:8000/policies \
  -H "X-API-Key: $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "allow sales CRM reads",
    "priority": 1,
    "effect": "allow",
    "condition": {"tool": "crm", "action": "read", "agent_roles": ["sales"]}
  }'

# Evaluate an action as the agent
curl -s -X POST http://localhost:8000/decisions \
  -H "X-API-Key: $AGENT_TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"agent_id\": \"$AGENT_ID\", \"tool\": \"crm\", \"action\": \"read\"}"
```

## Policy matching

Policies are evaluated in priority order. A policy matches when all supplied conditions match:

- Exact value: `{"tool": "crm"}`
- Wildcard: `{"resource": "*"}` matches any value, including a missing optional field.
- List of values: `{"agent_roles": ["sales", "support"]}` matches if the agent has any of the listed roles.
- Risk score range: `{"risk_score_min": 70, "risk_score_max": 100}`

A missing condition field always matches (`"don't care"`).

## Configuration

| Environment variable | Required | Default | Description |
|----------------------|----------|---------|-------------|
| `ADMIN_TOKEN` | Yes | — | Token for management and approval endpoints |
| `AGENT_TOKEN` | Yes | — | Token for `POST /decisions` |
| `DEFAULT_EFFECT` | No | `deny` | Decision when no policy matches (`allow`, `deny`, `log`) |

## Project structure

```
agent_auth_gateway/
├── main.py      # FastAPI app and API-key auth
├── models.py    # Pydantic models
├── engine.py    # Policy evaluation engine
└── store.py     # In-memory data store
scripts/
├── agent_flow.sh   # End-to-end authorization flow check
└── deploy_fly.sh   # Container deploy to Fly.io
tests/               # Test suite
Dockerfile           # Production image
fly.toml             # Fly.io service config
```

## Notes

- The default store is in-memory and resets on server restart.
- All endpoints are synchronous for the MVP; the architecture is designed to support async persistence and identity binding later.

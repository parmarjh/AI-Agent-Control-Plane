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

## API endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET`  | `/` | Product info |
| `GET`  | `/health` | Health check |
| `GET`  | `/docs` | OpenAPI docs (Swagger UI) |
| `POST` | `/agents` | Register an agent |
| `GET`  | `/agents` | List agents |
| `GET`  | `/agents/{id}` | Get an agent |
| `POST` | `/policies` | Create a policy |
| `GET`  | `/policies` | List policies |
| `POST` | `/decisions` | Evaluate an action |
| `GET`  | `/decisions` | List decisions |
| `POST` | `/approvals/{id}/approve` | Approve a pending decision |
| `POST` | `/approvals/{id}/deny` | Deny a pending decision |
| `GET`  | `/audit` | Audit log with optional filters |

## Quickstart

Requires Python 3.12 and [uv](https://docs.astral.sh/uv/).

```bash
# Install dependencies
uv sync

# Run tests
uv run pytest tests

# Start the server
uv run uvicorn agent_auth_gateway.main:app --host 0.0.0.0 --port 8000
```

## Example

Register an agent, create a policy, and ask for a decision:

```bash
# Register an agent
AGENT=$(curl -s -X POST http://localhost:8000/agents \
  -H 'Content-Type: application/json' \
  -d '{"name":"Sales Agent","identity":"sales-1","roles":["sales"]}')
AGENT_ID=$(echo $AGENT | python3 -c "import sys,json; print(json.load(sys.stdin)['id'])")

# Allow sales agents to read CRM data
curl -s -X POST http://localhost:8000/policies \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "allow sales CRM reads",
    "priority": 1,
    "effect": "allow",
    "condition": {"tool": "crm", "action": "read", "agent_roles": ["sales"]}
  }'

# Evaluate an action
curl -s -X POST http://localhost:8000/decisions \
  -H 'Content-Type: application/json' \
  -d "{\"agent_id\": \"$AGENT_ID\", \"tool\": \"crm\", \"action\": \"read\"}"
```

## Configuration

| Environment variable | Default | Description |
|----------------------|---------|-------------|
| `DEFAULT_EFFECT` | `deny` | Decision when no policy matches (`allow`, `deny`, `log`) |

## Project structure

```
agent_auth_gateway/
├── main.py      # FastAPI app
├── models.py    # Pydantic models
├── engine.py    # Policy evaluation engine
├── store.py     # In-memory data store
└── tests/       # Test suite
```

## Notes

- The default store is in-memory and resets on server restart.
- All endpoints are synchronous for the MVP; the architecture is designed to support async persistence later.

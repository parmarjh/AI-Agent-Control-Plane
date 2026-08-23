---
name: testing-agent-auth-gateway
description: How to run, exercise, and adversarially test the Agent Authorization Gateway (FastAPI + uv) locally and as a Docker image, including auth headers, policy-engine state pitfalls, and Fly deploy verification without Fly credentials.
---

# Testing the Agent Authorization Gateway

## Run it locally

```bash
uv sync --frozen
ADMIN_TOKEN=admin-test-123 AGENT_TOKEN=agent-test-456 \
  uv run uvicorn agent_auth_gateway.main:app --host 0.0.0.0 --port 8020
```

Both tokens must be set. If either env var is missing the gateway fails **closed**: the
corresponding endpoints return `401 {"detail":"Admin token not configured"}` /
`{"detail":"Agent token not configured"}` regardless of what the caller sends. There are no
external services, databases, or third-party credentials — nothing else needs provisioning.

Auth surface:
- Public: `GET /`, `GET /health`, `GET /docs`, `GET /openapi.json`
- ADMIN_TOKEN: everything under `/agents`, `/policies`, `GET /decisions*`, `/approvals/*`, `/audit`
- AGENT_TOKEN: `POST /decisions` only
- Accepted headers: `X-API-Key: <token>` **or** `Authorization: Bearer <token>`. Any other
  scheme (e.g. `Basic`) is ignored and yields 401.

`DEFAULT_EFFECT` (read once at app startup) sets the effect when no policy matches. Any
unparseable value silently falls back to `deny`, so to test a non-default you must start a
**new process** with e.g. `DEFAULT_EFFECT=log`.

## Biggest pitfall: the store is per-process in-memory and globally shared

`agent_auth_gateway/store.py` keeps agents/policies/decisions/approvals in plain dicts on the
app instance. Consequences that will silently corrupt test results:

- Policies are **global**, not per-agent. A policy left behind by an earlier run can match a
  later request and make a broken build look healthy. When I ran a deliberately-broken copy of
  `scripts/agent_flow.sh` against an already-used server it still reported
  `ok: crm:read decision -> allow`, because a leftover allow policy from the previous run
  matched first. **Start a fresh uvicorn process (fresh port) for every independent policy-engine
  or negative-control scenario.**
- Priority ties are resolved by insertion order (`sorted(..., key=priority)` is stable), which
  is not a documented guarantee — avoid equal priorities in assertions.
- Because state is per-process, never test against a multi-machine deployment; a Fly app must
  run a single machine (`--ha=false`) or decisions and approvals will land on different
  processes.

Useful ordering assertion: create `allow` at priority 10 **first**, then `deny` at priority 1,
and check the decision is `deny` — this proves lower-number-wins rather than creation order.

## Docker image

```bash
docker build -t agent-auth-gateway .
docker run -d --name gw -p 8010:8000 \
  -e ADMIN_TOKEN=... -e AGENT_TOKEN=... agent-auth-gateway
```

Verify the image is non-root — the image is `python:3.12-slim` and has **no `ps`**, so use
`docker top` from the host instead of `docker exec ... ps`:

```bash
docker exec gw id            # expect uid=10001(gateway) gid=10001(gateway)
docker top gw                # expect UID column 10001 for the uvicorn process
docker exec gw sh -c 'touch /root_probe'   # expect "Permission denied"
```

`CMD` is `${PORT}`-driven, so `-e PORT=9000 -p 8011:9000` must work; confirm with
`docker logs gw | grep "Uvicorn running"`.

## End-to-end flow script

`ADMIN_TOKEN=... AGENT_TOKEN=... ./scripts/agent_flow.sh http://localhost:8020`

It asserts the full lifecycle and exits non-zero with `FAIL: <label> expected 'x', got 'y'`.
Always prove the script actually asserts by running a tampered copy (flip the allow policy's
effect to `deny`) **against a freshly started server** — expect exit 1.

## Verifying the Fly deploy script without Fly credentials

Do not run a real deploy. Put a stub `fly` earlier on `PATH` that logs `$*` and stdin, then run
`scripts/deploy_fly.sh` under `timeout`. This proves which subcommands are invoked and, in
particular, that token values are piped via stdin to `fly secrets import --stage` and never
appear in argv (checkable with `grep -c 'argv:.*<token>'` → expect 0). The script's final
health-wait loop will fail against the stub; that is expected.

`fly.toml` correctness can be checked without flyctl by parsing it:
`python -c "import tomllib;print(type(tomllib.load(open('fly.toml','rb'))['http_service']['checks']))"`
— the health check must be an **array of tables** (`[[http_service.checks]]`), i.e. parse to a
`list`. A `[http_service.checks.health]` table is rejected by flyctl.

## CI parity

`.github/workflows/ci.yml` runs `uv run ruff check .`, `uv run mypy agent_auth_gateway tests`,
`uv run pytest tests`, then boots uvicorn and runs `agent_flow.sh`. Running those four commands
individually is **not** sufficient parity: a backgrounded `uvicorn &` that inherits the step's
stdout can keep a GitHub Actions step from ever returning even after the flow succeeds. When
sanity-checking this workflow locally, reproduce the *whole composite step* as one
`bash -c` invocation and assert it terminates, not just that each command exits 0. The server
should be started with output redirected to a file and killed after the flow.

## Swagger UI

`/docs` is the golden-path UI. `agent_auth_gateway/main.py` declares
`APIKeyHeader(name="X-API-Key")` and `HTTPBearer()` via `Security(...)` purely so Swagger UI
renders an **Authorize** button and per-operation padlocks; tokens are still read from raw
headers with `hmac.compare_digest`. If a future change drops those `Security(...)` parameters,
`components.securitySchemes` disappears from `/openapi.json` and protected endpoints become
untestable from the browser (every call 401s with no way to supply a header) — check
`/openapi.json` for `securitySchemes` before assuming the UI can authenticate.

## Devin Secrets Needed

None for local or Docker testing — pick arbitrary values for `ADMIN_TOKEN`/`AGENT_TOKEN`.
A real Fly deploy would need `FLY_API_TOKEN` (not available in these sessions so far).

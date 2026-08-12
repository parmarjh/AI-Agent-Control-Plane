#!/usr/bin/env bash
# Deploy the gateway to Fly.io and verify it is healthy.
#
# Usage: ADMIN_TOKEN=... AGENT_TOKEN=... ./scripts/deploy_fly.sh
#
# Requires flyctl, authenticated (`fly auth login` or FLY_API_TOKEN).
# Tokens are set as Fly secrets, so they survive restarts and never
# need to be regenerated per session.
set -euo pipefail

APP="${FLY_APP:-ai-agent-control-plane}"
ADMIN_TOKEN="${ADMIN_TOKEN:?ADMIN_TOKEN is required}"
AGENT_TOKEN="${AGENT_TOKEN:?AGENT_TOKEN is required}"

cd "$(dirname "$0")/.."

if ! fly status --app "$APP" >/dev/null 2>&1; then
  fly launch --no-deploy --copy-config --name "$APP" --yes
fi

# Piped via stdin so the token values never appear in argv, ps output, or shell history.
printf 'ADMIN_TOKEN=%s\nAGENT_TOKEN=%s\n' "$ADMIN_TOKEN" "$AGENT_TOKEN" |
  fly secrets import --app "$APP" --stage
# --ha=false keeps the app on a single machine: the store is per-process and
# in-memory, so load-balancing across a machine pair would split state.
fly deploy --app "$APP" --ha=false

BASE_URL="https://$APP.fly.dev"
for _ in $(seq 1 30); do
  if curl -sf "$BASE_URL/health" >/dev/null; then
    echo "healthy: $BASE_URL"
    ADMIN_TOKEN="$ADMIN_TOKEN" AGENT_TOKEN="$AGENT_TOKEN" ./scripts/agent_flow.sh "$BASE_URL"
    exit 0
  fi
  sleep 2
done

echo "deploy did not become healthy at $BASE_URL" >&2
exit 1

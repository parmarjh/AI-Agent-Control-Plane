#!/usr/bin/env bash
# End-to-end agent authorization flow against a running gateway.
#
# Usage: ADMIN_TOKEN=... AGENT_TOKEN=... ./scripts/agent_flow.sh [base_url]
#
# Steps: register agent -> allow policy -> crm:read decision (allow)
#        -> high-risk policy -> payment:send decision (require_approval)
#        -> admin approves (allow) -> audit log.
set -euo pipefail

BASE_URL="${1:-${BASE_URL:-http://localhost:8000}}"
ADMIN_TOKEN="${ADMIN_TOKEN:?ADMIN_TOKEN is required}"
AGENT_TOKEN="${AGENT_TOKEN:?AGENT_TOKEN is required}"
SUFFIX="$(date +%s)"

jsonfield() {
  python3 -c "import sys, json; print(json.load(sys.stdin)$1)"
}

admin() {
  local method="$1" path="$2" body="${3:-}"
  if [ -n "$body" ]; then
    curl -sf -X "$method" "$BASE_URL$path" \
      -H "X-API-Key: $ADMIN_TOKEN" -H 'Content-Type: application/json' -d "$body"
  else
    curl -sf -X "$method" "$BASE_URL$path" -H "X-API-Key: $ADMIN_TOKEN"
  fi
}

decide() {
  curl -sf -X POST "$BASE_URL/decisions" \
    -H "X-API-Key: $AGENT_TOKEN" -H 'Content-Type: application/json' -d "$1"
}

expect() {
  local label="$1" expected="$2" actual="$3"
  if [ "$expected" != "$actual" ]; then
    echo "FAIL: $label expected '$expected', got '$actual'" >&2
    exit 1
  fi
  echo "ok: $label -> $actual"
}

echo "== gateway $BASE_URL =="
curl -sf "$BASE_URL/health" >/dev/null && echo "ok: health"

AGENT_ID=$(admin POST /agents \
  "{\"name\":\"Auto Sales Agent\",\"identity\":\"auto-sales-$SUFFIX\",\"roles\":[\"sales\"],\"trust_level\":50}" \
  | jsonfield "['id']")
echo "ok: registered agent $AGENT_ID"

admin POST /policies "{
  \"name\": \"allow sales CRM reads $SUFFIX\",
  \"priority\": 10,
  \"effect\": \"allow\",
  \"condition\": {\"tool\": \"crm\", \"action\": \"read\", \"agent_roles\": [\"sales\"]}
}" >/dev/null
echo "ok: created allow policy"

EFFECT=$(decide "{\"agent_id\":\"$AGENT_ID\",\"tool\":\"crm\",\"action\":\"read\"}" | jsonfield "['effect']")
expect "crm:read decision" allow "$EFFECT"

admin POST /policies "{
  \"name\": \"high risk payment requires approval $SUFFIX\",
  \"priority\": 5,
  \"effect\": \"require_approval\",
  \"condition\": {\"tool\": \"payment\", \"action\": \"send\", \"risk_score_min\": 70},
  \"overrides\": {\"approver_roles\": [\"finance-admin\"]}
}" >/dev/null
echo "ok: created approval policy"

PENDING=$(decide "{\"agent_id\":\"$AGENT_ID\",\"tool\":\"payment\",\"action\":\"send\",\"risk_score\":80}")
expect "payment:send decision" require_approval "$(echo "$PENDING" | jsonfield "['effect']")"

APPROVAL_ID=$(echo "$PENDING" | jsonfield "['approval']['approval_id']")
APPROVED=$(admin POST "/approvals/$APPROVAL_ID/approve")
expect "after approval" allow "$(echo "$APPROVED" | jsonfield "['effect']")"

COUNT=$(admin GET "/audit?agent_id=$AGENT_ID" | python3 -c "import sys, json; print(len(json.load(sys.stdin)))")
expect "audit entries for agent" 2 "$COUNT"

echo "== flow completed =="

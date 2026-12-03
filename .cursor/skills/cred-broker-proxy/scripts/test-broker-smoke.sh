#!/usr/bin/env bash
# Smoke-test cred-broker: policy deny (403) and bws unavailable (502).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
FIXTURE="$(dirname "$0")/fixtures/smoke-policy.toml"
BIN="$ROOT/target/debug/cred-broker"
PORT=18444
BASE="http://127.0.0.1:${PORT}"
PROXY="$BASE/proxy"

fail() { echo "FAIL: $*" >&2; cleanup; exit 1; }
ok() { echo "OK: $*"; }

BROKER_PID=""
cleanup() {
  if [[ -n "$BROKER_PID" ]] && kill -0 "$BROKER_PID" 2>/dev/null; then
    kill "$BROKER_PID" 2>/dev/null || true
    wait "$BROKER_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

cd "$ROOT"
. "${HOME}/.cargo/env" 2>/dev/null || true
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"

cargo build -q --bin cred-broker
[[ -x "$BIN" ]] || fail "binary not found: $BIN"

export BWS_ACCESS_TOKEN="smoke-test-not-a-real-token"
export CRED_BROKER_POLICY="$FIXTURE"
export RUST_LOG=warn

"$BIN" &
BROKER_PID=$!

for _ in $(seq 1 50); do
  if curl -sS -o /dev/null --connect-timeout 1 -X POST "$PROXY" \
    -H 'Content-Type: application/json' \
    -d '{"method":"GET","url":"https://example.com/","headers":{}}' 2>/dev/null; then
    break
  fi
  sleep 0.1
done

curl -sS --connect-timeout 2 -o /dev/null -X POST "$PROXY" \
  -H 'Content-Type: application/json' \
  -d '{"method":"GET","url":"https://example.com/","headers":{}}' \
  || fail "broker did not become ready on $PROXY"

# 0) Catalog: metadata only, no secret values
curl -sS "$BASE/catalog" -o /tmp/cb-catalog.json
grep -q 'cf_dns_read' /tmp/cb-catalog.json || fail "catalog missing policy_key"
grep -q 'placeholder' /tmp/cb-catalog.json || fail "catalog missing placeholder"
grep -qE '"value"|api[_-]?key|Bearer [^{]' /tmp/cb-catalog.json && fail "catalog must not contain secrets" || true

# 1) Policy deny: disallowed host
HTTP=$(curl -sS -o /tmp/cb-smoke-body.json -w "%{http_code}" -X POST "$PROXY" \
  -H 'Content-Type: application/json' \
  -d '{
    "method": "GET",
    "url": "https://httpbin.org/headers",
    "headers": { "Authorization": "Bearer {{bws:cf_dns_read}}" }
  }')
[[ "$HTTP" == "403" ]] || fail "expected 403 for disallowed host, got $HTTP body=$(cat /tmp/cb-smoke-body.json)"

# 2) Bad request: no placeholder
HTTP=$(curl -sS -o /tmp/cb-smoke-body.json -w "%{http_code}" -X POST "$PROXY" \
  -H 'Content-Type: application/json' \
  -d '{
    "method": "GET",
    "url": "https://api.cloudflare.com/client/v4/zones/x/dns_records",
    "headers": { "Authorization": "Bearer plain" }
  }')
[[ "$HTTP" == "400" ]] || fail "expected 400 without placeholder, got $HTTP"

# 3) Policy OK but bws fails → 502 (no real bws/token)
HTTP=$(curl -sS -o /tmp/cb-smoke-body.json -w "%{http_code}" -X POST "$PROXY" \
  -H 'Content-Type: application/json' \
  -d '{
    "method": "GET",
    "url": "https://api.cloudflare.com/client/v4/zones/023e105f4ecef8ad9ca31a8372d0c353/dns_records",
    "headers": { "Authorization": "Bearer {{bws:cf_dns_read}}" }
  }')
[[ "$HTTP" == "502" ]] || fail "expected 502 when bws missing, got $HTTP body=$(cat /tmp/cb-smoke-body.json)"
grep -q 'credential unavailable\|error' /tmp/cb-smoke-body.json || fail "502 body should be generic error JSON"

ok "GET /catalog → metadata only"
ok "policy deny → 403"
ok "no placeholder → 400"
ok "bws failure → 502"
echo "PASS: test-broker-smoke"
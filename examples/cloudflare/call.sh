#!/usr/bin/env bash
# Agent / 运维自检：通过 cred-broker 调 Cloudflare API（无本地 Token）
set -euo pipefail

BROKER="${CRED_BROKER_BASE:-http://127.0.0.1:18443}"
POLICY_KEY="${CF_POLICY_KEY:-cf_api}"

echo "== GET /catalog =="
CATALOG=$(curl -sS "${BROKER}/catalog")
echo "$CATALOG" | head -c 2000
echo

if echo "$CATALOG" | grep -q '"secrets":\[\]'; then
  echo "ERROR: policy 里没有 secret。请把 examples/cloudflare/allowlist.snippet.toml 并入 ~/.config/cred-broker/allowlist.toml"
  echo "       然后: cred-broker init && systemctl --user restart cred-broker"
  exit 1
fi

if ! echo "$CATALOG" | grep -q "\"policy_key\":\"${POLICY_KEY}\""; then
  echo "ERROR: catalog 里没有 policy_key=${POLICY_KEY}，检查 allowlist 与 init"
  exit 1
fi

echo "== POST /proxy — list zones =="
curl -sS -X POST "${BROKER}/proxy" \
  -H 'Content-Type: application/json' \
  -d "{
    \"method\": \"GET\",
    \"url\": \"https://api.cloudflare.com/client/v4/zones?per_page=5\",
    \"headers\": {
      \"Authorization\": \"Bearer {{bws:${POLICY_KEY}}}\",
      \"Accept\": \"application/json\"
    },
    \"body\": null
  }"

echo
# 若需 DNS 记录，把 ZONE_ID 换成真实值：
# \"url\": \"https://api.cloudflare.com/client/v4/zones/ZONE_ID/dns_records\",
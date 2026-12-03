---
name: cred-broker-agent
description: >-
  Operates local cred-broker for HTTPS API calls: GET /catalog then POST /proxy
  with {{bws:policy_key}} header placeholders only. Use when calling Cloudflare,
  external APIs without env tokens, credential broker, or agent-credential-broker repo.
---

# Credential Broker — Agent (v1)

You are **untrusted**: no `bws`, `pass`, `BWS_ACCESS_TOKEN`, no reading `~/.config/cred-broker/policy.toml`.

**Default broker:** `CRED_BROKER_BASE=http://127.0.0.1:18443` (override only if human or project rules say so).

## Workflow

1. **`GET $CRED_BROKER_BASE/catalog`** — list `policy_key`, `placeholder`, `allowed_hosts`, `allowed_methods`, `allowed_path_prefixes`. Never contains secret values.
2. If `"secrets":[]`, stop: ask human to run `cred-broker init` and restart the service (see [docs/examples/cloudflare.md](../../../docs/examples/cloudflare.md)).
3. Pick a **`policy_key`** from catalog (e.g. `cf_api` for Cloudflare).
4. Build URL: **HTTPS**, host/method/path must match that entry’s `allowed_*`.
5. **`POST $CRED_BROKER_BASE/proxy`** with placeholder in header only (v0.1), not in query/body.

## Proxy request

```json
{
  "method": "GET",
  "url": "https://api.cloudflare.com/client/v4/zones?per_page=5",
  "headers": {
    "Authorization": "Bearer {{bws:cf_api}}",
    "Accept": "application/json"
  },
  "body": null
}
```

- Use **`policy_key`** from catalog in `{{bws:...}}`, not Bitwarden `id` UUID.
- Response: `{ "status", "headers", "body" }` — `body` is a string (parse JSON yourself).

## Cloudflare (v1 example)

| policy_key | Typical use |
|------------|-------------|
| `cf_api` | `https://api.cloudflare.com/client/v4/...` GET only if allowlist says so |

Repo helper (human verifies broker first): `examples/cloudflare/call.sh`.

## Errors — do not guess tokens

| HTTP | Agent action |
|------|----------------|
| 403 | Fix URL/method/path or policy_key; ask human to adjust allowlist |
| 400 | Add `{{bws:KEY}}` in allowed header; HTTPS only |
| 502 | Ask human: `pass`, `cred-broker init`, BWS secret name (`match_bws_key`) |

## Human-only (never run as agent)

`pass insert`, `cred-broker init`, editing `allowlist.toml`, `systemctl --user restart cred-broker`.

Ops: [docs/USER_GUIDE.md](../../../docs/USER_GUIDE.md) · [docs/examples/cloudflare.md](../../../docs/examples/cloudflare.md)
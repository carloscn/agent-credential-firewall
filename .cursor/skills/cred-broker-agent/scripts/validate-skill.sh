#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
SKILL="$ROOT/.cursor/skills/cred-broker-agent/SKILL.md"

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "OK: $*"; }

[[ -f "$SKILL" ]] || fail "missing SKILL.md"
[[ $(wc -l <"$SKILL") -lt 500 ]] || fail "SKILL.md too long"

NAME=$(sed -n '/^---$/,/^---$/p' "$SKILL" | sed -n 's/^name: *//p' | head -1)
[[ "$NAME" == "cred-broker-agent" ]] || fail "expected name cred-broker-agent"

grep -q '{{bws:' "$SKILL" || fail "missing placeholder docs"
grep -q '/catalog' "$SKILL" || fail "missing catalog"
grep -q 'POST' "$SKILL" || fail "missing proxy"

[[ -x "$ROOT/.cursor/skills/cred-broker-proxy/scripts/test-broker-smoke.sh" ]] || fail "missing smoke script"

ok "cred-broker-agent SKILL.md"
echo "PASS: validate-skill"
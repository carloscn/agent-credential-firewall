#!/usr/bin/env bash
# Validates cred-broker-proxy SKILL.md structure (create-skill checklist).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
SKILL="$ROOT/.cursor/skills/cred-broker-proxy/SKILL.md"

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "OK: $*"; }

[[ -f "$SKILL" ]] || fail "missing SKILL.md at $SKILL"

# Frontmatter
head -n 1 "$SKILL" | grep -q '^---$' || fail "missing opening ---"
LINES=$(wc -l <"$SKILL")
[[ "$LINES" -lt 500 ]] || fail "SKILL.md too long ($LINES lines, max 500)"

NAME=$(sed -n '/^---$/,/^---$/p' "$SKILL" | grep -E '^name:' | head -1 | sed 's/name: *//')
[[ "$NAME" == "cred-broker-proxy" ]] || fail "expected name cred-broker-proxy, got: $NAME"

DESC=$(sed -n '/^---$/,/^---$/p' "$SKILL" | grep -E '^description:' | head -1 || true)
[[ -n "$DESC" ]] || fail "missing description in frontmatter"
[[ ${#DESC} -le 1024 ]] || fail "description line too long"

grep -q '{{bws:' "$SKILL" || fail "skill should document {{bws:}} placeholders"
grep -q 'POST' "$SKILL" || fail "skill should document POST /proxy"
grep -qE 'validate-skill|USER_GUIDE' "$SKILL" || fail "skill should link docs or validate script"

SCRIPTS_DIR="$(dirname "$0")"
[[ -x "$SCRIPTS_DIR/test-broker-smoke.sh" ]] || fail "test-broker-smoke.sh must exist and be executable"

ok "SKILL.md structure ($LINES lines)"
ok "name=$NAME"
echo "PASS: validate-skill"
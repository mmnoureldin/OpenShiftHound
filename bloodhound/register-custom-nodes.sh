#!/usr/bin/env bash
# Register (or update) OpenShiftHound's custom node icons/colours in a running
# BloodHound CE/Enterprise instance, so OSH nodes don't render as generic "?"
# dots.
#
# Usage:
#   export BLOODHOUND_URL=http://localhost:8080      # 8081 on some installs
#   export BLOODHOUND_TOKEN=<BloodHound API bearer token>   # or BH_JWT
#   ./bloodhound/register-custom-nodes.sh
#
# HOW IT WORKS: per the BloodHound docs, icons are set per kind. A kind created
# by a prior run or by OpenGraph ingest already exists, so a plain POST returns
# 409 Conflict and the icon never updates. This script therefore UPDATES each
# kind with PUT /api/v2/custom-nodes/<kind> (body {"config":{"icon":{...}}}),
# and falls back to POST to create a kind that doesn't exist yet (404). Only
# free, solid-style Font Awesome icon names are supported; an unresolved name
# renders as a "?" — fix it in custom-nodes.json and re-run.
#
# Requires: curl and jq.
set -euo pipefail

URL="${BLOODHOUND_URL:-http://localhost:8080}"
BASE="${URL%/}/api/v2/custom-nodes"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PAYLOAD="$HERE/custom-nodes.json"

command -v curl >/dev/null || { echo "curl is required" >&2; exit 1; }
command -v jq   >/dev/null || { echo "jq is required"   >&2; exit 1; }
TOKEN="${BLOODHOUND_TOKEN:-${BH_JWT:-}}"
[[ -n "$TOKEN" ]] || { echo "Set BLOODHOUND_TOKEN (API token) or BH_JWT (session JWT)." >&2; exit 1; }

put_or_create() {
  local kind="$1" icon="$2" code
  code=$(curl -s -o /dev/null -w "%{http_code}" -X PUT "$BASE/$kind" \
    -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -d "{\"config\":{\"icon\":$icon}}")
  if [[ "$code" == "404" ]]; then
    code=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE" \
      -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
      -d "{\"custom_types\":{\"$kind\":{\"icon\":$icon}}}")
  fi
  echo "$code  $kind"
}

echo "Updating custom node icons at $BASE"
while IFS= read -r kind; do
  icon=$(jq -c --arg k "$kind" '.custom_types[$k].icon' "$PAYLOAD")
  put_or_create "$kind" "$icon"
done < <(jq -r '.custom_types | keys[]' "$PAYLOAD")

echo
echo "Done. Hard-refresh the BloodHound tab (Ctrl+F5). A node still showing '?'"
echo "means its Font Awesome name isn't a free-solid icon — fix it in"
echo "custom-nodes.json and re-run."

#!/usr/bin/env bash
# Register OpenShiftHound's custom node kinds (icons and colours) with a running
# BloodHound CE instance, so OSH nodes don't all show as generic grey dots.
#
# Usage:
#   export BLOODHOUND_URL=http://localhost:8080
#   export BLOODHOUND_TOKEN=<a BloodHound API bearer token>   # or set BH_JWT for a session JWT
#   ./bloodhound/register-custom-nodes.sh
#
# NOTE ON THE API: BloodHound's custom-node-kinds API has changed across
# releases. This script targets the v8 "custom-nodes" endpoint and sends the
# payload in custom-nodes.json unchanged. If your BloodHound returns 404 or
# 400, open its API docs (usually /ui/docs or the Swagger spec at
# /api/v2/spec/openapi.json) and adjust ENDPOINT / the payload shape below. The
# JSON file is the single source of truth for the icons; only the transport
# here is version-specific.
set -euo pipefail

URL="${BLOODHOUND_URL:-http://localhost:8080}"
ENDPOINT="${BLOODHOUND_ENDPOINT:-/api/v2/custom-nodes}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PAYLOAD="$HERE/custom-nodes.json"

if ! command -v curl >/dev/null; then echo "curl is required" >&2; exit 1; fi
if [[ -z "${BLOODHOUND_TOKEN:-}${BH_JWT:-}" ]]; then
  echo "Set BLOODHOUND_TOKEN (API token) or BH_JWT (session JWT)." >&2
  exit 1
fi

auth_header=()
if [[ -n "${BLOODHOUND_TOKEN:-}" ]]; then
  auth_header=(-H "Authorization: Bearer ${BLOODHOUND_TOKEN}")
else
  auth_header=(-H "Authorization: Bearer ${BH_JWT}")
fi

echo "POST ${URL}${ENDPOINT}"
curl -fsS -X POST "${URL}${ENDPOINT}" \
  "${auth_header[@]}" \
  -H "Content-Type: application/json" \
  --data @"${PAYLOAD}" \
  && echo && echo "Custom node kinds registered. Reload the BloodHound tab to see the icons."

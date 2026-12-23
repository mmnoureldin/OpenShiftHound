#!/usr/bin/env bash
# Bulk-import the OpenShiftHound query pack into BloodHound CE/Enterprise as
# saved queries (so they appear in the Cypher tab's saved-query list).
#
# Usage:
#   export BLOODHOUND_URL=http://localhost:8080     # 8081 on some installs
#   export BLOODHOUND_TOKEN=<BloodHound API bearer token>   # or BH_JWT
#   ./scripts/import-queries.sh
#
# Requires curl and jq. Re-runnable; a name that already exists returns 409 and
# is reported as "exists".
set -euo pipefail
URL="${BLOODHOUND_URL:-http://localhost:8080}"
BASE="${URL%/}/api/v2/saved-queries"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FILE="${1:-$HERE/../queries/openshifthound-queries.json}"

command -v curl >/dev/null || { echo "curl required" >&2; exit 1; }
command -v jq   >/dev/null || { echo "jq required"   >&2; exit 1; }
TOKEN="${BLOODHOUND_TOKEN:-${BH_JWT:-}}"
[[ -n "$TOKEN" ]] || { echo "Set BLOODHOUND_TOKEN or BH_JWT." >&2; exit 1; }

count=$(jq 'length' "$FILE")
echo "Importing $count saved queries to $BASE"
for i in $(seq 0 $((count-1))); do
  name=$(jq -r ".[$i].name" "$FILE")
  body=$(jq -c ".[$i] | {name: .name, query: .query, description: (.description // \"\")}" "$FILE")
  code=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE" \
    -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d "$body")
  case "$code" in
    200|201) echo "  added    $name" ;;
    409)     echo "  exists   $name" ;;
    *)       echo "  HTTP $code $name" ;;
  esac
done
echo "Done. Open Explore -> Cypher -> saved queries (folder icon) to use them."

#!/usr/bin/env bash
# Offline collection: produce an OpenShiftHound collection folder using only the
# `oc` CLI and `jq`, with no need to run the compiled collector against the
# cluster. Point `openshifthound analyze` at the resulting folder.
#
# Use this when you can't (or don't want to) run the Go binary with cluster
# access — e.g. you only have `oc` on a jump host, or you want to review exactly
# what is read. It writes the same layout the collector produces:
#   <out>/manifest.json
#   <out>/resources/<group-or-core>_<resource>.json
#
# Secrets and ConfigMaps are written as metadata only (data/binaryData stripped)
# so no secret values leave the cluster.
#
# Usage:
#   oc login https://api.cluster.example.com:6443
#   ./scripts/oc-dump.sh ./openshifthound-dump
#   openshifthound analyze ./openshifthound-dump
set -euo pipefail

# Args: [output-dir] [--history]. --history also dumps retained revisions
# (ReplicaSets, ReplicationControllers, ControllerRevisions) so analyze can find
# secrets in past workload revisions.
OUT="openshifthound-dump"
HIST=0
for a in "$@"; do
  case "$a" in
    --history) HIST=1 ;;
    *) OUT="$a" ;;
  esac
done
mkdir -p "$OUT/resources"
command -v oc >/dev/null || { echo "oc not found" >&2; exit 1; }
command -v jq >/dev/null || { echo "jq not found" >&2; exit 1; }

# group<TAB>resource<TAB>metadataOnly(0/1). Mirrors the collector's targets.
TARGETS=$(cat <<'EOF'
rbac.authorization.k8s.io	clusterroles	0
rbac.authorization.k8s.io	clusterrolebindings	0
rbac.authorization.k8s.io	roles	0
rbac.authorization.k8s.io	rolebindings	0
security.openshift.io	securitycontextconstraints	0
user.openshift.io	users	0
user.openshift.io	groups	0
user.openshift.io	identities	0
config.openshift.io	oauths	0
oauth.openshift.io	oauthclients	0
	namespaces	0
project.openshift.io	projects	0
	pods	0
	serviceaccounts	0
	nodes	0
	services	0
	secrets	1
	configmaps	1
networking.k8s.io	networkpolicies	0
apps	deployments	0
apps	daemonsets	0
apps	statefulsets	0
batch	jobs	0
batch	cronjobs	0
apps.openshift.io	deploymentconfigs	0
build.openshift.io	buildconfigs	0
build.openshift.io	builds	0
image.openshift.io	imagestreams	0
route.openshift.io	routes	0
operators.coreos.com	subscriptions	0
operators.coreos.com	installplans	0
operators.coreos.com	clusterserviceversions	0
operators.coreos.com	operatorgroups	0
machineconfiguration.openshift.io	machineconfigs	0
machineconfiguration.openshift.io	machineconfigpools	0
admissionregistration.k8s.io	mutatingwebhookconfigurations	0
admissionregistration.k8s.io	validatingwebhookconfigurations	0
admissionregistration.k8s.io	validatingadmissionpolicies	0
admissionregistration.k8s.io	validatingadmissionpolicybindings	0
kyverno.io	clusterpolicies	0
kyverno.io	policies	0
operator.tekton.dev	tektonconfigs	0
tekton.dev	pipelineruns	0
tekton.dev	taskruns	0
cloudcredential.openshift.io	credentialsrequests	0
config.openshift.io	infrastructures	0
config.openshift.io	clusterversions	0
EOF
)

if [ "$HIST" = "1" ]; then
  TARGETS="$TARGETS
apps	replicasets	0
	replicationcontrollers	0
apps	controllerrevisions	0"
fi

results="[]"
while IFS=$'\t' read -r group resource meta; do
  [ -z "$resource" ] && continue
  sel="$resource"; [ -n "$group" ] && sel="$resource.$group"
  file="resources/$([ -z "$group" ] && echo core || echo "$group")_$resource.json"

  if ! raw=$(oc get "$sel" -A -o json 2>/dev/null); then
    echo "skip (no access or not served): $sel" >&2
    continue
  fi
  if [ "$meta" = "1" ]; then
    # metadata only: drop data/binaryData and the last-applied annotation
    items=$(echo "$raw" | jq '[.items[] | {apiVersion, kind, type,
      metadata: (.metadata | del(.managedFields) |
        .annotations |= (if . then del(."kubectl.kubernetes.io/last-applied-configuration") else . end))}]')
  else
    items=$(echo "$raw" | jq '[.items[] | del(.metadata.managedFields)
      | (.metadata.annotations) |= (if . then del(."kubectl.kubernetes.io/last-applied-configuration") else . end)]')
  fi
  count=$(echo "$items" | jq 'length')
  jq -n --arg g "$group" --arg r "$resource" --argjson items "$items" \
    '{group:$g, version:"v1", resource:$r, kind:$r, namespaced:true, items:$items}' > "$OUT/$file"
  results=$(echo "$results" | jq --arg g "$group" --arg r "$resource" --arg f "$file" --argjson c "$count" \
    '. + [{group:$g, resource:$r, kind:$r, file:$f, count:$c, complete:true}]')
  echo "collected $sel ($count)" >&2
done <<< "$TARGETS"

whoami_user=$(oc whoami 2>/dev/null || echo unknown)
server=$(oc whoami --show-server 2>/dev/null || echo unknown)
jq -n --arg user "$whoami_user" --arg server "$server" --argjson results "$results" \
  '{manifestVersion:1, tool:"openshifthound", toolVersion:"oc-dump",
    server:$server, authSource:"oc-dump",
    identity:{username:$user, method:"oc whoami"}, results:$results}' > "$OUT/manifest.json"

echo "Wrote $OUT — now run: openshifthound analyze $OUT" >&2

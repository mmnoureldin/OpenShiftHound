#!/bin/sh
# =============================================================================
# openshift-cluster-audit.sh v1.3 — workstation-side OpenShift cluster audit
# v1.3 additions: section 11b network segmentation — NetworkPolicy coverage
#   (namespaces with no policy = default allow-all; target-namespace policies;
#   default-deny ingress detection) to pair with the in-pod data-plane probes.
# v1.2 additions: broad/implicit-group bindings (section 7b: self-provisioner,
#   system:authenticated[:oauth], system:serviceaccounts, powerful roles to wide
#   groups); CSR approve/sign + oauthaccesstokens theft (sections 3/4); namespace
#   Pod Security Admission enforce labels (section 6); NodePort/LoadBalancer
#   services + fail-open admission webhooks (section 9b); widened who-can.
# v1.1 additions: section 5b namespace fingerprint — groups all pods by security
#   posture (SA, SCC, host* flags, privileged, caps, runAsUser, hostPath, image)
#   and names a REPRESENTATIVE pod per posture, so the in-container audit runs
#   once per posture instead of once per pod (driver: audit-runall.sh).
#
# PAIR SCRIPT: run container-escape-audit.sh v1.3 INSIDE the pod first (it
# finds local escape vectors and points at the SA token); this script runs on
# YOUR terminal with `oc login` and answers the cluster-side question:
# "what can this pod's identity do inside OpenShift?"
#
# WHAT IT CHECKS:
#   cluster recon (version, degraded operators, OpenShift CRDs), unauthenticated
#   OAuth well-known doc, current-identity permissions, SA-token RBAC matrix
#   (pods/SCC-use/exec/tokens/impersonate/nodes-proxy/machineconfigs/builds),
#   target pod context (SCC annotation, host* flags, hostPath, node), SCC use
#   per identity + who-can, SCC-exempt namespace labels, cluster-admin SAs,
#   BuildConfig/Tekton pipeline abuse surface, routes (incl. no-TLS), wildcard
#   SA sweep (--loud), dangling service-account references (--admin).
#
# REQUIREMENTS: oc logged in; jq OPTIONAL (falls back to jsonpath/awk);
#               curl OPTIONAL (OAuth check only).
#
# SAFETY / SCOPE
#   - READ-ONLY: only `get`/`auth can-i` style calls. NO pod creation, NO token
#     minting, NO label/role changes — those are the EXPLOITS; this finds the
#     preconditions.
#   - Token values are NEVER printed. --token= appears in the local process
#     list (ps) — on shared machines prefer `oc login` instead.
#   - --loud/--admin sections are visible in the cluster audit log — run them
#     with the platform team informed (authorized testing only).
#
# USAGE
#   ./openshift-cluster-audit.sh -n <namespace> [-p <pod>] [-t <token-file>]
#                                [--sa <ns>:<sa>] [--loud] [--admin]
#   SA_TOKEN_FILE=sa.token ./openshift-cluster-audit.sh -n myproj -p pod-xyz
#   MAX_SA=200 ./openshift-cluster-audit.sh -n myproj --loud   # sweep cap
#   AUDIT_NO_JQ=1 ./openshift-cluster-audit.sh -n myproj       # force fallback
# =============================================================================

C=0; H=0; M=0

hdr()  { printf '\n=== %s ===\n' "$*"; }
say()  { printf '  %s\n' "$*"; }
crit() { printf '[CRIT] %s\n' "$*"; C=$((C+1)); }
high() { printf '[HIGH] %s\n' "$*"; H=$((H+1)); }
med()  { printf '[MED ] %s\n' "$*"; M=$((M+1)); }
note() { printf '[NOTE] %s\n' "$*"; }
die()  { printf '[FAIL] %s\n' "$*"; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

usage() {
  sed -n '2,30p' "$0" 2>/dev/null | grep -E '^#|^$' | sed 's/^# \{0,1\}//'
}

# ---- args -------------------------------------------------------------------
NS=""; POD=""; TOKEN_FILE="${SA_TOKEN_FILE:-}"; IMPSA=""; LOUD=0; ADMIN=0
while [ $# -gt 0 ]; do
  case "$1" in
    -n) NS="$2"; shift 2 ;;
    -p) POD="$2"; shift 2 ;;
    -t) TOKEN_FILE="$2"; shift 2 ;;
    --sa) IMPSA="$2"; shift 2 ;;
    --loud) LOUD=1; shift ;;
    --admin) ADMIN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1 (use -h for help)" ;;
  esac
done
[ -n "$NS" ] || die "target namespace required: -n <namespace>"

# ---- preflight --------------------------------------------------------------
hdr "0. PREFLIGHT"
have oc || die "oc not found on this machine"
oc whoami >/dev/null 2>&1 || die "oc not logged in (run: oc login)"
ME=$(oc whoami 2>/dev/null)
SERVER=$(oc whoami --show-server 2>/dev/null)
say "identity: $ME"
say "api server: $SERVER"
HAVE_JQ=1; [ "${AUDIT_NO_JQ:-0}" = "1" ] && HAVE_JQ=0
have jq || HAVE_JQ=0
[ "$HAVE_JQ" -eq 1 ] && say "jq: available" || say "jq: MISSING — using jsonpath/awk fallbacks"
have curl && say "curl: available" || say "curl: missing (OAuth recon skipped)"
oc get namespace "$NS" >/dev/null 2>&1 && say "target namespace '$NS': reachable" \
  || note "namespace '$NS' not listable by current identity (checks will degrade)"

# ---- can-i helpers: parse the yes/no ANSWER so errors count as "no" ----------
ci_me()  { [ "$(oc auth can-i "$@" 2>/dev/null)" = "yes" ]; }
ci_tok() { [ -n "$TOKEN" ] && [ "$(oc auth can-i "$@" $TOKARGS 2>/dev/null)" = "yes" ]; }
ci_as()  { [ -n "$IMP" ] && [ "$(oc auth can-i "$@" --as="system:serviceaccount:$IMP" 2>/dev/null)" = "yes" ]; }

# ---------------------------------------------------------------- 1. recon
hdr "1. CLUSTER RECON"
CV=$(oc get clusterversion -o jsonpath={.status.desired.version} 2>/dev/null)
say "cluster version: ${CV:-<unavailable>}"
[ -n "$CV" ] && say "action: map version against RHSA advisories (access.redhat.com/security/advisories)"
say "cluster operators not healthy (Available!=True or Degraded!=False):"
BADOPS=$(oc get clusteroperators -o 'custom-columns=N:.metadata.name,A:.status.conditions[?(@.type=="Available")].status,D:.status.conditions[?(@.type=="Degraded")].status' --no-headers 2>/dev/null | awk '$2!="True" || $3!="False"' | head -8)
if [ -n "$BADOPS" ]; then
  printf '%s\n' "$BADOPS" | sed 's/^/  /'
  printf '%s\n' "$BADOPS" | grep -q . && med "degraded/dead operators above: broken admission, authn or network layers widen every attack path"
else
  say "  none (all operators healthy)"
fi
NCRD=$(oc api-resources 2>/dev/null | grep -ci openshift)
say "OpenShift-specific API resources visible: $NCRD"
oc api-resources 2>/dev/null | grep -i openshift | head -15 | sed 's/^/  /'

# ------------------------------------------------- 2. unauthenticated OAuth
hdr "2. OAUTH SERVER RECON (no credentials)"
if have curl; then
  OW=$(curl -sk --max-time 8 "$SERVER/.well-known/oauth-authorization-server" 2>/dev/null | head -c 600)
  [ -z "$OW" ] && [ -n "${OAUTH_URL:-}" ] && OW=$(curl -sk --max-time 8 "$OAUTH_URL/.well-known/oauth-authorization-server" 2>/dev/null | head -c 600)
  ISS=$(printf '%s' "$OW" | grep -o '"issuer":"[^"]*"' | cut -d'"' -f4)
  if [ -n "$ISS" ]; then
    say "OAuth well-known doc reachable UNAUTHENTICATED (issuer: $ISS)"
    say "action: check token expiry config + allowed grant flows on this issuer"
  else
    say "well-known doc not reachable from here (firewalled or different oauth route — set OAUTH_URL to retry)"
  fi
else
  note "curl missing: OAuth recon skipped"
fi

# ------------------------------------------------- 3. current identity
hdr "3. CURRENT IDENTITY PERMISSIONS ($ME)"
say "what you can do (oc auth can-i --list):"
oc auth can-i --list 2>/dev/null | head -40 | sed 's/^/  /'
ci_me impersonate users && crit "you can IMPERSONATE USERS: act as any identity incl. cluster-admin — 'oc auth can-i get pods --as=system:admin'" || true
ci_me impersonate groups && crit "you can IMPERSONATE GROUPS: join privileged groups (e.g. system:cluster-admins, cluster-admins)" || true
ci_me create clusterrolebindings && crit "you can create CLUSTERROLEBINDINGS: bind cluster-admin to yourself = instant cluster takeover" || true
ci_me escalate clusterroles && crit "you have ESCALATE on clusterroles: grant any permission cluster-wide" || true
ci_me list securitycontextconstraints && say "you can list SCCs (enumeration)" || true
ci_me approve certificatesigningrequests.certificates.k8s.io && crit "you can APPROVE CSRs: approve a client cert for any identity (e.g. system:masters) = cluster takeover" || true
ci_me sign signers.certificates.k8s.io && crit "you can SIGN CSRs (signers): issue trusted client certs directly = forge identities" || true
ci_me create certificatesigningrequests.certificates.k8s.io && high "you can CREATE CSRs: request client certs (dangerous when paired with approve/sign)" || true
ci_me get oauthaccesstokens.oauth.openshift.io && crit "you can READ oauthaccesstokens: steal other users' live OAuth session tokens" || true

# ------------------------------------------------- 4. SA token identity
hdr "4. SA TOKEN ANALYSIS (the pod's identity)"
TOKEN=""
TOKARGS=""
if [ -n "$TOKEN_FILE" ] && [ -r "$TOKEN_FILE" ]; then
  TOKEN=$(cat "$TOKEN_FILE" 2>/dev/null)
  TOKARGS="--token=$TOKEN"
  say "token loaded from '$TOKEN_FILE' (value NOT printed)"
  PL=$(printf '%s' "$TOKEN" | cut -d. -f2 | tr '_-' '/+')
  case $((${#PL} % 4)) in 2) PL="${PL}==";; 3) PL="${PL}=";; esac
  JP=$(printf '%s' "$PL" | (base64 -d 2>/dev/null || base64 -D 2>/dev/null))
  if [ -n "$JP" ]; then
    TNS=$(printf '%s' "$JP" | grep -o '"namespace":"[^"]*"' | head -1 | cut -d'"' -f4)
    TSA=$(printf '%s' "$JP" | grep -o '"serviceaccount":{"name":"[^"]*"' | head -1 | cut -d'"' -f6)
    EXP=$(printf '%s' "$JP" | grep -o '"exp":[0-9]*' | cut -d: -f2)
    say "token identity: sa=${TSA:-?} ns=${TNS:-?}"
    if [ -n "$EXP" ]; then
      NOW=$(date +%s 2>/dev/null)
      [ -n "$NOW" ] && [ "$EXP" -lt "$NOW" ] && med "token is EXPIRED: results below reflect a dead identity" \
        || say "token expiry: valid at check time"
    fi
    [ -n "$TNS" ] && say "note: token namespace '$TNS' vs target '$NS' — checks use target ns"
  fi
else
  say "no token file given (-t / SA_TOKEN_FILE): token matrix skipped"
  say "grab it first: oc exec -n <ns> <pod> -- cat /var/run/secrets/kubernetes.io/serviceaccount/token > sa.token"
fi
if [ -n "$TOKEN" ]; then
  say "token RBAC list (oc auth can-i --list --token):"
  oc auth can-i --list $TOKARGS 2>/dev/null | head -40 | sed 's/^/  /'
  D=0
  pv() { sev=$1; msg=$2; shift 2; if ci_tok "$@"; then "$sev" "$msg"; else D=$((D+1)); fi; }
  say "token permission matrix (allowed = active escalation path for THIS pod):"
  pv crit "create pods (privileged-pod path; SCC decides how far it reaches)" create pods
  pv crit "USE scc/privileged (host namespaces/hostPath pods allowed)" use scc/privileged
  pv crit "USE scc/anyuid (run as arbitrary uid incl. 0)" use scc/anyuid
  pv crit "USE scc/hostaccess (host PID/NET/IPC + hostPath)" use scc/hostaccess
  pv crit "USE scc/hostnetwork (bind node ports, see node network)" use scc/hostnetwork
  pv crit "USE scc/pipelines-scc (Tekton builder SCC — privileged-class)" use scc/pipelines-scc
  pv crit "create pods/exec (exec into existing pods in the ns)" create pods/exec
  pv crit "create serviceaccounts/token (mint tokens for any SA in the ns)" create serviceaccounts/token
  pv high "create serviceaccounts (fill dangling grants)" create serviceaccounts
  pv crit "create daemonsets (workload on every node)" create daemonsets
  pv high "get secrets (co-tenant credentials incl. SA tokens)" get secrets
  pv crit "create rolebindings (grant roles to your SA)" create rolebindings
  pv crit "create clusterrolebindings (self-bind cluster-admin)" create clusterrolebindings
  pv crit "escalate clusterroles (grant any permission)" escalate clusterroles
  pv crit "impersonate users (forge identities)" impersonate users
  pv high "impersonate groups (join privileged groups)" impersonate groups
  pv crit "create nodes/proxy (reach every node's kubelet via API)" create nodes/proxy
  pv high "get nodes (node enumeration)" get nodes
  pv crit "approve certificatesigningrequests (approve client certs = forge any identity)" approve certificatesigningrequests.certificates.k8s.io
  pv crit "sign signers (issue trusted client certs for a signer)" sign signers.certificates.k8s.io
  pv crit "get oauthaccesstokens (steal live user session tokens)" get oauthaccesstokens.oauth.openshift.io
  pv crit "create machineconfigs (node takeover via MCO)" create machineconfigs
  pv high "get machineconfigs (read node root config: keys, hashes)" get machineconfigs
  pv high "create buildconfigs (build pods run under permissive builder SCC)" create buildconfigs
  pv high "create builds (same via Build run)" create builds
  pv high "list routes (map exposed services)" list routes
  say "token matrix: $D of the tested permissions DENIED"
fi

# ------------------------------------------------- 5. pod context
if [ -n "$POD" ]; then
  hdr "5. TARGET POD CONTEXT ($NS/$POD)"
  oc get pod "$POD" -n "$NS" >/dev/null 2>&1 || note "pod '$POD' not readable by current identity — section degraded"
  SCCP=$(oc get pod "$POD" -n "$NS" -o 'jsonpath={.metadata.annotations.openshift\.io/scc}' 2>/dev/null)
  say "admitted SCC: ${SCCP:-<unavailable>}"
  case "$SCCP" in
    privileged|anyuid|hostaccess|hostnetwork) crit "pod runs under '$SCCP' SCC: host-class permissions already granted to it" ;;
    restricted|restricted-v2|nonroot) say "pod under '$SCCP' (restricted family) — matches hardened baseline" ;;
    "") ;;
    *) say "pod under custom SCC '$SCCP': inspect it (oc get scc $SCCP -o yaml)" ;;
  esac
  PSAN=$(oc get pod "$POD" -n "$NS" -o 'jsonpath={.spec.serviceAccountName}' 2>/dev/null)
  say "service account: ${PSAN:-?}"
  PNODE=$(oc get pod "$POD" -n "$NS" -o 'jsonpath={.spec.nodeName}' 2>/dev/null)
  say "node: ${PNODE:-?}"
  for f in hostPID hostNetwork hostIPC; do
    V=$(oc get pod "$POD" -n "$NS" -o "jsonpath={.spec.$f}" 2>/dev/null)
    [ "$V" = "true" ] && high "pod uses $f=true: host $f visible to its processes"
  done
  PRV=$(oc get pod "$POD" -n "$NS" -o 'jsonpath={.spec.containers[*].securityContext.privileged}' 2>/dev/null)
  case "$PRV" in *true*) crit "pod runs PRIVILEGED containers: escape = trivial (nsenter /proc/1, /proc/1/root, host devices)";; esac
  HPP=$(oc get pod "$POD" -n "$NS" -o 'jsonpath={.spec.volumes[*].hostPath.path}' 2>/dev/null)
  [ -n "$HPP" ] && { say "hostPath volumes: $HPP"; case "$HPP" in *"/ "|*"/var/run"|*"/var/lib"|*"/etc"|*"/proc"|*"/sys") crit "pod mounts SENSITIVE hostPath(s): $HPP -> node filesystem access";; *) med "pod mounts hostPath(s): $HPP — assess scope";; esac; }
  SAID="${TNS:-$NS}:${PSAN:-default}"
  say "pod identity: system:serviceaccount:$SAID"
fi

# ------------------------------------------------- 5b. namespace fingerprint
hdr "5b. NAMESPACE FINGERPRINT — SECURITY POSTURES & REPRESENTATIVE PODS"
say "grouping pods by (SA, SCC, host* flags, privileged, caps, runAsUser, hostPath, image):"
say "same posture = same in-container findings -> ONE Script A run per posture, not per pod"
if [ "$HAVE_JQ" -eq 1 ]; then
  FPR=$(oc get pods -n "$NS" -o json 2>/dev/null | jq -r '.items[] | [.metadata.name, (.spec.serviceAccountName // "default"), (.metadata.annotations["openshift.io/scc"] // "?"), ((.spec.hostPID // false)|tostring), ((.spec.hostNetwork // false)|tostring), ((.spec.hostIPC // false)|tostring), ([.spec.containers[]? | (.securityContext.privileged // false)] | any | tostring), ([.spec.containers[]?.securityContext.capabilities.add[]?] | unique | join(",")), ([.spec.containers[]?.securityContext.runAsUser // "-"] | unique | join(",")), ([.spec.volumes[]? | select(.hostPath)] | length | tostring), ([.spec.containers[]?.image] | unique | join(","))] | @tsv' 2>/dev/null | awk -F'\t' '{key=$2; for(i=3;i<=NF;i++) key=key"~"$i; if (!(key in seen)) rep[key]=$1; cnt[key]++} END {for (k in rep) printf "%s|%s|%d\n", rep[k], k, cnt[k]}')
else
  FPR=$(oc get pods -n "$NS" -o custom-columns=NN:.metadata.name,SA:.spec.serviceAccountName,SCC:.metadata.annotations.openshift\.io/scc,HPID:.spec.hostPID,HNET:.spec.hostNetwork,HIPC:.spec.hostIPC,PRV:.spec.containers[*].securityContext.privileged,CAP:.spec.containers[*].securityContext.capabilities.add,RU:.spec.containers[*].securityContext.runAsUser,HPP:.spec.volumes[*].hostPath.path,IMG:.spec.containers[*].image --no-headers 2>/dev/null | awk '{key=$2; for(i=3;i<=NF;i++) key=key"~"$i; if (!(key in seen)) rep[key]=$1; cnt[key]++} END {for (k in rep) printf "%s|%s|%d\n", rep[k], k, cnt[k]}')
fi
if [ -z "$FPR" ]; then
  note "no pods listable in '$NS' (RBAC or empty namespace) — fingerprint skipped"
else
  NPOST=$(printf '%s\n' "$FPR" | wc -l | tr -d ' ')
  NPODS=$(printf '%s\n' "$FPR" | awk -F'|' '{s+=$3} END {print s}')
  say "pods: $NPODS  |  distinct security postures: $NPOST  ->  $NPOST Script A run(s) cover the whole namespace"
  while IFS='|' read -r rep key cnt; do
    SCCF=$(printf '%s' "$key" | cut -d'~' -f2)
    HPIDF=$(printf '%s' "$key" | cut -d'~' -f3)
    PRVF=$(printf '%s' "$key" | cut -d'~' -f6)
    HPPF=$(printf '%s' "$key" | cut -d'~' -f9)
    say "  [$cnt pod(s)] representative: '$rep'  SCC=$SCCF hostPID=$HPIDF priv=$PRVF hostPath=$HPPF"
    case "$PRVF~$HPIDF" in *true*) high "posture of '$rep' ($cnt pod(s)) carries host-class bits (privileged/hostPID/hostNetwork) — audit this representative FIRST";; esac
    case "$HPPF" in 0|""|"<none>") ;; *) med "posture of '$rep' mounts hostPath volume(s) — check the mounted paths on this representative";; esac
    [ -n "$POD" ] && [ "$rep" = "$POD" ] && say "  (your -p pick '$POD' IS a representative)"
  done <<EOF
$FPR
EOF
  [ -n "$POD" ] && printf '%s\n' "$FPR" | grep -q "^$POD|" || [ -z "$POD" ] || note "your -p pick '$POD' is NOT a representative — its posture is covered by one of the pods listed above"
  say "residuals the fingerprint does NOT capture: per-pod env vars, PVC contents, pod-level runAsUser overrides — spot-check outliers manually"
  say "automation: ./audit-runall.sh -n $NS  (pushes Script A into each representative and collects reports)"
fi

# ------------------------------------------------- 6. SCC surface
hdr "6. SCC SURFACE"
IMP="${IMPSA:-${TNS:-$NS}:${PSAN:-}}"
if [ -n "$IMP" ] && [ "$IMP" != ":" ]; then
  say "checking SCC use as the POD's identity system:serviceaccount:$IMP (that is what matters for escape):"
  for SC in privileged anyuid hostaccess hostnetwork nonroot pipelines-scc restricted-v2; do
    if ci_as use "scc/$SC"; then
      case "$SC" in
        restricted-v2) say "  $SC: allowed (expected baseline)" ;;
        nonroot) med "SCC 'use' allowed on 'nonroot' as pod identity: arbitrary uid, still non-root" ;;
        *) crit "SCC 'use' ALLOWED on '$SC' as POD identity: pods created/patched under it get host-class access" ;;
      esac
    fi
  done
else
  say "pod SA unknown (no token/pod given): impersonated SCC checks skipped"
fi
say "who-can use scc/privileged (needs SubjectAccessReview rights):"
WCP=$(oc adm policy who-can use scc/privileged 2>/dev/null | head -30)
if [ -n "$WCP" ]; then printf '%s\n' "$WCP" | sed 's/^/  /'; else note "who-can denied: needs impersonate/SAR rights — run as admin"; fi
for VR in "use scc/anyuid" "create pods" "impersonate users"; do
  WC=$(oc adm policy who-can $VR 2>/dev/null | grep -vE '^$|^Namespace:|^Verb:|^Resource:|^API' | head -15)
  [ -n "$WC" ] && { say "who-can $VR:"; printf '%s\n' "$WC" | sed 's/^/  /'; }
done
say "namespaces EXEMPT from SCC label-sync / run-level (pods there escape SCC admission):"
if [ "$HAVE_JQ" -eq 1 ]; then
  EXNS=$(oc get namespaces -o json 2>/dev/null | jq -r '.items[] | select((.metadata.labels["openshift.io/run-level"] // "") != "" or .metadata.labels["security.openshift.io/scc.podSecurityLabelSync"] == "false") | .metadata.name' 2>/dev/null)
else
  EXNS=$(oc get namespaces -o custom-columns=N:.metadata.name,RL:.metadata.labels.openshift\.io/run-level,SY:.metadata.labels.security\.openshift\.io/scc\.podSecurityLabelSync --no-headers 2>/dev/null | awk '$2!="<none>" || $3=="false"{print $1}')
fi
if [ -n "$EXNS" ]; then printf '%s\n' "$EXNS" | sed 's/^/  exempt: /'; high "SCC-exempt namespaces found above: any pod created there evades restricted-v2 admission"; else say "  none found (or namespaces not listable)"; fi
say "Pod Security Admission enforce labels (pod-security.kubernetes.io/enforce):"
if [ "$HAVE_JQ" -eq 1 ]; then
  PSAL=$(oc get namespaces -o json 2>/dev/null | jq -r '.items[] | select(.metadata.labels["pod-security.kubernetes.io/enforce"]) | "\(.metadata.name)=\(.metadata.labels["pod-security.kubernetes.io/enforce"])"' 2>/dev/null)
else
  PSAL=$(oc get namespaces -o custom-columns=N:.metadata.name,E:.metadata.labels.pod-security\.kubernetes\.io/enforce --no-headers 2>/dev/null | awk '$2!="<none>" && $2!=""{print $1"="$2}')
fi
if [ -n "$PSAL" ]; then
  printf '%s\n' "$PSAL" | sed 's/^/  psa: /'
  printf '%s\n' "$PSAL" | grep -q '=privileged' && high "namespace(s) with PSA enforce=privileged: pods there bypass baseline/restricted pod-security admission"
else
  say "  no explicit PSA enforce labels (cluster default applies)"
fi

# ------------------------------------------------- 7. cluster-admin bindings
hdr "7. CLUSTER-ADMIN SERVICE ACCOUNTS"
say "service accounts bound to cluster-admin across the cluster:"
if [ "$HAVE_JQ" -eq 1 ]; then
  CASAS=$(oc get clusterrolebindings -o json 2>/dev/null | jq -r '.items[] | .metadata.name as $b | select(.roleRef.name=="cluster-admin") | .subjects[]? | select(.kind=="ServiceAccount") | "\(.namespace)/\(.name)  <- binding \($b)"' 2>/dev/null)
else
  CASAS=$(oc get clusterrolebindings -o custom-columns=N:.metadata.name,R:.roleRef.name,K:.subjects[*].kind,SN:.subjects[*].name,SNS:.subjects[*].namespace --no-headers 2>/dev/null | awk '$2=="cluster-admin" && $3 ~ /ServiceAccount/{for(i=4;i<=NF;i++) print $i"  <- binding "$1}')
fi
if [ -n "$CASAS" ]; then printf '%s\n' "$CASAS" | sed 's/^/  /'; high "SA(s) hold cluster-admin directly: compromising their pod/namespace = full cluster compromise"; else say "  none found (or bindings not listable by current identity)"; fi

# ------------------------------------------------- 7b. broad / implicit-group bindings
hdr "7b. BROAD & IMPLICIT-GROUP BINDINGS (not just cluster-admin)"
say "powerful roles bound to everyone-ish groups (system:authenticated[:oauth], all SAs):"
if [ "$HAVE_JQ" -eq 1 ]; then
  BROAD=$(oc get clusterrolebindings -o json 2>/dev/null | jq -r '.items[] as $b | ($b.subjects // [])[] | select(.name=="system:authenticated" or .name=="system:authenticated:oauth" or .name=="system:unauthenticated" or .name=="system:serviceaccounts") | "\($b.roleRef.name) <- \($b.metadata.name) (subject \(.name))"' 2>/dev/null | sort -u | head -30)
else
  BROAD=$(oc get clusterrolebindings -o custom-columns=N:.metadata.name,R:.roleRef.name,SUBJ:.subjects[*].name --no-headers 2>/dev/null | awk '/system:authenticated|system:unauthenticated|system:serviceaccounts/{print $2" <- "$1}' | sort -u | head -30)
fi
if [ -n "$BROAD" ]; then
  printf '%s\n' "$BROAD" | sed 's/^/  /'
  printf '%s\n' "$BROAD" | grep -qi 'self-provisioner' && med "self-provisioner bound to authenticated users (OpenShift default): any logged-in user can create projects — benign by default but widens blast radius"
  printf '%s\n' "$BROAD" | grep -qiE 'cluster-admin|cluster-reader|(^| )admin |(^| )edit ' && crit "powerful role (admin/edit/cluster-reader/cluster-admin) bound to a broad group: every matching identity inherits it"
else
  say "  none found (or bindings not listable)"
fi

# ------------------------------------------------- 8. build & tekton pipeline paths
hdr "8. BUILD / PIPELINE ABUSE SURFACE"
ci_tok create buildconfigs && crit "pod token can create BuildConfigs: builds run under the permissive builder/pipelines SCC = indirect privileged pod" || true
ci_me  create buildconfigs && crit "YOU can create BuildConfigs: same indirect-privileged-pod path from your identity" || true
BCS=$(oc get buildconfigs -n "$NS" --no-headers -o custom-columns=N:.metadata.name 2>/dev/null | head -10)
if [ -n "$BCS" ]; then
  say "BuildConfigs in '$NS': $BCS"
  say "action: inspect each for mounted secrets, untrusted FROM images, postBuild hooks"
else
  say "no BuildConfigs visible in '$NS' (or list denied)"
fi
REG=$(oc get image.config.openshift.io cluster -o 'jsonpath={.status.internalRegistryHostname}' 2>/dev/null)
say "internal registry: ${REG:-<unavailable>}"
ARF=$(oc get image.config.openshift.io cluster -o 'jsonpath={.spec.allowedRegistriesForImport}' 2>/dev/null)
[ -n "$ARF" ] && say "allowedRegistriesForImport: $ARF" || note "image import restrictions not visible: verify signature verification + allowed registries as admin (image.config.openshift.io)"
TCDEF=$(oc get tektonconfig config -o 'jsonpath={.spec.platforms.openshift.scc.default}' 2>/dev/null)
TCMAX=$(oc get tektonconfig config -o 'jsonpath={.spec.platforms.openshift.scc.maxAllowed}' 2>/dev/null)
if [ -n "$TCDEF" ] || [ -n "$TCMAX" ]; then
  say "TektonConfig SCC: default=${TCDEF:-<unset>} maxAllowed=${TCMAX:-<UNSET>}"
  case "$TCMAX" in
    ""|privileged|anyuid|hostaccess|hostnetwork) high "TektonConfig maxAllowed unset or host-access-class: namespace annotation operator.tekton.dev/scc can lift Tekton workloads to privileged (set maxAllowed=restricted-v2)" ;;
  esac
else
  say "TektonConfig not readable (likely not installed or denied)"
fi

# ------------------------------------------------- 9. routes
hdr "9. ROUTES"
RTS=$(oc get routes -n "$NS" --no-headers -o custom-columns=N:.metadata.name,H:.spec.host,T:.spec.tls.termination 2>/dev/null | head -20)
if [ -n "$RTS" ]; then printf '%s\n' "$RTS" | sed 's/^/  /'; else say "no routes visible in '$NS' (or denied)"; fi
printf '%s\n' "$RTS" | awk '$3=="<none>"||$3==""' | grep -q . && med "route(s) in '$NS' serve plain HTTP (no TLS termination)"
if [ "$HAVE_JQ" -eq 1 ]; then
  NOTLS=$(oc get routes -A -o json 2>/dev/null | jq -r '.items[] | select(.spec.tls == null) | "\(.metadata.namespace)/\(.metadata.name) -> \(.spec.host)"' 2>/dev/null | head -10)
else
  NOTLS=$(oc get routes -A -o custom-columns=NS:.metadata.namespace,N:.metadata.name,H:.spec.host,T:.spec.tls.termination --no-headers 2>/dev/null | awk '$4=="<none>"||$4==""{print $1"/"$2" -> "$3}' | head -10)
fi
if [ -n "$NOTLS" ]; then printf '%s\n' "$NOTLS" | sed 's/^/  no-tls: /'; med "cluster-wide no-TLS routes above: token/session sniffing surface"; fi

# ------------------------------------------------- 9b. service exposure + webhooks
hdr "9b. SERVICE EXPOSURE & ADMISSION WEBHOOKS"
NPS=$(oc get svc -A --no-headers -o custom-columns=NS:.metadata.namespace,N:.metadata.name,T:.spec.type 2>/dev/null | awk '$3=="NodePort"||$3=="LoadBalancer"{print $1"/"$2" ("$3")"}' | head -20)
if [ -n "$NPS" ]; then printf '%s\n' "$NPS" | sed 's/^/  exposed: /'; med "NodePort/LoadBalancer services above: reachable off-cluster — confirm they front authenticated endpoints"; else say "  no NodePort/LoadBalancer services visible"; fi
if [ "$HAVE_JQ" -eq 1 ]; then
  FOW=$( { oc get validatingwebhookconfigurations -o json 2>/dev/null; oc get mutatingwebhookconfigurations -o json 2>/dev/null; } | jq -r '.items[]? | .metadata.name as $n | (.webhooks // [])[] | select((.failurePolicy // "Fail")=="Ignore") | "\($n) / \(.name)"' 2>/dev/null | head -20)
else
  # no-jq fallback: jsonpath lists each config with its webhooks' failurePolicies
  # (one comma-joined column per config); awk flags any config that contains Ignore.
  FOW=$( { oc get validatingwebhookconfigurations -o custom-columns=N:.metadata.name,FP:.webhooks[*].failurePolicy --no-headers 2>/dev/null; \
           oc get mutatingwebhookconfigurations  -o custom-columns=N:.metadata.name,FP:.webhooks[*].failurePolicy --no-headers 2>/dev/null; } \
         | awk '$2 ~ /Ignore/ {print $1" (failurePolicy: "$2")"}' | head -20)
fi
if [ -n "$FOW" ]; then printf '%s\n' "$FOW" | sed 's/^/  fail-open: /'; med "admission webhooks with failurePolicy=Ignore: if the webhook is down, its policy (incl. SCC/PSA-adjacent controls) is silently skipped"; else say "  no fail-open admission webhooks found"; fi

# ------------------------------------------------- 10. wildcard SA sweep (--loud)
if [ "$LOUD" -eq 1 ]; then
  hdr "10. WILDCARD SA SWEEP (LOUD: every check lands in the audit log)"
  say "counting service accounts cluster-wide (cap MAX_SA=${MAX_SA:-120})..."
  TOTAL=0
  for n in $(oc get namespaces -o name 2>/dev/null | sed 's|namespace/||'); do
    N=$(oc get sa -n "$n" -o name 2>/dev/null | wc -l)
    TOTAL=$((TOTAL+N))
  done
  if [ "$TOTAL" -gt "${MAX_SA:-120}" ]; then
    note "$TOTAL SAs exceed cap ${MAX_SA:-120}: sweep SKIPPED (raise MAX_SA to force)"
  else
    say "sweeping $TOTAL SAs for wildcard RBAC (oc auth can-i '*' '*' --as=...):"
    for n in $(oc get namespaces -o name 2>/dev/null | sed 's|namespace/||'); do
      for sa in $(oc get sa -n "$n" -o name 2>/dev/null | sed 's|serviceaccount/||'); do
        if [ "$(oc auth can-i '*' '*' --as="system:serviceaccount:$n:$sa" 2>/dev/null)" = "yes" ]; then
          crit "WILDCARD identity: system:serviceaccount:$n:$sa can do EVERYTHING — target its pod/tokens"
        fi
        [ "$sa" = "pipeline" ] && med "Tekton 'pipeline' SA present in '$n' (carries pipelines-scc)"
      done
    done
  fi
else
  hdr "10. WILDCARD SA SWEEP"
  say "skipped (pass --loud to run; it is the loudest check in this script)"
fi

# ------------------------------------------------- 11. dangling SA refs (--admin)
if [ "$ADMIN" -eq 1 ]; then
  hdr "11. DANGLING SA REFERENCES (HackTricks 'Missing Service Account', admin view)"
  say "extracting ServiceAccount subjects from all bindings, then checking existence..."
  if [ "$HAVE_JQ" -eq 1 ]; then
    REFS=$( { oc get rolebindings -A -o json 2>/dev/null | jq -r '.items[] | .metadata.namespace as $n | .subjects[]? | select(.kind=="ServiceAccount") | "\((.namespace // $n))/\(.name)"'; \
              oc get clusterrolebindings -o json 2>/dev/null | jq -r '.items[] | .subjects[]? | select(.kind=="ServiceAccount") | "\(.namespace)/\(.name)"'; } 2>/dev/null | sort -u | head -120)
  else
    REFS=$( { oc get rolebindings -A -o custom-columns=K:.subjects[*].kind,NS:.subjects[*].namespace,SN:.subjects[*].name --no-headers 2>/dev/null; \
              oc get clusterrolebindings -o custom-columns=K:.subjects[*].kind,NS:.subjects[*].namespace,SN:.subjects[*].name --no-headers 2>/dev/null; } 2>/dev/null \
              | awk '$1 ~ /ServiceAccount/{n=split($2,a,",");split($3,b,",");for(i=1;i<=n;i++) print a[i]"/"b[i]}' | sort -u | head -120)
  fi
  MISS=0
  if [ -n "$REFS" ]; then
    for r in $REFS; do
      rns=${r%%/*}; rsa=${r#*/}
      [ -z "$rns" ] || [ -z "$rsa" ] && continue
      if ! oc get sa -n "$rns" "$rsa" >/dev/null 2>&1; then
        MISS=$((MISS+1))
        [ "$MISS" -le 15 ] && high "dangling grant: binding references MISSING SA '$rsa' in '$rns' — create it (and the project) to inherit the grant"
      fi
    done
    say "checked $(printf '%s\n' "$REFS" | wc -l | tr -d ' ') referenced SAs: $MISS missing"
    [ "$MISS" -eq 0 ] && say "no dangling SA references (clean)"
  else
    note "bindings not listable cluster-wide: needs cluster-reader/admin"
  fi
else
  hdr "11. DANGLING SA REFERENCES"
  say "skipped (pass --admin; needs cluster-wide binding list rights)"
fi

# ------------------------------------------------- 11b. network segmentation
hdr "11b. NETWORK SEGMENTATION (NetworkPolicy coverage)"
say "pods should not have uniform reachability — this checks where isolation is absent:"
NPNS=$(oc get networkpolicies -A --no-headers -o custom-columns=NS:.metadata.namespace 2>/dev/null | sort -u)
if [ -z "$NPNS" ]; then
  high "NO NetworkPolicies visible cluster-wide: default allow-all — any pod can reach any pod (no segmentation), or you lack list rights"
else
  say "namespaces that HAVE at least one NetworkPolicy:"
  printf '%s\n' "$NPNS" | sed 's/^/  /' | head -30
  # user/application namespaces (skip platform ns) that carry NO policy = allow-all
  NOPOL=""
  for n in $(oc get namespaces -o name 2>/dev/null | sed 's|namespace/||'); do
    case "$n" in kube-*|openshift-*|default) continue;; esac
    printf '%s\n' "$NPNS" | grep -qx "$n" || NOPOL="$NOPOL $n"
  done
  [ -n "$NOPOL" ] && med "application namespaces with NO NetworkPolicy (default allow-all inside them):$NOPOL"
fi
say "NetworkPolicies in target namespace '$NS':"
NPL=$(oc get networkpolicies -n "$NS" --no-headers 2>/dev/null)
if [ -n "$NPL" ]; then
  printf '%s\n' "$NPL" | sed 's/^/  /'
  if [ "$HAVE_JQ" -eq 1 ]; then
    DD=$(oc get networkpolicies -n "$NS" -o json 2>/dev/null | jq -r '.items[] | select(((.spec.podSelector // {}) | length)==0 and ((.spec.policyTypes // []) | index("Ingress")) and ((.spec.ingress // []) | length)==0) | .metadata.name' 2>/dev/null)
    if [ -n "$DD" ]; then say "default-deny ingress policy present: $DD (good baseline — traffic denied unless explicitly allowed)"; else med "no default-deny ingress policy in '$NS': pods are reachable unless a specific policy restricts each one"; fi
  else
    note "jq missing: inspect for a default-deny (empty podSelector, Ingress type, no ingress rules) manually: oc get networkpolicy -n $NS -o yaml"
  fi
else
  high "target namespace '$NS' has NO NetworkPolicy: every pod in it is reachable from anywhere the fabric allows (default allow-all)"
fi

# ------------------------------------------------- 12. verdict
hdr "12. VERDICT"
say "findings: CRIT=$C HIGH=$H MED=$M"
if [ "$C" -gt 0 ]; then
  say "VERDICT: cluster-side escalation paths EXIST for this identity/cluster — address [CRIT] lines first."
elif [ "$H" -gt 0 ]; then
  say "VERDICT: no direct takeover, but concrete escalation preconditions — work the [HIGH] lines."
else
  say "VERDICT: no cluster-side escalation path found from this identity. Remaining risk: node-level (Script A + oc debug node), 0-days, and config drift."
fi
say "remediation refs to cite: kube-bench, Compliance Operator, RHACS/roxctl, Falco, k8s RBAC good practices"
say "read-only audit: no resources created/modified; can-i/SARs appear in audit logs only"
exit 0

#!/bin/sh
# =============================================================================
# audit-runall.sh v1.1 — run the in-container audit ONCE PER SECURITY POSTURE,
# not once per pod.
# v1.1: audits EVERY container in a representative (a sidecar can differ from the
#   app container), and detects distroless/scratch containers (no /bin/sh) — those
#   are reported with the kubectl-debug ephemeral-container fallback instead of
#   being silently skipped. SA token is fetched once per pod.
#
# PAIRING: workstation fingerprint -> representative pods -> push
# container-escape-audit.sh v1.3 into each representative via `oc exec` stdin
# (no oc cp / tar needed), run it, pull the report + SA token back, clean up.
#
# WHY: pods with the same (SA, SCC, host* flags, privileged, caps, runAsUser,
# hostPath, image) fingerprint produce the same in-container findings. A
# 40-pod namespace typically collapses to 2-5 postures.
#
# WHAT IT DOES PER REPRESENTATIVE
#   1. streams the audit script to /tmp/.cea-audit.sh on the pod
#   2. runs it (read-only; NET_PROBE pass-through) -> report-<pod>.txt
#   3. fetches the SA token -> token-<pod>.token (chmod 600) for Script B
#   4. removes /tmp/.cea-audit.sh from the pod
#
# SAFETY / SCOPE
#   - read-only inside the pod; pushes/runs/cleanup land in audit logs
#     (oc exec) — authorized testing only, platform team informed
#   - token-*.token files are LIVE credentials — keep the outdir private and
#     delete after the cluster-side pass
#   - residuals the fingerprint cannot capture: per-pod env vars, PVC contents,
#     pod-level runAsUser overrides — spot-check outliers
#
# USAGE
#   ./audit-runall.sh -n <namespace>                  # full run
#   ./audit-runall.sh -n <namespace> --dry-run        # plan only, no exec
#   ./audit-runall.sh -n <namespace> -o /tmp/reports  # custom outdir
#   ./audit-runall.sh -n <namespace> --no-tokens      # skip token fetch
#
# ENV: AUDIT_SCRIPT  (default: container-escape-audit.sh next to this file)
#      NET_PROBE=0   (disable kubelet/metadata probes inside pods)
#      AUDIT_NO_JQ=1 (force jsonpath/awk fingerprint fallback)
#      MAX_PODS=12   (posture cap; higher = suspicious, raise deliberately)
# =============================================================================

hdr()  { printf '\n=== %s ===\n' "$*"; }
say()  { printf '  %s\n' "$*"; }
note() { printf '[NOTE] %s\n' "$*"; }
die()  { printf '[FAIL] %s\n' "$*"; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

# ---- args -------------------------------------------------------------------
NS=""; OUTDIR=""; DRYRUN=0; FETCHTOK=1
while [ $# -gt 0 ]; do
  case "$1" in
    -n) NS="$2"; shift 2 ;;
    -o) OUTDIR="$2"; shift 2 ;;
    --dry-run) DRYRUN=1; shift ;;
    --no-tokens) FETCHTOK=0; shift ;;
    -h|--help) sed -n '2,40p' "$0" 2>/dev/null | grep -E '^#|^$' | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1 (use -h for help)" ;;
  esac
done
[ -n "$NS" ] || die "target namespace required: -n <namespace>"
[ -n "$OUTDIR" ] || OUTDIR="./oc-audit-$NS"
NET_PROBE="${NET_PROBE:-1}"

# ---- preflight --------------------------------------------------------------
hdr "0. PREFLIGHT"
have oc || die "oc not found on this machine"
oc whoami >/dev/null 2>&1 || die "oc not logged in (run: oc login)"
say "identity: $(oc whoami 2>/dev/null)"
DIR=$(cd "$(dirname "$0")" 2>/dev/null && pwd)
AUDIT_SCRIPT="${AUDIT_SCRIPT:-$DIR/container-escape-audit.sh}"
[ -r "$AUDIT_SCRIPT" ] || die "in-container audit script not found: $AUDIT_SCRIPT (set AUDIT_SCRIPT=/path/to/container-escape-audit.sh)"
HAVE_JQ=1; [ "${AUDIT_NO_JQ:-0}" = "1" ] && HAVE_JQ=0
have jq || HAVE_JQ=0
[ "$HAVE_JQ" -eq 1 ] && say "jq: available" || say "jq: MISSING — jsonpath/awk fallback"
say "audit script: $AUDIT_SCRIPT"
say "NET_PROBE=$NET_PROBE (0 = skip kubelet/metadata probes inside pods)"

# ---- fingerprint (same logic as openshift-cluster-audit.sh section 5b) ------
hdr "1. FINGERPRINT — $NS"
if [ "$HAVE_JQ" -eq 1 ]; then
  FPR=$(oc get pods -n "$NS" -o json 2>/dev/null | jq -r '.items[] | [.metadata.name, (.spec.serviceAccountName // "default"), (.metadata.annotations["openshift.io/scc"] // "?"), ((.spec.hostPID // false)|tostring), ((.spec.hostNetwork // false)|tostring), ((.spec.hostIPC // false)|tostring), ([.spec.containers[]? | (.securityContext.privileged // false)] | any | tostring), ([.spec.containers[]?.securityContext.capabilities.add[]?] | unique | join(",")), ([.spec.containers[]?.securityContext.runAsUser // "-"] | unique | join(",")), ([.spec.volumes[]? | select(.hostPath)] | length | tostring), ([.spec.containers[]?.image] | unique | join(","))] | @tsv' 2>/dev/null | awk -F'\t' '{key=$2; for(i=3;i<=NF;i++) key=key"~"$i; if (!(key in seen)) rep[key]=$1; cnt[key]++} END {for (k in rep) printf "%s|%s|%d\n", rep[k], k, cnt[k]}')
else
  FPR=$(oc get pods -n "$NS" -o custom-columns=NN:.metadata.name,SA:.spec.serviceAccountName,SCC:.metadata.annotations.openshift\.io/scc,HPID:.spec.hostPID,HNET:.spec.hostNetwork,HIPC:.spec.hostIPC,PRV:.spec.containers[*].securityContext.privileged,CAP:.spec.containers[*].securityContext.capabilities.add,RU:.spec.containers[*].securityContext.runAsUser,HPP:.spec.volumes[*].hostPath.path,IMG:.spec.containers[*].image --no-headers 2>/dev/null | awk '{key=$2; for(i=3;i<=NF;i++) key=key"~"$i; if (!(key in seen)) rep[key]=$1; cnt[key]++} END {for (k in rep) printf "%s|%s|%d\n", rep[k], k, cnt[k]}')
fi
[ -z "$FPR" ] && die "no pods listable in '$NS' (RBAC or empty namespace)"

PLAN=0
while IFS='|' read -r rep key cnt; do
  PLAN=$((PLAN+1))
  SCCF=$(printf '%s' "$key" | cut -d'~' -f2)
  IMG=$(printf '%s' "$key" | cut -d'~' -f10)
  say "plan[$PLAN]: pod '$rep' stands in for $cnt pod(s)  (SCC=$SCCF image=$IMG)"
done <<EOF
$FPR
EOF
say "postures: $PLAN — one in-container run each (instead of one per pod)"
[ "$PLAN" -gt "${MAX_PODS:-12}" ] && die "$PLAN postures > MAX_PODS=${MAX_PODS:-12}: fingerprint unexpectedly granular — investigate, or raise MAX_PODS if intentional"
if [ "$DRYRUN" -eq 1 ]; then
  say "dry-run: plan only, nothing pushed or executed"
  say "full run: ./audit-runall.sh -n $NS -o $OUTDIR"
  exit 0
fi

mkdir -p "$OUTDIR" || die "cannot create outdir $OUTDIR"
cp "$AUDIT_SCRIPT" "$OUTDIR/$(basename "$AUDIT_SCRIPT")" 2>/dev/null \
  && say "script snapshot saved to $OUTDIR/ (provenance: what exactly was run)"

# ---- execute per representative --------------------------------------------
hdr "2. EXECUTION — $PLAN representative pod(s)"
OK=0; FAIL=0; SKIP=0; IDX=0
while IFS='|' read -r rep key cnt; do
  IDX=$((IDX+1))
  hdr "posture $IDX/$PLAN: pod $rep ($cnt pod(s) share this posture)"
  # Audit EVERY container: a sidecar can carry different caps/image than the app.
  CTRS=$(oc get pod "$rep" -n "$NS" -o jsonpath='{range .spec.containers[*]}{.name}{"\n"}{end}' 2>/dev/null)
  [ -z "$CTRS" ] && CTRS=$(oc get pod "$rep" -n "$NS" -o jsonpath='{.spec.containers[0].name}' 2>/dev/null)
  NC=$(printf '%s\n' "$CTRS" | grep -c .)
  [ "$NC" -gt 1 ] && say "pod has $NC containers — auditing each"
  TOKDONE=0
  for CTR in $CTRS; do
    [ -n "$CTR" ] || continue
    LBL="$rep"; [ "$NC" -gt 1 ] && LBL="$rep-$CTR"
    # distroless/scratch: no /bin/sh -> we cannot push or run a shell script.
    if ! oc exec -n "$NS" "$rep" -c "$CTR" -- sh -c 'exit 0' >/dev/null 2>&1; then
      note "container '$CTR' on $rep has no usable /bin/sh (distroless/scratch) — SKIPPED"
      say "  audit it with an ephemeral debug container that shares its namespaces:"
      say "    kubectl debug -n $NS $rep -it --image=busybox:latest --target=$CTR -- sh"
      say "    (then paste/transfer container-escape-audit.sh into the debug shell and run it)"
      SKIP=$((SKIP+1)); continue
    fi
    say "pushing script to /tmp/.cea-audit.sh (container $CTR) ..."
    if ! oc exec -i -n "$NS" "$rep" -c "$CTR" -- sh -c 'cat > /tmp/.cea-audit.sh' < "$AUDIT_SCRIPT" >/dev/null 2>&1; then
      note "push FAILED on $rep/$CTR (exec RBAC / runtime restrictions) — recorded, continuing"
      FAIL=$((FAIL+1)); continue
    fi
    RPT="$OUTDIR/report-$LBL.txt"
    say "running audit (read-only; this can take up to a minute — find / scan)..."
    if oc exec -n "$NS" "$rep" -c "$CTR" -- sh -c "NET_PROBE=$NET_PROBE sh /tmp/.cea-audit.sh" > "$RPT" 2>&1; then
      OK=$((OK+1))
    else
      note "script exited nonzero on $rep/$CTR — partial report kept"
      OK=$((OK+1))
    fi
    CR=$(grep -c '^\[CRIT\]' "$RPT" 2>/dev/null); HI=$(grep -c '^\[HIGH\]' "$RPT" 2>/dev/null); ME=$(grep -c '^\[MED \]' "$RPT" 2>/dev/null)
    say "report: $RPT  (CRIT=${CR:-0} HIGH=${HI:-0} MED=${ME:-0})"
    # token is identical across a pod's containers -> fetch once per pod.
    if [ "$FETCHTOK" -eq 1 ] && [ "$TOKDONE" -eq 0 ]; then
      TK="$OUTDIR/token-$rep.token"
      if oc exec -n "$NS" "$rep" -c "$CTR" -- cat /var/run/secrets/kubernetes.io/serviceaccount/token > "$TK" 2>/dev/null && [ -s "$TK" ]; then
        chmod 600 "$TK" 2>/dev/null
        say "SA token saved: $TK (mode 600 — LIVE credential, delete after the cluster pass)"
        TOKDONE=1
      else
        note "token not readable on $rep/$CTR"; rm -f "$TK"
      fi
    fi
    if oc exec -n "$NS" "$rep" -c "$CTR" -- rm -f /tmp/.cea-audit.sh >/dev/null 2>&1; then
      say "cleanup: /tmp/.cea-audit.sh removed from $rep/$CTR"
    else
      note "cleanup exec failed on $rep/$CTR — remove /tmp/.cea-audit.sh manually"
    fi
  done
done <<EOF
$FPR
EOF

# ---- summary + next steps ---------------------------------------------------
hdr "3. SUMMARY"
say "postures: $PLAN | container audits run: $OK | push/exec failures: $FAIL | distroless skipped: $SKIP"
say "reports + script snapshot in: $OUTDIR/"
say ""
say "next — cluster-side pass per identity (openshift-cluster-audit.sh v1.1):"
while IFS='|' read -r rep key cnt; do
  if [ "$FETCHTOK" -eq 1 ] && [ -s "$OUTDIR/token-$rep.token" ]; then
    say "  ./openshift-cluster-audit.sh -n $NS -p $rep -t $OUTDIR/token-$rep.token"
  else
    say "  ./openshift-cluster-audit.sh -n $NS -p $rep"
  fi
done <<EOF
$FPR
EOF
say ""
say "finish: verify findings match across pods sharing a posture; spot-check"
say "residuals (env vars, PVC contents) on any pod that looks atypical, then"
say "DELETE the token-*.token files."
exit 0

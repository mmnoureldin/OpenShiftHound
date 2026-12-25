# ===================== Invoke-ClusterAudit (PowerShell, oc-only) =====================
# PowerShell port of openshift-cluster-audit.sh — needs only `oc` (no bash/git/jq).
# Works two ways:
#   PASTE : cd into runtime\, edit the settings below, paste the whole block.
#   FILE  : powershell -ExecutionPolicy Bypass -File .\Invoke-ClusterAudit.ps1
# Paste-safe: no param() block, no $PSScriptRoot, no top-level else, all logic in
# functions. READ-ONLY: only `get` / `auth can-i` (SAR) calls — no mutation.
#
# Answers the cluster-side question: "what can this identity / pod token do?"
# Pair it with the in-pod driver (Invoke-PodEscapeAudit*.ps1) for the full picture.
# ====================================================================================

# ----------------------------- settings (edit these) -----------------------------
$Namespace = 'myproject'   # target namespace
$Pod       = ''            # optional: a pod name in $Namespace, for pod-context checks
$TokenFile = ''            # optional: path to a pod's SA token file (from the pod driver)
$Loud      = $false        # $true = wildcard-SA sweep (every check lands in the audit log)
$Admin     = $false        # $true = dangling SA-reference scan (needs cluster-wide binding read)
# ----------------------------------------------------------------------------------

$ErrorActionPreference = 'Continue'
$script:C = 0; $script:H = 0; $script:M = 0

function Hdr  { param($m) Write-Host "`n=== $m ===" -ForegroundColor Cyan }
function Say  { param($m) Write-Host "  $m" }
function Crit { param($m) Write-Host "[CRIT] $m" -ForegroundColor Red;     $script:C++ }
function High { param($m) Write-Host "[HIGH] $m" -ForegroundColor Magenta; $script:H++ }
function Med  { param($m) Write-Host "[MED ] $m" -ForegroundColor Yellow;  $script:M++ }
function Note { param($m) Write-Host "[NOTE] $m" -ForegroundColor DarkGray }

function Resolve-Oc {
  $c = Get-Command oc -ErrorAction SilentlyContinue
  if ($c) { return $c.Source }
  if (Test-Path .\oc.exe) { return (Resolve-Path .\oc.exe).Path }
  throw 'oc not found on PATH or in the current folder'
}

# JSON helper: run `oc get ... -o json` and return the parsed object ($null on failure)
function OcJson {
  param([string[]]$GetArgs)
  $raw = (& $script:oc @GetArgs -o json 2>$null | Out-String)
  if (-not $raw.Trim()) { return $null }
  try { return ($raw | ConvertFrom-Json) } catch { return $null }
}

# authorization check: oc auth can-i <spec...> [--token=..]; returns $true if 'yes'
function Allowed {
  param([string[]]$Spec, [string]$Tok = '')
  $full = @('auth','can-i') + $Spec
  if ($Tok) { $full += "--token=$Tok" }
  return ((& $script:oc @full 2>$null | Out-String).Trim() -eq 'yes')
}

# decode a JWT payload (base64url) to an object, for token identity (no secret printed)
function Decode-Jwt {
  param($tok)
  $parts = $tok.Split('.')
  if ($parts.Count -lt 2) { return $null }
  $p = $parts[1].Replace('-','+').Replace('_','/')
  switch ($p.Length % 4) { 2 { $p += '==' } 3 { $p += '=' } }
  try { return ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json) } catch { return $null }
}

function Run-ClusterAudit {
  $script:oc = Resolve-Oc

  Hdr '0. PREFLIGHT'
  $me = (& $script:oc whoami 2>$null)
  if (-not $me) { throw 'oc is not logged in. Run: oc login <server>' }
  $server = (& $script:oc whoami --show-server 2>$null)
  Say "identity: $me"
  Say "api server: $server"
  if (& $script:oc get namespace $Namespace 2>$null) { Say "target namespace '$Namespace': reachable" } else { Note "namespace '$Namespace' not listable by current identity (checks will degrade)" }

  # -------- 1. cluster recon --------
  Hdr '1. CLUSTER RECON'
  $cv = (& $script:oc get clusterversion -o 'jsonpath={.status.desired.version}' 2>$null)
  Say "cluster version: $(if ($cv) { $cv } else { '<unavailable>' })"
  $co = OcJson @('get','clusteroperators')
  if ($co) {
    $bad = @()
    foreach ($o in $co.items) {
      $av = ($o.status.conditions | Where-Object { $_.type -eq 'Available' }).status
      $dg = ($o.status.conditions | Where-Object { $_.type -eq 'Degraded' }).status
      if ($av -ne 'True' -or $dg -ne 'False') { $bad += ("{0} (Available={1} Degraded={2})" -f $o.metadata.name, $av, $dg) }
    }
    if ($bad.Count -gt 0) { $bad | ForEach-Object { Say $_ }; Med 'degraded/dead operators above: broken admission/authn/network widens every attack path' }
    else { Say 'cluster operators: all healthy' }
  }

  # -------- 2. unauthenticated OAuth metadata (served by the API at a well-known path) --------
  Hdr '2. OAUTH SERVER RECON'
  $ow = (& $script:oc get --raw /.well-known/oauth-authorization-server 2>$null | Out-String)
  if ($ow.Trim()) {
    $iss = ''
    try { $iss = ($ow | ConvertFrom-Json).issuer } catch { }
    if ($iss) { Say "OAuth metadata reachable (issuer: $iss)"; Say 'action: review token expiry + allowed grant flows on this issuer' }
    else { Say 'OAuth metadata endpoint returned no issuer' }
  } else { Say 'OAuth metadata not reachable from here' }

  # -------- 3. current identity permissions --------
  Hdr "3. CURRENT IDENTITY PERMISSIONS ($me)"
  Say 'what you can do (oc auth can-i --list):'
  (& $script:oc auth can-i --list 2>$null | Select-Object -First 40) | ForEach-Object { Say $_ }
  if (Allowed @('impersonate','users'))                                  { Crit 'you can IMPERSONATE USERS: act as any identity incl. cluster-admin' }
  if (Allowed @('impersonate','groups'))                                 { Crit 'you can IMPERSONATE GROUPS: join privileged groups (system:cluster-admins)' }
  if (Allowed @('create','clusterrolebindings'))                         { Crit 'you can create CLUSTERROLEBINDINGS: bind cluster-admin to yourself = takeover' }
  if (Allowed @('escalate','clusterroles'))                              { Crit 'you have ESCALATE on clusterroles: grant any permission cluster-wide' }
  if (Allowed @('approve','certificatesigningrequests.certificates.k8s.io')) { Crit 'you can APPROVE CSRs: approve a client cert for any identity = takeover' }
  if (Allowed @('sign','signers.certificates.k8s.io'))                   { Crit 'you can SIGN CSRs (signers): issue trusted client certs directly = forge identities' }
  if (Allowed @('get','oauthaccesstokens.oauth.openshift.io'))           { Crit 'you can READ oauthaccesstokens: steal live user session tokens' }
  if (Allowed @('list','securitycontextconstraints'))                    { Say 'you can list SCCs (enumeration)' }

  # -------- 4. SA token matrix (the pod's identity) --------
  Hdr '4. SA TOKEN ANALYSIS (the pod identity)'
  $tok = ''
  if ($TokenFile -and (Test-Path $TokenFile)) {
    $tok = (Get-Content -Raw $TokenFile).Trim()
    Say "token loaded from '$TokenFile' (value NOT printed)"
    $jwt = Decode-Jwt $tok
    if ($jwt) {
      $tns = $jwt.'kubernetes.io'.namespace; $tsa = $jwt.'kubernetes.io'.serviceaccount.name
      Say "token identity: sa=$tsa ns=$tns"
    }
  } else { Say 'no token file given ($TokenFile): token matrix skipped' }

  if ($tok) {
    $denied = 0
    # pscustomobjects (not nested arrays) so PowerShell doesn't flatten the Spec arrays
    $checks = @(
      [pscustomobject]@{ Sev='crit'; Msg='create pods (privileged-pod path; SCC decides reach)';      Spec=@('create','pods','-n',$Namespace) },
      [pscustomobject]@{ Sev='crit'; Msg='USE scc/privileged (host ns + hostPath pods)';               Spec=@('use','scc/privileged') },
      [pscustomobject]@{ Sev='crit'; Msg='USE scc/anyuid (run as uid 0)';                              Spec=@('use','scc/anyuid') },
      [pscustomobject]@{ Sev='crit'; Msg='USE scc/hostaccess (host PID/NET/IPC + hostPath)';           Spec=@('use','scc/hostaccess') },
      [pscustomobject]@{ Sev='crit'; Msg='create pods/exec (exec into pods in the ns)';                Spec=@('create','pods/exec','-n',$Namespace) },
      [pscustomobject]@{ Sev='crit'; Msg='create serviceaccounts/token (mint tokens for any SA)';      Spec=@('create','serviceaccounts/token','-n',$Namespace) },
      [pscustomobject]@{ Sev='crit'; Msg='create daemonsets (workload on every node)';                 Spec=@('create','daemonsets','-n',$Namespace) },
      [pscustomobject]@{ Sev='crit'; Msg='create rolebindings (grant roles to your SA)';               Spec=@('create','rolebindings','-n',$Namespace) },
      [pscustomobject]@{ Sev='crit'; Msg='create clusterrolebindings (self-bind cluster-admin)';       Spec=@('create','clusterrolebindings') },
      [pscustomobject]@{ Sev='crit'; Msg='escalate clusterroles (grant any permission)';               Spec=@('escalate','clusterroles') },
      [pscustomobject]@{ Sev='crit'; Msg='impersonate users (forge identities)';                       Spec=@('impersonate','users') },
      [pscustomobject]@{ Sev='crit'; Msg='create nodes/proxy (reach every node kubelet via API)';      Spec=@('create','nodes/proxy') },
      [pscustomobject]@{ Sev='crit'; Msg='create machineconfigs (node takeover via MCO)';              Spec=@('create','machineconfigs') },
      [pscustomobject]@{ Sev='crit'; Msg='approve certificatesigningrequests (forge any identity)';    Spec=@('approve','certificatesigningrequests.certificates.k8s.io') },
      [pscustomobject]@{ Sev='crit'; Msg='sign signers (issue trusted client certs)';                  Spec=@('sign','signers.certificates.k8s.io') },
      [pscustomobject]@{ Sev='crit'; Msg='get oauthaccesstokens (steal live sessions)';                Spec=@('get','oauthaccesstokens.oauth.openshift.io') },
      [pscustomobject]@{ Sev='high'; Msg='get secrets (co-tenant creds incl. SA tokens)';              Spec=@('get','secrets','-n',$Namespace) },
      [pscustomobject]@{ Sev='high'; Msg='impersonate groups (join privileged groups)';                Spec=@('impersonate','groups') },
      [pscustomobject]@{ Sev='high'; Msg='get nodes (node enumeration)';                               Spec=@('get','nodes') },
      [pscustomobject]@{ Sev='high'; Msg='get machineconfigs (read node root config: keys, hashes)';   Spec=@('get','machineconfigs') },
      [pscustomobject]@{ Sev='high'; Msg='create buildconfigs (build pods run under permissive SCC)';  Spec=@('create','buildconfigs','-n',$Namespace) }
    )
    Say 'token permission matrix (allowed = active escalation path for THIS pod):'
    foreach ($chk in $checks) {
      if (Allowed $chk.Spec $tok) { if ($chk.Sev -eq 'crit') { Crit $chk.Msg } else { High $chk.Msg } } else { $denied++ }
    }
    Say "token matrix: $denied of the tested permissions DENIED"
  }

  # -------- 5. target pod context --------
  if ($Pod) {
    Hdr "5. TARGET POD CONTEXT ($Namespace/$Pod)"
    $pj = OcJson @('get','pod',$Pod,'-n',$Namespace)
    if ($pj) {
      $scc = $pj.metadata.annotations.'openshift.io/scc'
      Say "admitted SCC: $(if ($scc) { $scc } else { '<unavailable>' })"
      if ('privileged','anyuid','hostaccess','hostnetwork' -contains $scc) { Crit "pod runs under '$scc' SCC: host-class permissions already granted" }
      Say "service account: $($pj.spec.serviceAccountName)"
      Say "node: $($pj.spec.nodeName)"
      foreach ($f in 'hostPID','hostNetwork','hostIPC') { if ($pj.spec.$f) { High "pod uses $f=true: host $f visible to its processes" } }
      $priv = $false; foreach ($c in $pj.spec.containers) { if ($c.securityContext.privileged) { $priv = $true } }
      if ($priv) { Crit 'pod runs PRIVILEGED containers: escape is trivial (nsenter /proc/1, host devices)' }
      $hpp = @(); foreach ($v in $pj.spec.volumes) { if ($v.hostPath) { $hpp += $v.hostPath.path } }
      if ($hpp.Count -gt 0) { Say "hostPath volumes: $($hpp -join ', ')"; foreach ($h in $hpp) { if ('/','/var/run','/var/lib','/etc','/proc','/sys' -contains $h) { Crit "pod mounts SENSITIVE hostPath '$h' -> node filesystem access" } } }
    } else { Note "pod '$Pod' not readable by current identity" }
  }

  # -------- 6. SCC surface --------
  Hdr '6. SCC SURFACE'
  Say 'who-can use key SCCs / escalation verbs (needs SAR rights):'
  foreach ($vr in @('use scc/privileged','use scc/anyuid','create pods','impersonate users')) {
    $wc = (& $script:oc adm policy who-can ($vr -split ' ') 2>$null | Where-Object { $_ -and $_ -notmatch '^(Namespace:|Verb:|Resource:|API|resourcegroup)' } | Select-Object -First 15)
    if ($wc) { Say "who-can $vr:"; $wc | ForEach-Object { Say "  $_" } }
  }
  $nsj = OcJson @('get','namespaces')
  if ($nsj) {
    Say 'SCC-exempt namespaces (run-level / podSecurityLabelSync=false — SCC admission skipped):'
    $exempt = @(); $psa = @()
    foreach ($n in $nsj.items) {
      $lb = $n.metadata.labels
      if ($lb.'openshift.io/run-level' -or $lb.'security.openshift.io/scc.podSecurityLabelSync' -eq 'false') { $exempt += $n.metadata.name }
      $enf = $lb.'pod-security.kubernetes.io/enforce'
      if ($enf) { $psa += ("{0}={1}" -f $n.metadata.name, $enf) }
    }
    if ($exempt.Count -gt 0) { $exempt | ForEach-Object { Say "  exempt: $_" }; High 'SCC-exempt namespaces above: pods created there evade restricted-v2 admission' } else { Say '  none found' }
    Say 'Pod Security Admission enforce labels:'
    if ($psa.Count -gt 0) { $psa | ForEach-Object { Say "  psa: $_" }; if ($psa -match '=privileged') { High 'namespace(s) with PSA enforce=privileged: pods there bypass baseline/restricted PSA' } } else { Say '  none (cluster default applies)' }
  }

  # -------- 7. cluster-admin service accounts + 7b broad bindings --------
  Hdr '7. CLUSTER-ADMIN SERVICE ACCOUNTS'
  $crb = OcJson @('get','clusterrolebindings')
  if ($crb) {
    $casas = @(); $broad = @()
    $broadGroups = 'system:authenticated','system:authenticated:oauth','system:unauthenticated','system:serviceaccounts'
    foreach ($b in $crb.items) {
      $role = $b.roleRef.name
      foreach ($s in $b.subjects) {
        if ($s.kind -eq 'ServiceAccount' -and $role -eq 'cluster-admin') { $casas += ("{0}/{1} <- {2}" -f $s.namespace, $s.name, $b.metadata.name) }
        if ($broadGroups -contains $s.name) { $broad += ("{0} <- {1} (subject {2})" -f $role, $b.metadata.name, $s.name) }
      }
    }
    if ($casas.Count -gt 0) { $casas | ForEach-Object { Say $_ }; High 'SA(s) hold cluster-admin directly: compromising their pod = full cluster compromise' } else { Say '  none found' }
    Hdr '7b. BROAD & IMPLICIT-GROUP BINDINGS'
    if ($broad.Count -gt 0) {
      ($broad | Sort-Object -Unique) | ForEach-Object { Say $_ }
      if ($broad -match 'self-provisioner') { Med 'self-provisioner bound to authenticated users (default): any logged-in user can create projects' }
      if ($broad -match 'cluster-admin|cluster-reader|(^|\s)admin\s|(^|\s)edit\s') { Crit 'powerful role bound to a broad group: every matching identity inherits it' }
    } else { Say '  none found' }
  }

  # -------- 8. build / tekton --------
  Hdr '8. BUILD / PIPELINE ABUSE SURFACE'
  if (Allowed @('create','buildconfigs','-n',$Namespace)) { Crit 'you can create BuildConfigs: builds run under permissive builder/pipelines SCC = indirect privileged pod' }
  $tc = OcJson @('get','tektonconfig','config')
  if ($tc) {
    $max = $tc.spec.platforms.openshift.scc.maxAllowed
    Say "TektonConfig SCC maxAllowed: $(if ($max) { $max } else { '<unset>' })"
    if (-not $max -or ('privileged','anyuid','hostaccess','hostnetwork' -contains $max)) { High 'TektonConfig maxAllowed unset/host-class: operator.tekton.dev/scc annotation can lift Tekton pods to privileged' }
  }

  # -------- 9. routes + 9b services/webhooks --------
  Hdr '9. ROUTES & SERVICE EXPOSURE'
  $rt = OcJson @('get','routes','-A')
  if ($rt) {
    $notls = @(); foreach ($r in $rt.items) { if (-not $r.spec.tls) { $notls += ("{0}/{1} -> {2}" -f $r.metadata.namespace, $r.metadata.name, $r.spec.host) } }
    if ($notls.Count -gt 0) { ($notls | Select-Object -First 15) | ForEach-Object { Say "no-tls: $_" }; Med 'no-TLS routes above: token/session sniffing surface' } else { Say '  all routes have TLS' }
  }
  $svc = OcJson @('get','svc','-A')
  if ($svc) {
    $exp = @(); foreach ($s in $svc.items) { if ('NodePort','LoadBalancer' -contains $s.spec.type) { $exp += ("{0}/{1} ({2})" -f $s.metadata.namespace, $s.metadata.name, $s.spec.type) } }
    if ($exp.Count -gt 0) { ($exp | Select-Object -First 20) | ForEach-Object { Say "exposed: $_" }; Med 'NodePort/LoadBalancer services above: reachable off-cluster — confirm they front authenticated endpoints' } else { Say '  no NodePort/LoadBalancer services' }
  }
  $fow = @()
  foreach ($k in 'validatingwebhookconfigurations','mutatingwebhookconfigurations') {
    $w = OcJson @('get',$k)
    if ($w) { foreach ($item in $w.items) { foreach ($h in $item.webhooks) { $fp = $h.failurePolicy; if (-not $fp) { $fp = 'Fail' }; if ($fp -eq 'Ignore') { $fow += ("{0} / {1}" -f $item.metadata.name, $h.name) } } } }
  }
  if ($fow.Count -gt 0) { $fow | ForEach-Object { Say "fail-open: $_" }; Med 'admission webhooks with failurePolicy=Ignore: if the webhook is down its policy is silently skipped' } else { Say '  no fail-open admission webhooks' }

  # -------- 11b. network segmentation (NetworkPolicy coverage) --------
  Hdr '11b. NETWORK SEGMENTATION (NetworkPolicy coverage)'
  $np = OcJson @('get','networkpolicies','-A')
  if (-not $np -or $np.items.Count -eq 0) { High 'NO NetworkPolicies visible cluster-wide: default allow-all (no segmentation), or you lack list rights' }
  else {
    $withPol = ($np.items | ForEach-Object { $_.metadata.namespace } | Sort-Object -Unique)
    $nopol = @()
    if ($nsj) { foreach ($n in $nsj.items.metadata.name) { if ($n -notmatch '^(kube-|openshift-|default$)' -and $withPol -notcontains $n) { $nopol += $n } } }
    if ($nopol.Count -gt 0) { Med ("application namespaces with NO NetworkPolicy (default allow-all): " + ($nopol -join ' ')) }
    $tnp = @($np.items | Where-Object { $_.metadata.namespace -eq $Namespace })
    if ($tnp.Count -eq 0) { High "target namespace '$Namespace' has NO NetworkPolicy: every pod in it is reachable (default allow-all)" }
    else {
      Say "NetworkPolicies in '$Namespace': $(( $tnp | ForEach-Object { $_.metadata.name } ) -join ', ')"
      $dd = $tnp | Where-Object { (-not $_.spec.podSelector.PSObject.Properties.Name -or ($_.spec.podSelector.PSObject.Properties.Name.Count -eq 0)) -and ($_.spec.policyTypes -contains 'Ingress') -and (-not $_.spec.ingress) }
      if ($dd) { Say "default-deny ingress policy present: $(( $dd | ForEach-Object { $_.metadata.name }) -join ', ') (good baseline)" } else { Med "no default-deny ingress policy in '$Namespace': pods reachable unless a specific policy restricts each" }
    }
  }

  # -------- 10. wildcard SA sweep (loud) --------
  Hdr '10. WILDCARD SA SWEEP'
  if ($Loud) {
    Say 'sweeping service accounts for wildcard RBAC (loud — lands in the audit log)...'
    $nsnames = (& $script:oc get namespaces -o 'jsonpath={.items[*].metadata.name}' 2>$null) -split '\s+'
    foreach ($n in $nsnames) {
      if (-not $n) { continue }
      $sas = (& $script:oc get sa -n $n -o 'jsonpath={.items[*].metadata.name}' 2>$null) -split '\s+'
      foreach ($sa in $sas) {
        if (-not $sa) { continue }
        if (Allowed @('*','*','--as',"system:serviceaccount:$n`:$sa")) { Crit "WILDCARD identity: system:serviceaccount:$n`:$sa can do EVERYTHING — target its pod/tokens" }
      }
    }
  } else { Say 'skipped (set $Loud = $true to run — it is the loudest check)' }

  # -------- 11. dangling SA references (admin) --------
  Hdr '11. DANGLING SA REFERENCES'
  if ($Admin) {
    $miss = 0
    if ($crb) {
      $refs = @()
      foreach ($b in $crb.items) { foreach ($s in $b.subjects) { if ($s.kind -eq 'ServiceAccount' -and $s.namespace -and $s.name) { $refs += ("{0}/{1}" -f $s.namespace, $s.name) } } }
      foreach ($r in ($refs | Sort-Object -Unique | Select-Object -First 120)) {
        $ns2,$sa2 = $r -split '/',2
        if (-not (& $script:oc get sa -n $ns2 $sa2 2>$null)) { $miss++; if ($miss -le 15) { High "dangling grant: binding references MISSING SA '$sa2' in '$ns2' — create it to inherit the grant" } }
      }
      Say "checked clusterrolebinding SA subjects: $miss missing"
    }
  } else { Say 'skipped (set $Admin = $true; needs cluster-wide binding read)' }

  # -------- 12. verdict --------
  Hdr '12. VERDICT'
  Say "findings: CRIT=$($script:C) HIGH=$($script:H) MED=$($script:M)"
  if ($script:C -gt 0) { Say 'VERDICT: cluster-side escalation paths EXIST for this identity/cluster — address [CRIT] first.' }
  elseif ($script:H -gt 0) { Say 'VERDICT: no direct takeover, but concrete escalation preconditions — work the [HIGH] lines.' }
  else { Say 'VERDICT: no cluster-side escalation path found from this identity. Remaining risk: node-level, 0-days, config drift.' }
  Say 'read-only audit: no resources created/modified; can-i/SARs appear in audit logs only'
}

Run-ClusterAudit

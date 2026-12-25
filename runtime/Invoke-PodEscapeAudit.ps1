<#
.SYNOPSIS
  Fan out runtime/container-escape-audit.sh across OpenShift pods from Windows
  PowerShell (5.1+). The PowerShell equivalent of audit-runall.sh for operators
  whose workstation is Windows and has no bash/WSL.

.DESCRIPTION
  For each target pod it: (1) streams the audit script in over `oc exec` stdin,
  (2) runs it read-only inside the pod, (3) saves report-<pod>.txt, (4) optionally
  fetches the pod's SA token for the cluster-side pass, (5) removes the pushed
  script. Nothing is created or modified in the cluster except the temp script in
  /tmp (which is removed) — every check the audit performs is read-only.

  WHY A DEDICATED SCRIPT AND NOT A ONE-LINER: PowerShell 5.1 has three traps that
  silently corrupt a shell script on its way into a pod, all handled here —
    * it has no `<` input redirection, so we use Start-Process -RedirectStandardInput;
    * Get-Content|native-pipe reencodes and can add a UTF-8 BOM (a leading BOM makes
      the pod's /bin/sh choke on line 1), so we write a BOM-free temp copy ourselves;
    * it rewrites LF to CRLF, and a stray CR turns every line into "command^M not
      found" under dash/busybox, so we normalise to LF before pushing.

.PARAMETER Namespace
  Target namespace. Required unless -AllNamespaces.

.PARAMETER AllNamespaces
  Sweep every namespace you can list pods in (loud; informs the platform team first).

.PARAMETER ByPosture
  Run ONCE per distinct security posture (SA, SCC, host* flags, privileged, caps,
  runAsUser, hostPath count, image) instead of once per pod — the same collapse
  audit-runall.sh does. A 40-pod namespace usually falls to 2-5 runs. Pods that
  share a posture produce identical in-container findings, so this is lossless for
  escape analysis (per-pod env vars / PVC contents are the only residual — spot-check).

.PARAMETER FetchTokens
  Also save each representative's SA token to token-<pod>.token for the cluster-side
  pass (openshift-cluster-audit.sh -t). OFF by default: these are LIVE credentials.
  Keep the out-dir private and delete the token files after the cluster pass.

.PARAMETER NetProbe
  Passed through as NET_PROBE. 1 (default) lets the in-pod audit probe kubelet
  :10250/:10255 and cloud metadata with read-only GETs; 0 disables those probes.

.PARAMETER OutDir
  Where reports/tokens land. Default: .\oc-audit-<namespace>.

.PARAMETER DryRun
  Print the plan (which pods / postures would run) and exit without touching a pod.

.EXAMPLE
  .\Invoke-PodEscapeAudit.ps1 -Namespace myproject
  Run the audit in every running pod of myproject; reports in .\oc-audit-myproject\.

.EXAMPLE
  .\Invoke-PodEscapeAudit.ps1 -Namespace myproject -ByPosture -FetchTokens
  One run per posture, and grab the SA token of each representative for Script B.

.EXAMPLE
  .\Invoke-PodEscapeAudit.ps1 -AllNamespaces -ByPosture -NetProbe 0 -DryRun
  Plan a cluster-wide, probe-free, posture-deduped sweep without executing.

.NOTES
  AUTHORIZED ASSESSMENT ONLY. `oc exec` push/run/cleanup land in the cluster audit
  log. Requires `oc` logged in (oc login) and on PATH (or oc.exe next to this script).
#>
[CmdletBinding()]
param(
  [string]$Namespace,
  [switch]$AllNamespaces,
  [switch]$ByPosture,
  [switch]$FetchTokens,
  [int]$NetProbe = 1,
  [string]$AuditScript,
  [string]$OutDir,
  [switch]$DryRun
)

# Keep going on non-terminating errors (a 403 on one pod must not abort the sweep).
$ErrorActionPreference = 'Continue'

if (-not $AllNamespaces -and [string]::IsNullOrWhiteSpace($Namespace)) {
  throw "Specify -Namespace <ns>, or -AllNamespaces to sweep the whole cluster."
}

function Resolve-Oc {
  # Prefer oc on PATH; fall back to oc.exe sitting next to this script.
  $cmd = Get-Command oc -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  if ($PSScriptRoot) {
    $local = Join-Path $PSScriptRoot 'oc.exe'
    if (Test-Path $local) { return $local }
  }
  throw "oc not found on PATH or next to this script. Add it to PATH or drop oc.exe here."
}

function Get-PostureKey {
  # Build the same posture fingerprint audit-runall.sh uses, from a pod JSON object.
  param($pod)
  $sp = $pod.spec
  $sa = $sp.serviceAccountName; if (-not $sa) { $sa = 'default' }
  $scc = $null
  if ($pod.metadata.annotations) { $scc = $pod.metadata.annotations.'openshift.io/scc' }
  if (-not $scc) { $scc = '?' }
  $priv = $false; $caps = @(); $runas = @(); $imgs = @()
  foreach ($c in $sp.containers) {
    if ($c.securityContext -and $c.securityContext.privileged) { $priv = $true }
    if ($c.securityContext -and $c.securityContext.capabilities -and $c.securityContext.capabilities.add) {
      $caps += $c.securityContext.capabilities.add
    }
    if ($c.securityContext -and ($null -ne $c.securityContext.runAsUser)) {
      $runas += "$($c.securityContext.runAsUser)"
    }
    $imgs += $c.image
  }
  $hpp = 0
  foreach ($v in $sp.volumes) { if ($v.hostPath) { $hpp++ } }
  $capStr = (($caps | Sort-Object -Unique) -join ',')
  $ruStr  = (($runas | Sort-Object -Unique) -join ',')
  $imgStr = (($imgs | Sort-Object -Unique) -join ',')
  return ("{0}~{1}~{2}~{3}~{4}~{5}~{6}~{7}~{8}~{9}" -f `
    $sa, $scc, [bool]$sp.hostPID, [bool]$sp.hostNetwork, [bool]$sp.hostIPC, `
    $priv, $capStr, $ruStr, $hpp, $imgStr)
}

$oc = Resolve-Oc

# ---- preflight --------------------------------------------------------------
Write-Host "=== 0. PREFLIGHT ===" -ForegroundColor Cyan
$me = (& $oc whoami 2>$null)
if (-not $me) { throw "oc is not logged in. Run: oc login <server>" }
Write-Host "  identity: $me"
Write-Host "  oc: $oc"

if (-not $AuditScript) {
  if ($PSScriptRoot) { $AuditScript = Join-Path $PSScriptRoot 'container-escape-audit.sh' }
  else { $AuditScript = '.\container-escape-audit.sh' }
}
if (-not (Test-Path $AuditScript)) {
  throw "in-container audit script not found: $AuditScript (set -AuditScript <path>)"
}
Write-Host "  audit script: $AuditScript"
Write-Host "  NET_PROBE=$NetProbe (0 = skip kubelet/metadata probes inside pods)"

if (-not $OutDir) {
  $tag = if ($AllNamespaces) { 'all' } else { $Namespace }
  $OutDir = ".\oc-audit-$tag"
}

# ---- normalise the audit script to a BOM-free, LF-only temp copy (once) -----
# Read raw, strip CRLF/CR -> LF, write with a UTF8Encoding that emits NO BOM.
$raw = Get-Content -Raw -LiteralPath $AuditScript
$lf  = $raw -replace "`r`n", "`n" -replace "`r", "`n"
$tmpScript = Join-Path $env:TEMP ("cea-audit-{0}.sh" -f ([guid]::NewGuid().ToString('N')))
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($tmpScript, $lf, $utf8NoBom)

# ---- discover target pods ---------------------------------------------------
Write-Host "`n=== 1. DISCOVER PODS ===" -ForegroundColor Cyan
$nsArgs = if ($AllNamespaces) { @('--all-namespaces') } else { @('-n', $Namespace) }
$podsRaw = & $oc get pods @nsArgs -o json 2>$null | Out-String
if (-not $podsRaw.Trim()) { throw "no pods listable (RBAC, wrong namespace, or empty)." }
$pods = ($podsRaw | ConvertFrom-Json).items | Where-Object { $_.status.phase -eq 'Running' }
if (-not $pods) { throw "no Running pods found for the given scope." }

# Each target: a small object carrying ns + name + (optional) share count.
$targets = @()
if ($ByPosture) {
  $seen = @{}
  foreach ($p in $pods) {
    $k = Get-PostureKey $p
    if ($seen.ContainsKey($k)) { $seen[$k].Count++ ; continue }
    $seen[$k] = [pscustomobject]@{
      Namespace = $p.metadata.namespace
      Name      = $p.metadata.name
      Key       = $k
      Count     = 1
    }
  }
  $targets = $seen.Values
  Write-Host ("  {0} running pod(s) -> {1} distinct posture(s): {1} run(s) cover the scope" -f $pods.Count, $targets.Count)
  foreach ($t in $targets) {
    $scc = ($t.Key -split '~')[1]
    Write-Host ("    [{0} pod(s)] representative {1}/{2}  (SCC={3})" -f $t.Count, $t.Namespace, $t.Name, $scc)
  }
} else {
  foreach ($p in $pods) {
    $targets += [pscustomobject]@{
      Namespace = $p.metadata.namespace
      Name      = $p.metadata.name
      Key       = $null
      Count     = 1
    }
  }
  Write-Host ("  {0} running pod(s) — one audit run each" -f $targets.Count)
}

if ($DryRun) {
  Write-Host "`n[dry-run] plan only; nothing pushed or executed." -ForegroundColor Yellow
  Remove-Item -LiteralPath $tmpScript -ErrorAction SilentlyContinue
  return
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Copy-Item -LiteralPath $AuditScript -Destination (Join-Path $OutDir (Split-Path $AuditScript -Leaf)) -ErrorAction SilentlyContinue

# Push a local file into a pod over `oc exec` stdin by writing RAW BYTES to the
# process's stdin stream. This is reliable on Windows PowerShell 5.1, unlike
# Start-Process -RedirectStandardInput (which can leave stdin empty, so the pushed
# file never gets created). Returns $true on exit 0.
function Push-PodFile {
  param($ocPath, [string]$ns, [string]$pod, [string[]]$cArgs, [string]$localFile, [string]$remote)
  # Method 1: oc cp — reliable, no stdin streaming (needs tar in the image).
  # On Windows oc cp mis-reads a drive-letter colon (C:\..) in the LOCAL path as a
  # pod:path separator, so copy to a colon-free RELATIVE name in the CWD and cp that.
  $rel = 'osh-push-tmp.sh'
  Copy-Item -LiteralPath $localFile -Destination $rel -Force -ErrorAction SilentlyContinue
  & $ocPath cp $rel "$ns/${pod}:$remote" @cArgs 2>$null
  $cpok = ($LASTEXITCODE -eq 0)
  Remove-Item -LiteralPath $rel -ErrorAction SilentlyContinue
  if ($cpok) { return $true }
  # Method 2 (fallback): stream raw bytes over `oc exec` stdin — needs only sh+cat,
  # covers images that ship no tar.
  $cPart = ''
  if ($cArgs.Count -gt 0) { $cPart = ($cArgs -join ' ') }
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = $ocPath
  $psi.Arguments = "exec -i -n $ns $pod $cPart -- sh -c ""cat > $remote"""
  $psi.RedirectStandardInput = $true
  $psi.UseShellExecute = $false
  $psi.CreateNoWindow = $true
  try {
    $proc = [System.Diagnostics.Process]::Start($psi)
    $bytes = [System.IO.File]::ReadAllBytes($localFile)
    $proc.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
    $proc.StandardInput.Close()
    $proc.WaitForExit()
    return ($proc.ExitCode -eq 0)
  } catch { return $false }
}

# ---- execute per target -----------------------------------------------------
Write-Host "`n=== 2. EXECUTION ($($targets.Count) pod(s)) ===" -ForegroundColor Cyan
$ok = 0; $fail = 0; $skip = 0; $idx = 0
foreach ($t in $targets) {
  $idx++
  $ns = $t.Namespace; $pod = $t.Name
  Write-Host ("`n--- [{0}/{1}] {2}/{3} ---" -f $idx, $targets.Count, $ns, $pod) -ForegroundColor Cyan

  # Audit EVERY container — a sidecar can carry different caps/image than the app.
  $ctrRaw = (& $oc get pod $pod -n $ns -o 'jsonpath={.spec.containers[*].name}' 2>$null)
  $ctrs = @()
  if ($ctrRaw) { $ctrs = @($ctrRaw.Trim() -split '\s+') }
  if ($ctrs.Count -eq 0) { $ctrs = @($null) }   # let oc pick the default container
  if ($ctrs.Count -gt 1) { Write-Host ("  pod has {0} containers — auditing each" -f $ctrs.Count) }

  $tokenDone = $false
  foreach ($ctr in $ctrs) {
    $cArgs = @(); $label = $pod
    if ($ctr) { $cArgs = @('-c', $ctr); if ($ctrs.Count -gt 1) { $label = "$pod-$ctr" } }

    # distroless / scratch: no /bin/sh -> cannot push or run a shell script.
    & $oc exec -n $ns $pod @cArgs -- sh -c 'exit 0' *> $null
    if ($LASTEXITCODE -ne 0) {
      Write-Host ("  [NOTE] container '{0}' has no usable /bin/sh (distroless/scratch) — SKIPPED" -f $ctr) -ForegroundColor Yellow
      Write-Host  "         audit it with an ephemeral debug container sharing its namespaces:"
      Write-Host ("         kubectl debug -n {0} {1} -it --image=busybox:latest --target={2} -- sh" -f $ns, $pod, $ctr)
      $skip++; continue
    }

    # (1) push the LF/no-BOM temp file into the pod via raw stdin bytes, then
    #     VERIFY it actually landed (catches a read-only /tmp or a blocked stdin).
    $pushed = Push-PodFile $oc $ns $pod $cArgs $tmpScript '/tmp/.cea-audit.sh'
    $landed = $false
    if ($pushed) { if ((& $oc exec -n $ns $pod @cArgs -- sh -c 'test -s /tmp/.cea-audit.sh && echo ok' 2>$null) -match 'ok') { $landed = $true } }
    if (-not $landed) {
      Write-Host "  [NOTE] script did not land in pod (exec RBAC, read-only /tmp, or no cat) - skipping" -ForegroundColor Yellow
      $fail++; continue
    }

    # (2) run read-only, capture stdout+stderr to the report.
    $rpt = Join-Path $OutDir ("report-{0}.txt" -f $label)
    & $oc exec -n $ns $pod @cArgs -- sh -c "NET_PROBE=$NetProbe sh /tmp/.cea-audit.sh" 2>&1 |
      Out-File -FilePath $rpt -Encoding utf8
    $ok++

    $crit = (Select-String -Path $rpt -Pattern '^\[CRIT\]' -ErrorAction SilentlyContinue).Count
    $high = (Select-String -Path $rpt -Pattern '^\[HIGH\]' -ErrorAction SilentlyContinue).Count
    $med  = (Select-String -Path $rpt -Pattern '^\[MED \]' -ErrorAction SilentlyContinue).Count
    $share = if ($t.Count -gt 1) { " (stands in for $($t.Count) pod(s))" } else { "" }
    Write-Host ("  {0}  CRIT={1} HIGH={2} MED={3}{4}" -f $rpt, $crit, $high, $med, $share)

    # (3) token — once per pod (identical across a pod's containers). LIVE credential.
    if ($FetchTokens -and -not $tokenDone) {
      $tk = Join-Path $OutDir ("token-{0}.token" -f $pod)
      & $oc exec -n $ns $pod @cArgs -- cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>$null |
        Out-File -FilePath $tk -Encoding ascii -NoNewline
      if ((Test-Path $tk) -and (Get-Item $tk).Length -gt 0) {
        Write-Host "  SA token saved: $tk  (LIVE credential — delete after the cluster pass)" -ForegroundColor Yellow
        $tokenDone = $true
      } else {
        Remove-Item -LiteralPath $tk -ErrorAction SilentlyContinue
      }
    }

    # (4) cleanup: remove the pushed script.
    & $oc exec -n $ns $pod @cArgs -- rm -f /tmp/.cea-audit.sh 2>$null
  }
}

# ---- summary ----------------------------------------------------------------
Write-Host "`n=== 3. SUMMARY ===" -ForegroundColor Cyan
Write-Host ("  targets: {0} | container audits run: {1} | push/exec failures: {2} | distroless skipped: {3}" -f $targets.Count, $ok, $fail, $skip)
Write-Host "  reports in: $OutDir"
Write-Host "  hot spots across all reports:"
Select-String -Path (Join-Path $OutDir 'report-*.txt') -Pattern '^\[(CRIT|HIGH)\]' -ErrorAction SilentlyContinue |
  ForEach-Object { "    $($_.Filename): $($_.Line)" } | Select-Object -First 40

if ($FetchTokens) {
  Write-Host "`n  cluster-side pass (needs bash/WSL/Git Bash for openshift-cluster-audit.sh):" -ForegroundColor Cyan
  foreach ($t in $targets) {
    $tk = Join-Path $OutDir ("token-{0}.token" -f $t.Name)
    if (Test-Path $tk) {
      Write-Host ("    ./openshift-cluster-audit.sh -n {0} -p {1} -t {2}" -f $t.Namespace, $t.Name, $tk)
    }
  }
  Write-Host "  then DELETE the token-*.token files." -ForegroundColor Yellow
}

# remove the local temp copy of the script
Remove-Item -LiteralPath $tmpScript -ErrorAction SilentlyContinue

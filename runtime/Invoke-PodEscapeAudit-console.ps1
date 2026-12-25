# ===================== Invoke-PodEscapeAudit (console-paste edition) =====================
# Paste this WHOLE block into a Windows PowerShell window (5.1+). It is paste-safe:
# no param() block, no $PSScriptRoot, no top-level else, no backtick continuations.
#
# BEFORE PASTING:
#   1. oc must be on PATH and logged in:  oc login https://api.YOUR-CLUSTER:6443
#   2. cd into the repo's runtime folder (so container-escape-audit.sh is here):
#        cd C:\path\to\OpenShiftHound\runtime
#   3. Edit the settings block below if you want (all audit options are ON by default).
#
# All options enabled: per-posture dedup, SA-token fetch, network probes, every container.
# ========================================================================================

# ----------------------------- settings (edit these) -----------------------------
$Namespace     = 'myproject'   # target namespace (ignored when $AllNamespaces = $true)
$AllNamespaces = $false        # $true = sweep EVERY namespace you can list (loud)
$ByPosture     = $true         # ON: one run per security posture instead of per pod
$FetchTokens   = $true         # ON: also save each pod's SA token (LIVE creds - delete after)
$NetProbe      = 1             # 1 = allow kubelet/metadata/endpoint probes, 0 = off
$OutDir        = ''            # '' = auto (.\oc-audit-<ns>)
# ----------------------------------------------------------------------------------

$ErrorActionPreference = 'Continue'

function Resolve-Oc {
  $c = Get-Command oc -ErrorAction SilentlyContinue
  if ($c) { return $c.Source }
  if (Test-Path .\oc.exe) { return (Resolve-Path .\oc.exe).Path }
  throw 'oc not found on PATH or in the current folder (cd into runtime\, or drop oc.exe here)'
}

function Get-PostureKey {
  param($pod)
  $sp = $pod.spec
  $sa = $sp.serviceAccountName; if (-not $sa) { $sa = 'default' }
  $scc = $null
  if ($pod.metadata.annotations) { $scc = $pod.metadata.annotations.'openshift.io/scc' }
  if (-not $scc) { $scc = '?' }
  $priv = $false; $caps = @(); $runas = @(); $imgs = @()
  foreach ($c in $sp.containers) {
    if ($c.securityContext -and $c.securityContext.privileged) { $priv = $true }
    if ($c.securityContext -and $c.securityContext.capabilities -and $c.securityContext.capabilities.add) { $caps += $c.securityContext.capabilities.add }
    if ($c.securityContext -and ($null -ne $c.securityContext.runAsUser)) { $runas += "$($c.securityContext.runAsUser)" }
    $imgs += $c.image
  }
  $hpp = 0
  foreach ($v in $sp.volumes) { if ($v.hostPath) { $hpp++ } }
  $capStr = (($caps | Sort-Object -Unique) -join ',')
  $ruStr  = (($runas | Sort-Object -Unique) -join ',')
  $imgStr = (($imgs | Sort-Object -Unique) -join ',')
  return ("{0}~{1}~{2}~{3}~{4}~{5}~{6}~{7}~{8}~{9}" -f $sa, $scc, [bool]$sp.hostPID, [bool]$sp.hostNetwork, [bool]$sp.hostIPC, $priv, $capStr, $ruStr, $hpp, $imgStr)
}

function Push-PodFile {
  param($ocPath, [string]$ns, [string]$pod, [string[]]$cArgs, [string]$localFile, [string]$remote)
  # Method 1: oc cp (reliable; needs tar). On Windows oc cp mis-reads the drive
  # colon (C:\..) as pod:path, so cp a colon-free RELATIVE copy from the CWD.
  $rel = 'osh-push-tmp.sh'
  Copy-Item -LiteralPath $localFile -Destination $rel -Force -ErrorAction SilentlyContinue
  & $ocPath cp $rel "$ns/${pod}:$remote" @cArgs 2>$null
  $cpok = ($LASTEXITCODE -eq 0)
  Remove-Item -LiteralPath $rel -ErrorAction SilentlyContinue
  if ($cpok) { return $true }
  # Method 2 (fallback): raw bytes over `oc exec` stdin — needs only sh+cat.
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

function Run-PodAudit {
  $oc = Resolve-Oc
  Write-Host "=== 0. PREFLIGHT ===" -ForegroundColor Cyan
  $me = (& $oc whoami 2>$null)
  if (-not $me) { throw 'oc is not logged in. Run: oc login <server>' }
  Write-Host "  identity: $me"
  Write-Host "  oc: $oc"

  $auditScript = Join-Path (Get-Location) 'container-escape-audit.sh'
  if (-not (Test-Path $auditScript)) { throw "container-escape-audit.sh not found in $(Get-Location). cd into the repo's runtime folder first." }
  Write-Host "  audit script: $auditScript"
  Write-Host "  NET_PROBE=$NetProbe  ByPosture=$ByPosture  FetchTokens=$FetchTokens  AllNamespaces=$AllNamespaces"

  $outDir = $OutDir
  if (-not $outDir) { $tag = $Namespace; if ($AllNamespaces) { $tag = 'all' }; $outDir = ".\oc-audit-$tag" }

  # normalise the audit script to a BOM-free, LF-only temp copy (CRLF/BOM break /bin/sh)
  $raw = Get-Content -Raw -LiteralPath $auditScript
  $lf  = $raw -replace "`r`n", "`n" -replace "`r", "`n"
  $tmpScript = Join-Path $env:TEMP ("cea-audit-{0}.sh" -f ([guid]::NewGuid().ToString('N')))
  [System.IO.File]::WriteAllText($tmpScript, $lf, (New-Object System.Text.UTF8Encoding($false)))

  Write-Host "`n=== 1. DISCOVER PODS ===" -ForegroundColor Cyan
  $nsArgs = @('-n', $Namespace); if ($AllNamespaces) { $nsArgs = @('--all-namespaces') }
  $podsRaw = & $oc get pods @nsArgs -o json 2>$null | Out-String
  if (-not $podsRaw.Trim()) { throw 'no pods listable (RBAC, wrong namespace, or empty).' }
  $pods = ($podsRaw | ConvertFrom-Json).items | Where-Object { $_.status.phase -eq 'Running' }
  if (-not $pods) { throw 'no Running pods found for the given scope.' }

  $targets = @()
  if ($ByPosture) {
    $seen = @{}
    foreach ($p in $pods) {
      $k = Get-PostureKey $p
      if ($seen.ContainsKey($k)) { $seen[$k].Count++; continue }
      $seen[$k] = [pscustomobject]@{ Namespace = $p.metadata.namespace; Name = $p.metadata.name; Key = $k; Count = 1 }
    }
    $targets = $seen.Values
    Write-Host ("  {0} running pod(s) -> {1} distinct posture(s)" -f $pods.Count, $targets.Count)
  } else {
    foreach ($p in $pods) { $targets += [pscustomobject]@{ Namespace = $p.metadata.namespace; Name = $p.metadata.name; Key = $null; Count = 1 } }
    Write-Host ("  {0} running pod(s) - one audit run each" -f $targets.Count)
  }

  New-Item -ItemType Directory -Force -Path $outDir | Out-Null

  Write-Host "`n=== 2. EXECUTION ($($targets.Count) target(s)) ===" -ForegroundColor Cyan
  $ok = 0; $fail = 0; $skip = 0; $idx = 0
  foreach ($t in $targets) {
    $idx++
    $ns = $t.Namespace; $pod = $t.Name
    Write-Host ("`n--- [{0}/{1}] {2}/{3} ---" -f $idx, $targets.Count, $ns, $pod) -ForegroundColor Cyan

    $ctrRaw = (& $oc get pod $pod -n $ns -o 'jsonpath={.spec.containers[*].name}' 2>$null)
    $ctrs = @()
    if ($ctrRaw) { $ctrs = @($ctrRaw.Trim() -split '\s+') }
    if ($ctrs.Count -eq 0) { $ctrs = @($null) }
    if ($ctrs.Count -gt 1) { Write-Host ("  pod has {0} containers - auditing each" -f $ctrs.Count) }

    $tokenDone = $false
    foreach ($ctr in $ctrs) {
      $cArgs = @(); $label = $pod
      if ($ctr) { $cArgs = @('-c', $ctr); if ($ctrs.Count -gt 1) { $label = "$pod-$ctr" } }

      & $oc exec -n $ns $pod @cArgs -- sh -c 'exit 0' *> $null
      if ($LASTEXITCODE -ne 0) {
        Write-Host ("  [NOTE] container '{0}' has no /bin/sh (distroless/scratch) - SKIPPED" -f $ctr) -ForegroundColor Yellow
        Write-Host ("         kubectl debug -n {0} {1} -it --image=busybox:latest --target={2} -- sh" -f $ns, $pod, $ctr)
        $skip++; continue
      }

      $pushed = Push-PodFile $oc $ns $pod $cArgs $tmpScript '/tmp/.cea-audit.sh'
      $landed = $false
      if ($pushed) { if ((& $oc exec -n $ns $pod @cArgs -- sh -c 'test -s /tmp/.cea-audit.sh && echo ok' 2>$null) -match 'ok') { $landed = $true } }
      if (-not $landed) { Write-Host "  [NOTE] script did not land in pod (exec RBAC, read-only /tmp, or no cat) - skipping" -ForegroundColor Yellow; $fail++; continue }

      $rpt = Join-Path $outDir ("report-{0}.txt" -f $label)
      & $oc exec -n $ns $pod @cArgs -- sh -c "NET_PROBE=$NetProbe sh /tmp/.cea-audit.sh" 2>&1 | Out-File -FilePath $rpt -Encoding utf8
      $ok++
      $crit = (Select-String -Path $rpt -Pattern '^\[CRIT\]' -ErrorAction SilentlyContinue).Count
      $high = (Select-String -Path $rpt -Pattern '^\[HIGH\]' -ErrorAction SilentlyContinue).Count
      $med  = (Select-String -Path $rpt -Pattern '^\[MED \]' -ErrorAction SilentlyContinue).Count
      Write-Host ("  {0}  CRIT={1} HIGH={2} MED={3}" -f $rpt, $crit, $high, $med)

      if ($FetchTokens -and -not $tokenDone) {
        $tk = Join-Path $outDir ("token-{0}.token" -f $pod)
        & $oc exec -n $ns $pod @cArgs -- cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>$null | Out-File -FilePath $tk -Encoding ascii -NoNewline
        if ((Test-Path $tk) -and (Get-Item $tk).Length -gt 0) { Write-Host "  SA token saved: $tk  (LIVE credential - delete after the cluster pass)" -ForegroundColor Yellow; $tokenDone = $true } else { Remove-Item -LiteralPath $tk -ErrorAction SilentlyContinue }
      }

      & $oc exec -n $ns $pod @cArgs -- rm -f /tmp/.cea-audit.sh 2>$null
    }
  }

  Write-Host "`n=== 3. SUMMARY ===" -ForegroundColor Cyan
  Write-Host ("  targets: {0} | container audits run: {1} | push/exec failures: {2} | distroless skipped: {3}" -f $targets.Count, $ok, $fail, $skip)
  Write-Host "  reports in: $outDir"
  Write-Host "  hot spots:"
  Select-String -Path (Join-Path $outDir 'report-*.txt') -Pattern '^\[(CRIT|HIGH)\]' -ErrorAction SilentlyContinue | ForEach-Object { "    $($_.Filename): $($_.Line)" } | Select-Object -First 40
  if ($FetchTokens) { Write-Host "  cluster-side pass (Git Bash/WSL): ./openshift-cluster-audit.sh -n <ns> -p <pod> -t $outDir\token-<pod>.token" -ForegroundColor Cyan; Write-Host "  then DELETE the token-*.token files." -ForegroundColor Yellow }
  Remove-Item -LiteralPath $tmpScript -ErrorAction SilentlyContinue
}

Run-PodAudit

# =====================================================================
# OpenShiftHound oc-dump — PASTE-INTO-CONSOLE version
# =====================================================================
# Unlike oc-dump.ps1 this has no param() block, no exit, and no
# $PSScriptRoot, so you can paste the whole thing into a PowerShell
# window (5.1 or 7) and it runs. Prerequisites in the SAME window:
#     oc version --client      # the OpenShift CLI must be found
#     oc login https://api.<cluster>:6443
# Then paste this block. Output goes to .\openshifthound-dump, then:
#     .\openshifthound.exe analyze .\openshifthound-dump
# Edit the two settings on the next lines if you want.
# =====================================================================

$OutDir = "openshifthound-dump"   # where to write the collection
$IncludeHistory = $false          # $true also dumps old ReplicaSets etc.

# Don't let a 403 on one resource (oc writes it to stderr) abort the run if the
# session happens to have ErrorActionPreference=Stop; such resources are skipped.
$ErrorActionPreference = "Continue"

function Write-Utf8NoBom([string]$Path, [string]$Text) {
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Text, $enc)
}
function JsonString($s) {
    if ($null -eq $s) { return 'null' }
    return (ConvertTo-Json -InputObject ([string]$s) -Compress)
}
function JsonArray($items) {
    $p = @()
    foreach ($it in $items) { $p += ($it | ConvertTo-Json -Depth 100 -Compress) }
    return '[' + ($p -join ',') + ']'
}
function Remove-Prop($o, $n) {
    if ($null -ne $o -and $o.PSObject.Properties.Name -contains $n) { $o.PSObject.Properties.Remove($n) }
}
function Clean-Meta($m) {
    if ($null -eq $m) { return }
    Remove-Prop $m 'managedFields'
    if ($m.PSObject.Properties.Name -contains 'annotations' -and $null -ne $m.annotations) {
        Remove-Prop $m.annotations 'kubectl.kubernetes.io/last-applied-configuration'
    }
}

$Oc = (Get-Command oc -ErrorAction SilentlyContinue).Source
if (-not $Oc -and (Test-Path .\oc.exe)) { $Oc = (Resolve-Path .\oc.exe).Path }
if (-not $Oc) { Write-Warning "oc CLI not found. Make 'oc version --client' work (install it / add to PATH, or put oc.exe here), run 'oc login ...', then paste again." }

# NOTE: a single top-level `if` (no `else`) — when pasted into the console, an
# `else` on its own line is parsed as a separate command and errors.
if ($Oc) {
    $base = (New-Item -ItemType Directory -Force -Path $OutDir).FullName
    $null = New-Item -ItemType Directory -Force -Path (Join-Path $base 'resources')

    $targets = @(
        @('rbac.authorization.k8s.io', 'clusterroles', 0),
        @('rbac.authorization.k8s.io', 'clusterrolebindings', 0),
        @('rbac.authorization.k8s.io', 'roles', 0),
        @('rbac.authorization.k8s.io', 'rolebindings', 0),
        @('security.openshift.io', 'securitycontextconstraints', 0),
        @('user.openshift.io', 'users', 0),
        @('user.openshift.io', 'groups', 0),
        @('user.openshift.io', 'identities', 0),
        @('config.openshift.io', 'oauths', 0),
        @('oauth.openshift.io', 'oauthclients', 0),
        @('', 'namespaces', 0),
        @('project.openshift.io', 'projects', 0),
        @('', 'nodes', 0),
        @('', 'pods', 0),
        @('', 'serviceaccounts', 0),
        @('', 'services', 0),
        @('', 'secrets', 1),
        @('', 'configmaps', 1),
        @('apps', 'deployments', 0),
        @('apps', 'daemonsets', 0),
        @('apps', 'statefulsets', 0),
        @('batch', 'jobs', 0),
        @('batch', 'cronjobs', 0),
        @('apps.openshift.io', 'deploymentconfigs', 0),
        @('route.openshift.io', 'routes', 0),
        @('build.openshift.io', 'buildconfigs', 0),
        @('build.openshift.io', 'builds', 0),
        @('image.openshift.io', 'imagestreams', 0),
        @('networking.k8s.io', 'networkpolicies', 0),
        @('operators.coreos.com', 'clusterserviceversions', 0),
        @('operators.coreos.com', 'subscriptions', 0),
        @('operators.coreos.com', 'operatorgroups', 0),
        @('operators.coreos.com', 'installplans', 0),
        @('machineconfiguration.openshift.io', 'machineconfigs', 0),
        @('machineconfiguration.openshift.io', 'machineconfigpools', 0),
        @('admissionregistration.k8s.io', 'mutatingwebhookconfigurations', 0),
        @('admissionregistration.k8s.io', 'validatingwebhookconfigurations', 0),
        @('admissionregistration.k8s.io', 'validatingadmissionpolicies', 0),
        @('admissionregistration.k8s.io', 'validatingadmissionpolicybindings', 0),
        @('kyverno.io', 'clusterpolicies', 0),
        @('kyverno.io', 'policies', 0),
        @('operator.tekton.dev', 'tektonconfigs', 0),
        @('tekton.dev', 'pipelineruns', 0),
        @('tekton.dev', 'taskruns', 0),
        @('cloudcredential.openshift.io', 'credentialsrequests', 0),
        @('config.openshift.io', 'infrastructures', 0),
        @('config.openshift.io', 'clusterversions', 0)
    )
    if ($IncludeHistory) {
        $targets += @(
            @('apps', 'replicasets', 0),
            @('', 'replicationcontrollers', 0),
            @('apps', 'controllerrevisions', 0)
        )
    }

    $results = New-Object System.Collections.ArrayList
    foreach ($t in $targets) {
        $group = $t[0]; $resource = $t[1]; $metaOnly = ($t[2] -eq 1)
        $sel = if ($group) { "$resource.$group" } else { $resource }
        $core = if ($group) { $group } else { 'core' }
        $file = "resources/${core}_${resource}.json"

        $raw = & $Oc get $sel -A -o json 2>$null
        if ($LASTEXITCODE -ne 0 -or -not $raw) { Write-Host "skip (no access or not served): $sel"; continue }

        $jsonText = if ($raw -is [array]) { $raw -join "`n" } else { [string]$raw }
        $parsed = $jsonText | ConvertFrom-Json
        $items = New-Object System.Collections.ArrayList
        foreach ($item in @($parsed.items)) {
            Clean-Meta $item.metadata
            if ($metaOnly) {
                $red = [ordered]@{ apiVersion = $item.apiVersion; kind = $item.kind; metadata = $item.metadata }
                if ($item.PSObject.Properties.Name -contains 'type') { $red.type = $item.type }
                [void]$items.Add([pscustomobject]$red)
            }
            else { [void]$items.Add($item) }
        }

        $fileJson = '{"group":' + (JsonString $group) +
            ',"version":"v1","resource":' + (JsonString $resource) +
            ',"kind":' + (JsonString $resource) +
            ',"namespaced":true,"items":' + (JsonArray $items) + '}'
        Write-Utf8NoBom (Join-Path $base $file) $fileJson
        [void]$results.Add([ordered]@{ group = $group; resource = $resource; kind = $resource; file = $file; count = $items.Count; complete = $true })
        Write-Host "collected $sel ($($items.Count))"
    }

    $who = (& $Oc whoami 2>$null); if (-not $who) { $who = 'unknown' }
    $srv = (& $Oc whoami --show-server 2>$null); if (-not $srv) { $srv = 'unknown' }
    $idJson = ([ordered]@{ username = $who; method = 'oc whoami' } | ConvertTo-Json -Compress)
    $manifestJson = '{"manifestVersion":1,"tool":"openshifthound","toolVersion":"oc-dump-ps","server":' +
        (JsonString $srv) + ',"authSource":"oc-dump","identity":' + $idJson +
        ',"results":' + (JsonArray $results) + '}'
    Write-Utf8NoBom (Join-Path $base 'manifest.json') $manifestJson
    Write-Host ("Done. Wrote {0}  ->  run:  .\openshifthound.exe analyze `"{0}`"" -f $base)
}

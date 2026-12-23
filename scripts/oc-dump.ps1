<#
.SYNOPSIS
  Offline collection for OpenShiftHound on Windows, using only the `oc` CLI
  (no jq needed — JSON is handled natively). The PowerShell counterpart of
  scripts/oc-dump.sh.

.DESCRIPTION
  Produces the same collection layout the Go collector writes, so that
  `openshifthound.exe analyze <out>` can build the graph without running the
  binary against the cluster:
      <out>/manifest.json
      <out>/resources/<core-or-group>_<resource>.json

  Secrets and ConfigMaps are written as metadata only (data/binaryData
  stripped) so no secret values leave the cluster.

.EXAMPLE
  oc login https://api.cluster.example.com:6443
  .\scripts\oc-dump.ps1 -OutDir .\openshifthound-dump
  .\openshifthound.exe analyze .\openshifthound-dump

.NOTES
  Works on Windows PowerShell 5.1 (the default on Windows 11) and PowerShell 7+.
  Requires `oc` on PATH. Run with either:
      powershell -ExecutionPolicy Bypass -File .\scripts\oc-dump.ps1 -OutDir .\dump
      pwsh       -File .\scripts\oc-dump.ps1 -OutDir .\dump
#>
[CmdletBinding()]
param(
    [string]$OutDir = "openshifthound-dump",
    # Also dump retained revisions (ReplicaSets, ReplicationControllers,
    # ControllerRevisions) so analyze can find secrets in past workload revisions.
    [switch]$IncludeHistory
)

# NOTE: deliberately NOT "Stop". `oc` writes a 403 to stderr for any resource
# this account can't list (identities, oauths, machineconfigs are common); under
# "Stop" that stderr is promoted to a terminating error and aborts the whole run
# at the first forbidden resource. With "Continue" those are redirected to $null
# and skipped via the $LASTEXITCODE check, so collection proceeds.
$ErrorActionPreference = "Continue"

# Guard against being pasted into the console instead of run as a file: there
# the param() block doesn't bind and $OutDir arrives empty.
if ([string]::IsNullOrWhiteSpace($OutDir)) { $OutDir = "openshifthound-dump" }

# Resolve the oc CLI: PATH first, then an oc.exe sitting next to this script.
$Oc = $null
$ocCmd = Get-Command oc -ErrorAction SilentlyContinue
if ($ocCmd) {
    $Oc = $ocCmd.Source
}
elseif ($PSScriptRoot -and (Test-Path (Join-Path $PSScriptRoot 'oc.exe'))) {
    $Oc = (Join-Path $PSScriptRoot 'oc.exe')
}
if (-not $Oc) {
    Write-Error "oc CLI not found. Install the OpenShift client so 'oc version' works, add it to PATH (or drop oc.exe next to this script), then 'oc login ...' and re-run."
    exit 1
}

# Write UTF-8 WITHOUT a BOM, on both Windows PowerShell 5.1 and 7+. (5.1's
# `Set-Content -Encoding utf8` prepends a BOM, which Go's JSON parser rejects.)
function Write-Utf8NoBom([string]$Path, [string]$Text) {
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Text, $enc)
}

# JSON-encode one scalar string (quotes + escaping), "" included.
function JsonString($s) {
    if ($null -eq $s) { return 'null' }
    return (ConvertTo-Json -InputObject ([string]$s) -Compress)
}

# Serialize a list as a JSON array string. Built element-by-element so it is
# always a real array — Windows PowerShell 5.1 otherwise unwraps a single-element
# array into a bare object, which Go's loader would reject.
function JsonArray($items) {
    $parts = @()
    foreach ($it in $items) { $parts += ($it | ConvertTo-Json -Depth 100 -Compress) }
    return '[' + ($parts -join ',') + ']'
}

New-Item -ItemType Directory -Force -Path (Join-Path $OutDir "resources") | Out-Null
# Resolve to an absolute path: [System.IO.File]::WriteAllText uses .NET's current
# directory, which is not always PowerShell's location, so relative paths could
# write to the wrong place.
$OutDir = (Resolve-Path $OutDir).Path

# group, resource, metadataOnly(0/1) — mirrors the collector's targets.
$targets = @(
    @('rbac.authorization.k8s.io','clusterroles',0),
    @('rbac.authorization.k8s.io','clusterrolebindings',0),
    @('rbac.authorization.k8s.io','roles',0),
    @('rbac.authorization.k8s.io','rolebindings',0),
    @('security.openshift.io','securitycontextconstraints',0),
    @('user.openshift.io','users',0),
    @('user.openshift.io','groups',0),
    @('user.openshift.io','identities',0),
    @('config.openshift.io','oauths',0),
    @('oauth.openshift.io','oauthclients',0),
    @('','namespaces',0),
    @('project.openshift.io','projects',0),
    @('','nodes',0),
    @('','pods',0),
    @('','serviceaccounts',0),
    @('','services',0),
    @('','secrets',1),
    @('','configmaps',1),
    @('apps','deployments',0),
    @('apps','daemonsets',0),
    @('apps','statefulsets',0),
    @('batch','jobs',0),
    @('batch','cronjobs',0),
    @('apps.openshift.io','deploymentconfigs',0),
    @('route.openshift.io','routes',0),
    @('build.openshift.io','buildconfigs',0),
    @('build.openshift.io','builds',0),
    @('image.openshift.io','imagestreams',0),
    @('networking.k8s.io','networkpolicies',0),
    @('operators.coreos.com','clusterserviceversions',0),
    @('operators.coreos.com','subscriptions',0),
    @('operators.coreos.com','operatorgroups',0),
    @('operators.coreos.com','installplans',0),
    @('machineconfiguration.openshift.io','machineconfigs',0),
    @('machineconfiguration.openshift.io','machineconfigpools',0),
    @('admissionregistration.k8s.io','mutatingwebhookconfigurations',0),
    @('admissionregistration.k8s.io','validatingwebhookconfigurations',0),
    @('admissionregistration.k8s.io','validatingadmissionpolicies',0),
    @('admissionregistration.k8s.io','validatingadmissionpolicybindings',0),
    @('kyverno.io','clusterpolicies',0),
    @('kyverno.io','policies',0),
    @('operator.tekton.dev','tektonconfigs',0),
    @('tekton.dev','pipelineruns',0),
    @('tekton.dev','taskruns',0),
    @('cloudcredential.openshift.io','credentialsrequests',0),
    @('config.openshift.io','infrastructures',0),
    @('config.openshift.io','clusterversions',0)
)

if ($IncludeHistory) {
    $targets += @(
        @('apps','replicasets',0),
        @('','replicationcontrollers',0),
        @('apps','controllerrevisions',0)
    )
}

# Remove a property from a PSCustomObject if present.
function Remove-Prop($obj, $name) {
    if ($null -ne $obj -and $obj.PSObject.Properties.Name -contains $name) {
        $obj.PSObject.Properties.Remove($name)
    }
}

# Strip fields we never want on disk: managedFields and the last-applied
# annotation (which embeds the full object, values included).
function Clean-Metadata($meta) {
    if ($null -eq $meta) { return }
    Remove-Prop $meta 'managedFields'
    if ($meta.PSObject.Properties.Name -contains 'annotations' -and $null -ne $meta.annotations) {
        Remove-Prop $meta.annotations 'kubectl.kubernetes.io/last-applied-configuration'
    }
}

$results = New-Object System.Collections.ArrayList

foreach ($t in $targets) {
    $group = $t[0]; $resource = $t[1]; $metaOnly = ($t[2] -eq 1)
    $sel = if ($group) { "$resource.$group" } else { $resource }
    $core = if ($group) { $group } else { 'core' }
    $file = "resources/${core}_${resource}.json"

    $raw = & $Oc get $sel -A -o json 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $raw) {
        Write-Host "skip (no access or not served): $sel"
        continue
    }

    # A native command's multi-line output is captured as a string[]; join it
    # into one string so ConvertFrom-Json works on Windows PowerShell 5.1 too.
    $json = if ($raw -is [array]) { $raw -join "`n" } else { [string]$raw }
    $parsed = $json | ConvertFrom-Json
    $items = New-Object System.Collections.ArrayList
    foreach ($item in @($parsed.items)) {
        Clean-Metadata $item.metadata
        if ($metaOnly) {
            # Keep only apiVersion/kind/type + metadata; drop data/binaryData.
            $reduced = [ordered]@{
                apiVersion = $item.apiVersion
                kind       = $item.kind
                metadata   = $item.metadata
            }
            if ($item.PSObject.Properties.Name -contains 'type') { $reduced.type = $item.type }
            [void]$items.Add([pscustomobject]$reduced)
        }
        else {
            [void]$items.Add($item)
        }
    }

    $fileJson = '{"group":' + (JsonString $group) +
        ',"version":"v1","resource":' + (JsonString $resource) +
        ',"kind":' + (JsonString $resource) +
        ',"namespaced":true,"items":' + (JsonArray $items) + '}'
    Write-Utf8NoBom (Join-Path $OutDir $file) $fileJson
    [void]$results.Add([ordered]@{
        group = $group; resource = $resource; kind = $resource
        file = $file; count = $items.Count; complete = $true
    })
    Write-Host "collected $sel ($($items.Count))"
}

$whoamiUser = (& $Oc whoami 2>$null); if (-not $whoamiUser) { $whoamiUser = 'unknown' }
$server     = (& $Oc whoami --show-server 2>$null); if (-not $server) { $server = 'unknown' }

$identityJson = ([ordered]@{ username = $whoamiUser; method = 'oc whoami' } | ConvertTo-Json -Compress)
$manifestJson = '{"manifestVersion":1,"tool":"openshifthound","toolVersion":"oc-dump-ps","server":' +
    (JsonString $server) + ',"authSource":"oc-dump","identity":' + $identityJson +
    ',"results":' + (JsonArray $results) + '}'
Write-Utf8NoBom (Join-Path $OutDir "manifest.json") $manifestJson

Write-Host "Wrote $OutDir - now run: openshifthound.exe analyze $OutDir"

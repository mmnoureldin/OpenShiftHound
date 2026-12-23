# Bulk-import the OpenShiftHound query pack into BloodHound CE as saved queries.
# Works on Windows PowerShell 5.1 and 7+.
#   .\scripts\import-queries.ps1 -Url http://localhost:8081 -Token <token>
param(
    [string]$Url = "http://localhost:8080",
    [Parameter(Mandatory=$true)][string]$Token,
    [string]$File = "$PSScriptRoot\..\queries\openshifthound-queries.json"
)
$ErrorActionPreference = "Continue"
$base = ($Url.TrimEnd('/')) + "/api/v2/saved-queries"
$queries = Get-Content $File -Raw | ConvertFrom-Json
Write-Host "Importing $($queries.Count) saved queries to $base"
foreach ($q in $queries) {
    $body = @{ name = $q.name; query = $q.query; description = $q.description } | ConvertTo-Json -Compress
    try {
        Invoke-RestMethod -Method Post -Uri $base -Headers @{ Authorization = "Bearer $Token" } `
            -ContentType "application/json" -Body $body | Out-Null
        Write-Host "  added   $($q.name)"
    } catch {
        $code = $_.Exception.Response.StatusCode.value__
        if ($code -eq 409) { Write-Host "  exists  $($q.name)" }
        else { Write-Host "  HTTP $code $($q.name)" }
    }
}
Write-Host "Done. Open Explore -> Cypher -> saved queries to use them."

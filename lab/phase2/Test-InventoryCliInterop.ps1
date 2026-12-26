#Requires -Version 7.5
param(
    [Parameter(Mandatory)][string]$WorkRoot,
    [Parameter(Mandatory)][string]$AgentExe,
    [Parameter(Mandatory)][string]$AgentSha256,
    [Parameter(Mandatory)][string]$AgentDataDir,
    [Parameter(Mandatory)][string]$EngineCli,
    [switch]$LabApproved
)
. (Join-Path $PSScriptRoot 'Lab-Common.ps1')
if (!$LabApproved) { Write-Output '{"verdict":"HOLD","reason":"lab_approval_required"}'; exit 2 }
$binary = Assert-LocalArtifact $AgentExe $AgentSha256
$env:PBRA_DATA_DIR = (Resolve-Path -LiteralPath $AgentDataDir).ProviderPath
$agentId = [IO.File]::ReadAllText((Join-Path $env:PBRA_DATA_DIR 'agent-id')).Trim()
$directory = New-LabDirectory $WorkRoot ('cli-interop-' + [guid]::NewGuid().ToString('N'))
$report = Join-Path $directory 'cli-interop.json'
try {
    $scan = Start-InventoryScan $binary $directory
    do { Start-Sleep -Milliseconds 25; $run = Complete-InventoryScan $scan } until ($null -ne $run)
    if (!$run.ContainsKey('snapshot')) { throw $run.reason }
    $verified = Invoke-InventoryEngine $EngineCli @('verify','--input',$run.export)
    $published = @(Get-ChildItem -LiteralPath $directory -File -Filter '*.inventory')
    if (!$verified.ok -or $published.Count -ne 1 -or $published[0].FullName -cne $run.export -or
        $verified.snapshot_id -cne $run.snapshot_id -or $verified.agent_id -cne $agentId -or
        $verified.software -ne $run.snapshot.software.Count -or $verified.updates -ne $run.snapshot.updates.Count) {
        throw 'published_inventory_identity_mismatch'
    }
    $result = @{ verdict = 'PASS'; artifact = $published[0].Name; digest = $verified.digest
        snapshot_id = $verified.snapshot_id; source_coverage_complete = $verified.complete
        software = $verified.software; updates = $verified.updates }
    Write-LabResult $report $result
    $result | ConvertTo-Json -Depth 5
    exit 0
} catch {
    $enum = $_.Exception.Message
    $reason = if ($enum -match '\A[a-z][a-z0-9_]+\z') { $enum } else { 'cli_interop_failed' }
    Write-LabResult $report @{ verdict = 'FAIL'; reason = $reason }
    Write-Error "CLI interoperability failed: $reason"
    exit 1
}

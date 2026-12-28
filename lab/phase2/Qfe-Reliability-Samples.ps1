#Requires -Version 7.5
param(
    [Parameter(Mandatory)][string]$WorkRoot,
    [Parameter(Mandatory)][string]$InventoryProbe,
    [Parameter(Mandatory)][string]$InventoryProbeSha256,
    [Parameter(Mandatory)][string]$InventoryContract,
    [Parameter(Mandatory)][string]$InventoryContractSha256,
    [Parameter(Mandatory)][string]$InventoryReference,
    [Parameter(Mandatory)][string]$InventoryReferenceSha256,
    [Parameter(Mandatory)][string]$InventoryCoverageReport,
    [Parameter(Mandatory)][string]$InventoryCoverageSha256,
    [switch]$LabApproved
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Lab-Common.ps1')
. (Join-Path $PSScriptRoot 'Runtime-Diagnostics.ps1')
. (Join-Path $PSScriptRoot 'Qfe-Reliability-Policy.ps1')

if (!$LabApproved) { Write-Output '{"verdict":"HOLD","reason":"lab_approval_required"}'; exit 2 }
$probe = Assert-LocalArtifact $InventoryProbe $InventoryProbeSha256
$contract = Assert-LocalArtifact $InventoryContract $InventoryContractSha256
$reference = Assert-LocalArtifact $InventoryReference $InventoryReferenceSha256
$reportPath = Assert-LocalArtifact $InventoryCoverageReport $InventoryCoverageSha256
$preflight = Invoke-InventoryBenchmarkGate $contract $reference $reportPath $InventoryCoverageSha256 -Policy 'scoped-inventory-v1'
if ($preflight.gates.inventory_reference -cne 'PASS') {
    @{ verdict = 'HOLD'; stage = 'approved_inventory_reference'; gates = $preflight.gates } | ConvertTo-Json -Compress
    exit 2
}
$approvedReport = [IO.File]::ReadAllText($reportPath) | ConvertFrom-Json -AsHashtable
$expectedKb = @($approvedReport.independent_qfe.expected | ForEach-Object { [string]$_ } | Sort-Object)
if ($approvedReport.qfe_verdict -cne 'PASS' -or $approvedReport.independent_qfe.source_status -cne 'complete' -or
    $approvedReport.independent_qfe.reference_state -cne 'verified_records' -or $expectedKb.Count -ne 3 -or
    @($expectedKb | Sort-Object -Unique).Count -ne 3) {
    @{ verdict = 'HOLD'; stage = 'approved_positive_qfe_reference' } | ConvertTo-Json -Compress
    exit 2
}

$work = [IO.Path]::GetFullPath($WorkRoot)
if (Test-Path -LiteralPath $work) { throw 'qfe_work_root_already_exists' }
[IO.Directory]::CreateDirectory($work) | Out-Null
$agentData = Join-Path $work 'agent-state'
[IO.Directory]::CreateDirectory($agentData) | Out-Null
[IO.File]::WriteAllText((Join-Path $agentData 'agent-id'), 'phase2-fixed-fixture', [Text.UTF8Encoding]::new($false))
$oldData = $env:PBRA_DATA_DIR
$env:PBRA_DATA_DIR = $agentData
$samples = [Collections.Generic.List[object]]::new()
try {
    for ($index = 1; $index -le 3; $index++) {
        $sample = @{ sample = ('idle-{0:D2}' -f $index); verdict = 'HOLD'; stage = 'sample_setup' }
        try {
            Assert-BenchmarkAgentIdle
            $sampleDirectory = Join-Path $work ('idle-{0:D2}' -f $index)
            [IO.Directory]::CreateDirectory($sampleDirectory) | Out-Null
            $scan = Start-InventoryScan $probe $sampleDirectory
            $run = $null
            do {
                Start-Sleep -Milliseconds 25
                $run = Complete-InventoryScan $scan
            } until ($null -ne $run)
            if (!$run.ContainsKey('snapshot')) { throw 'inventory_scan_failed' }
            $output = @(Get-Content -LiteralPath (Join-Path $sampleDirectory 'inventory.stdout'))
            $metrics = Read-LabInventoryMetrics $output
            $validation = Invoke-InventoryBenchmarkGate $contract $reference $reportPath $InventoryCoverageSha256 $run.export 'scoped-inventory-v1'
            $sample = Get-QfeReliabilitySample $run.snapshot $validation $metrics $expectedKb `
                $run.collection_ms $run.process_ms $metrics.cpu_ms $metrics.peak_bytes $run.bytes
            $sample.sample = ('idle-{0:D2}' -f $index)
        } catch {
            $sample.reason = Get-BenchmarkFailureCode $_
            $sample.diagnostics_valid = $false
        }
        $samples.Add($sample)
    }
} finally {
    if ($null -eq $oldData) { Remove-Item Env:PBRA_DATA_DIR -ErrorAction SilentlyContinue }
    else { $env:PBRA_DATA_DIR = $oldData }
}
$summary = @{
    verdict = if ($samples.Count -eq 3 -and @($samples | Where-Object verdict -cne 'PASS').Count -eq 0) { 'PASS' }
        elseif (@($samples | Where-Object verdict -CEQ 'FAIL').Count) { 'FAIL' } else { 'HOLD' }
    acceptance_sample = $false
    condition = 'idle_inventory_probe_only'
    expected_samples = 3
    completed_samples = $samples.Count
    qfe_reference_count = $expectedKb.Count
    samples = $samples.ToArray()
}
Write-LabResult (Join-Path $work 'idle-qfe-summary.json') $summary
$summary | ConvertTo-Json -Depth 8
switch ($summary.verdict) { 'FAIL' { exit 1 }; 'HOLD' { exit 2 }; default { exit 0 } }

#Requires -Version 7.5
. (Join-Path $PSScriptRoot 'Lab-Common.ps1')
$original = 'phase2_inventory_metrics={"cpu_ms":5,"peak_bytes":3000,"qfe_cpu_ms":2,"qfe_peak_bytes":1000}'
$valid = Read-LabInventoryMetrics @($original)
if ($valid.cpu_ms -ne 5 -or $valid.peak_bytes -ne 3000) { throw 'aggregate_metrics' }
foreach ($invalid in @('phase2_inventory_metrics={"cpu_ms":5,"peak_bytes":3000}',
    'phase2_inventory_metrics={"cpu_ms":5,"peak_bytes":3000,"qfe_cpu_ms":6,"qfe_peak_bytes":4000}',
    'phase2_inventory_metrics={"cpu_ms":"5","peak_bytes":true,"qfe_cpu_ms":2,"qfe_peak_bytes":1000}')) {
    $parsed = Read-LabInventoryMetrics @($invalid)
    if ($null -ne $parsed.cpu_ms -or $null -ne $parsed.peak_bytes) { throw 'invalid_metric_accepted' }
}
foreach ($badLines in @(@{ lines = @() }, @{ lines = @($original,$original) })) {
    $parsed = Read-LabInventoryMetrics $badLines.lines
    if ($null -ne $parsed.cpu_ms -or $null -ne $parsed.peak_bytes) { throw 'ambiguous_metric_accepted' }
}
Write-Output '6 probe metric assertions passed (synthetic inputs)'

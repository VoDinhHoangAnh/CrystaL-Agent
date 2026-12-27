#Requires -Version 7.5
. (Join-Path $PSScriptRoot 'Lab-Common.ps1')
$original = 'phase2_inventory_metrics={"cpu_ms":5,"peak_bytes":3000,"qfe_cpu_ms":2,"qfe_peak_bytes":1000,"qfe_failure_stage":"wmi_enumeration_timeout"}'
$valid = Read-LabInventoryMetrics @($original)
if ($valid.cpu_ms -ne 5 -or $valid.peak_bytes -ne 3000 -or
    $valid.qfe_failure_stage -cne 'wmi_enumeration_timeout' -or !$valid.qfe_diagnostic_valid) { throw 'aggregate_metrics' }
foreach ($invalid in @('phase2_inventory_metrics={"cpu_ms":5,"peak_bytes":3000}',
    'phase2_inventory_metrics={"cpu_ms":5,"peak_bytes":3000,"qfe_cpu_ms":6,"qfe_peak_bytes":4000,"qfe_failure_stage":null}',
    'phase2_inventory_metrics={"cpu_ms":"5","peak_bytes":true,"qfe_cpu_ms":2,"qfe_peak_bytes":1000,"qfe_failure_stage":null}',
    'phase2_inventory_metrics={"cpu_ms":5,"peak_bytes":3000,"qfe_cpu_ms":2,"qfe_peak_bytes":1000,"qfe_failure_stage":"raw_exception"}')) {
    $parsed = Read-LabInventoryMetrics @($invalid)
    if ($null -ne $parsed.cpu_ms -or $null -ne $parsed.peak_bytes -or $parsed.qfe_diagnostic_valid) { throw 'invalid_metric_accepted' }
}
foreach ($badLines in @(@{ lines = @() }, @{ lines = @($original,$original) })) {
    $parsed = Read-LabInventoryMetrics $badLines.lines
    if ($null -ne $parsed.cpu_ms -or $null -ne $parsed.peak_bytes) { throw 'ambiguous_metric_accepted' }
}
Write-Output '7 probe metric assertions passed (synthetic inputs)'

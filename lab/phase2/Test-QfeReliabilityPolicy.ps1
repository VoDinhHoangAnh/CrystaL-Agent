#Requires -Version 7.5
. (Join-Path $PSScriptRoot 'Lab-Common.ps1')
. (Join-Path $PSScriptRoot 'Qfe-Reliability-Policy.ps1')
function Assert([bool]$Condition, [string]$Case) { if (!$Condition) { throw "qfe_reliability_assertion_failed:$Case" } }
$tokens = $null
$parseErrors = $null
$samplePath = Join-Path $PSScriptRoot 'Qfe-Reliability-Samples.ps1'
[System.Management.Automation.Language.Parser]::ParseFile($samplePath,
    [ref]$tokens, [ref]$parseErrors) | Out-Null
Assert ($parseErrors.Count -eq 0) 'sample_harness_syntax'
$importsDiagnostics = @($tokens | Where-Object { $_.Kind -eq 'StringLiteral' -and $_.Text.Trim("'") -ceq 'Runtime-Diagnostics.ps1' })
Assert ($importsDiagnostics.Count -eq 1) 'qfe_harness_imports_runtime_diagnostics'
. (Join-Path $PSScriptRoot 'Runtime-Diagnostics.ps1')
$classified = Get-BenchmarkFailureCode ([System.Management.Automation.ErrorRecord]::new(
    [InvalidOperationException]::new('runtime_watchdog'), 'runtime_watchdog', [Management.Automation.ErrorCategory]::OperationStopped, $null))
Assert ($classified -ceq 'runtime_watchdog') 'qfe_harness_failure_classifier_available'
$expected = @('KB12345','KB23456','KB34567')
$source = @{ id='windows_qfe'; status='complete'; errors=@{} }
$snapshot = @{ sources=@($source); updates=@(
    @{source='windows_qfe';kb='KB12345'},@{source='windows_qfe';kb='KB23456'},@{source='windows_qfe';kb='KB34567'}
) }
$validation = @{ gates=@{inventory_supported_sources='PASS';inventory_resource_coverage='PASS';inventory_workload='PASS';inventory_fresh_sample='PASS'} }
$metrics = @{qfe_diagnostic_valid=$true;qfe_failure_stage=$null}
$pass = Get-QfeReliabilitySample $snapshot $validation $metrics $expected 1000 1200 400 5000000 10000
Assert ($pass.verdict -ceq 'PASS') 'positive exact three KB records'
$timeout = @{qfe_diagnostic_valid=$true;qfe_failure_stage='wmi_enumeration_timeout'}
Assert ((Get-QfeReliabilitySample $snapshot $validation $timeout $expected 1000 1200 400 5000000 10000).verdict -ceq 'FAIL') 'timeout cannot pass'
$cleanupFailure = @{qfe_diagnostic_valid=$true;qfe_failure_stage='worker_cleanup'}
Assert ((Get-QfeReliabilitySample $snapshot $validation $cleanupFailure $expected 1000 1200 400 5000000 10000).verdict -ceq 'FAIL') 'worker cleanup failure cannot pass'
$duplicate = @{ sources=@($source); updates=@($snapshot.updates + $snapshot.updates[0]) }
Assert ((Get-QfeReliabilitySample $duplicate $validation $metrics $expected 1000 1200 400 5000000 10000).verdict -ceq 'FAIL') 'duplicate KB cannot pass'
$mismatch = @{ sources=@($source); updates=@(@($snapshot.updates | Select-Object -Skip 1) + @{source='windows_qfe';kb='KB99999'}) }
Assert ((Get-QfeReliabilitySample $mismatch $validation $metrics $expected 1000 1200 400 5000000 10000).verdict -ceq 'FAIL') 'missing and unexpected KB cannot pass'
$partial = @{ sources=@(@{id='windows_qfe';status='partial';errors=@{qfe_timeout=1}}); updates=@($snapshot.updates[0]) }
Assert ((Get-QfeReliabilitySample $partial $validation $metrics $expected 1000 1200 400 5000000 10000).verdict -ceq 'FAIL') 'partial QFE source cannot pass'
Assert ((Get-QfeReliabilitySample $snapshot $validation $metrics $expected 15001 15001 5001 201326593 16777217).verdict -ceq 'FAIL') 'resource limits remain enforced'
$missingDiagnostic = @{qfe_diagnostic_valid=$false;qfe_failure_stage=$null}
Assert ((Get-QfeReliabilitySample $snapshot $validation $missingDiagnostic $expected 1000 1200 400 5000000 10000).verdict -ceq 'HOLD') 'missing diagnostic cannot pass'
Write-Output '11 QFE reliability policy, import, and syntax assertions passed (synthetic inputs only)'

#Requires -Version 7.5
. (Join-Path $PSScriptRoot 'Lab-Common.ps1')
. (Join-Path $PSScriptRoot 'Runtime-Diagnostics.ps1')
. (Join-Path $PSScriptRoot 'Event-Fixture-Reference.ps1')

$now = [DateTimeOffset]'2026-12-27T00:00:00Z'
if (!(Get-BenchmarkRetentionCheck ($now.AddDays(-432)) $now 433)) { throw 'valid_retention' }
if (Get-BenchmarkRetentionCheck ($now.AddDays(-433).AddMinutes(1)) $now 433) { throw 'expired_during_trial' }
if (Get-BenchmarkRetentionCheck ($now.AddSeconds(1)) $now 433) { throw 'future_timestamp' }

if ((Get-BenchmarkProvider Security 4624) -cne 'Microsoft-Windows-Security-Auditing' -or
    (Get-BenchmarkProvider System 7045) -cne 'Service Control Manager' -or
    (Get-BenchmarkProvider System 4624) -or (Get-BenchmarkProvider security 4624)) { throw 'provider_allowlist' }

function Get-WinEvent {
    param($FilterHashtable, [switch]$Oldest, [int]$MaxEvents, $ErrorAction)
    $record = [pscustomobject]@{ LogName='Security'; ProviderName=$script:TestProvider; Id=4624; RecordId=14045; TimeCreated=$now.UtcDateTime }
    $record | Add-Member ScriptMethod ToXml { '<Event><System /></Event>' }
    $record | Add-Member ScriptMethod Dispose {}
    $record
}
$script:TestProvider = 'Microsoft-Windows-Security-Auditing'
$view = Read-FixtureChannel Security @(4624) -CheckBenchmarkContract
if ($view.record_ids[0] -ne 14045 -or $view.oldest_event_time -ne $now) { throw 'valid_selector' }
$script:TestProvider = 'Different fixture publisher'
try { Read-FixtureChannel Security @(4624) -CheckBenchmarkContract; throw 'mismatched_provider_accepted' }
catch { if ($_.Exception.Message -cne 'fixture_provider_mismatch') { throw } }
try { Read-FixtureChannel Security @(1) -CheckBenchmarkContract; throw 'unsupported_event_accepted' }
catch { if ($_.Exception.Message -cne 'fixture_unsupported_event') { throw } }

$sample = @{ Security=@{ status='degraded'; reason='query_failed'; last_error='private fixture string'; consecutive_failures=1
    checkpoint_position=14045; last_success='2026-12-27T00:00:00Z'; retry_at='2026-12-27T00:00:33.065Z' } }
if ((Get-BenchmarkRecoveryGate $sample $false) -ne 'FAIL' -or (Get-BenchmarkRecoveryGate @{} $true) -ne 'FAIL' -or
    (Get-BenchmarkRecoveryGate @{} $false) -ne 'PASS') { throw 'historical_recovery_gate' }
if ((Test-BenchmarkAcceptanceSample 'diagnostic_baseline_once' $false) -or
    (Test-BenchmarkAcceptanceSample 'abc' $false) -or
    (!(Test-BenchmarkAcceptanceSample 'abc' $true))) { throw 'diagnostic_acceptance_qualification' }

# Exercise Runtime-ABC's actual early catch path before fixture enumeration.
$runtimeScript = Join-Path $PSScriptRoot 'Runtime-ABC.ps1'
$childPowerShell = Join-Path $PSHOME 'pwsh.exe'
if (!(Test-Path -LiteralPath $childPowerShell)) { throw 'pwsh_child_unavailable' }
$badHash = '0' * 64
$arguments = @('-NoProfile','-File',$runtimeScript,
    '-WorkRoot',$env:TEMP,'-FixtureManifest',$runtimeScript,'-FixtureSha256',$badHash,
    '-BaselineProbe',$runtimeScript,'-BaselineSha256',$badHash,
    '-CandidateProbe',$runtimeScript,'-CandidateSha256',$badHash,
    '-InventoryProbe',$runtimeScript,'-InventorySha256',$badHash,
    '-ReceiptAudit',$runtimeScript,'-ReceiptAuditSha256',$badHash,
    '-InventoryContract',$runtimeScript,'-InventoryContractSha256',$badHash,
    '-InventoryReference',$runtimeScript,'-InventoryReferenceSha256',$badHash,
    '-InventoryCoverageReport',$runtimeScript,'-InventoryCoverageSha256',$badHash,
    '-LabApproved')
$earlyOutput = & $childPowerShell @arguments 2>$null
$earlyExit = $LASTEXITCODE
$earlyResult = ($earlyOutput -join [char]10) | ConvertFrom-Json -AsHashtable
if ($earlyExit -ne 2 -or $earlyResult.phase -cne 'preflight' -or
    $earlyResult.stage -cne 'artifacts' -or !$earlyResult.ContainsKey('fixture_audit') -or
    @($earlyResult.fixture_audit).Count -ne 0) { throw 'early_preflight_fixture_audit_not_initialized' }
$diagnostic = Get-BenchmarkCollectorDiagnostic Security $sample.Security
if (($diagnostic | ConvertTo-Json) -match 'private fixture string' -or $diagnostic.category -ne 'query_failure_undifferentiated') { throw 'query_diagnostic' }
$timing = @(Get-RecoveryTimingEvidence @{started_at='2026-12-27T00:00:00Z';fixture_completed_at='2026-12-27T00:00:03.064Z'} @{collector_health=@($diagnostic)})
if ($timing.Count -ne 1 -or $timing[0].retry_due_at_stop -or $timing[0].inferred_rejection_minus_stop_ms -ne 1) { throw 'retry_timing' }
if ((Get-BenchmarkCollectorDiagnostic System @{reason='possible_source_gap';status='degraded'}).category -ne 'source_identity' -or
    (Get-BenchmarkCollectorDiagnostic System @{reason='archive_error';status='degraded'}).category -ne 'archive_write') { throw 'source_diagnostic' }
$stderrPath = [IO.Path]::GetTempFileName()
try {
    [IO.File]::WriteAllText($stderrPath,'Error: state writer already active or lock unavailable: private fixture path')
    $stderr = Get-BenchmarkStderrDiagnostic $stderrPath
    if ($stderr.kind -ne 'storage_writer' -or ($stderr | ConvertTo-Json) -match 'private fixture path') { throw 'storage_diagnostic' }
} finally { [IO.File]::Delete($stderrPath) }
$shutdownPath = [IO.Path]::GetTempFileName()
try {
    [IO.File]::WriteAllText($shutdownPath,'collector command interrupted by service shutdown')
    if ((Get-BenchmarkStderrDiagnostic $shutdownPath).kind -ne 'collector_shutdown_overlap') { throw 'shutdown_overlap_diagnostic' }
} finally { [IO.File]::Delete($shutdownPath) }
try { throw 'private fixture string' } catch {
    if ((Get-BenchmarkFailureCode $_) -ne 'stage_exception') { throw 'error_redaction' }
}
function Get-Process { param($ErrorAction) [pscustomobject]@{ ProcessName=$script:TestProcess } }
function Get-Service { param($Name,$ErrorAction,$ErrorVariable) [pscustomobject]@{ Status=$script:TestService } }
$script:TestProcess = 'phase2_runtime_probe'
$script:TestService = 'Stopped'
try { Assert-BenchmarkAgentIdle; throw 'running_process_accepted' }
catch { if ($_.Exception.Message -cne 'other_agent_process') { throw } }
$script:TestProcess = 'unrelated_fixture'
$script:TestService = 'Running'
try { Assert-BenchmarkAgentIdle; throw 'running_service_accepted' }
catch { if ($_.Exception.Message -cne 'other_agent_service') { throw } }
$script:TestService = 'Stopped'
Assert-BenchmarkAgentIdle
Write-Output '19 runtime diagnostic and preflight assertions passed (synthetic inputs only)'

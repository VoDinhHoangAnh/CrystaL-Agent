#Requires -Version 7.5
. (Join-Path $PSScriptRoot 'Lab-Common.ps1')
. (Join-Path $PSScriptRoot 'Event-Fixture-Reference.ps1')
. (Join-Path $PSScriptRoot 'Runtime-Diagnostics.ps1')
. (Join-Path $PSScriptRoot 'Native-Checkpoint-Policy.ps1')
$script:AssertionCount=0
function Assert([bool]$Condition,[string]$Case){$script:AssertionCount++;if(!$Condition){throw "native_checkpoint_assertion_failed:$Case"}}

$start='2026-12-28T00:00:10Z'
$boundary=@{schema=1;phase='initial';channels=@(@{channel='Security';initial_checkpoint=100;target_checkpoint=104})}
$good=@{schema=1;phase='initial';verdict='PASS';boundary_reached=$true;generation_stable=$true;initialized_fresh_state=$true
    channels=@(@{channel='Security';current_run_query_success=$true;final_checkpoint=104})}
Assert (Test-NativeProbeResult $good 'initial' $boundary) 'successful_current_run'
$stale=@{schema=1;phase='initial';verdict='PASS';boundary_reached=$true;generation_stable=$true;initialized_fresh_state=$true
    channels=@(@{channel='Security';current_run_query_success=$false;final_checkpoint=104})}
Assert (!(Test-NativeProbeResult $stale 'initial' $boundary)) 'stale_health_rejected'
$overshoot=@{schema=1;phase='initial';verdict='PASS';boundary_reached=$true;generation_stable=$true;initialized_fresh_state=$true
    channels=@(@{channel='Security';current_run_query_success=$true;final_checkpoint=109})}
Assert (Test-NativeProbeResult $overshoot 'initial' $boundary) 'checkpoint_overshoot_needs_tail_accounting'
$failedGeneration=$good.Clone();$failedGeneration.generation_stable=$false
Assert (!(Test-NativeProbeResult $failedGeneration 'initial' $boundary)) 'generation_change_rejected'
$missing=$good.Clone();$missing.channels=@()
Assert (!(Test-NativeProbeResult $missing 'initial' $boundary)) 'missing_channel_rejected'
$hold=$good.Clone();$hold.verdict='HOLD'
Assert (!(Test-NativeProbeResult $hold 'initial' $boundary)) 'diagnostic_hold_not_acceptance'
$restartProbe=@{schema=1;phase='post_restart';verdict='PASS';boundary_reached=$true;generation_stable=$true;initialized_fresh_state=$false
    channels=@(@{channel='System';current_run_query_success=$true;final_checkpoint=104})}
$restartBoundary=@{schema=1;phase='post_restart';channels=@(@{channel='System';initial_checkpoint=100;target_checkpoint=104;initial_expected=@()})}
Assert (Test-NativeProbeResult $restartProbe 'post_restart' $restartBoundary) 'restart_zero_matching_records_with_successful_query'
try { throw 'native_query_record_type_invalid' } catch { $safeDiagnostic=Get-BenchmarkSafeExceptionDiagnostic $_ 'record_validation' }
Assert ($safeDiagnostic.stage -ceq 'record_validation' -and $safeDiagnostic.exception_type -and
    $safeDiagnostic.error_id -and $safeDiagnostic.source_line -gt 0 -and !$safeDiagnostic.ContainsKey('message')) 'safe_exception_diagnostic_fields'
foreach ($failureCode in @('native_regression_gate_failed','native_retention_authorization_exceeded',
        'native_seed_replay_evidence_rejected','native_seed_checkpoint_evidence_invalid','native_source_checkpoint_ahead',
        'native_event_time_invalid','native_event_time_in_future')) {
    try { throw $failureCode } catch { Assert ((Get-BenchmarkFailureCode $_) -ceq $failureCode) "actionable_failure_code_$failureCode" }
}
Assert ((Assert-NativeSourceEnabled @{enabled=$true}) -eq $null) 'enabled_native_source_allowed'
try { Assert-NativeSourceEnabled @{enabled=$false}; throw 'disabled_source_accepted' }
catch { if ($_.Exception.Message -cne 'native_source_disabled') { throw } }
Assert ((Assert-NativeCommandResolution 'node.exe' (Get-Command node.exe -CommandType Application).Source) -ieq (Get-Command node.exe -CommandType Application).Source) 'pinned_native_executable_path'
$initialRows=@(@{record_id=104;event_id=4625;provider='Microsoft-Windows-Security-Auditing';content_sha256='abc123'})
$observedRows=@(@{record_id=104;event_id=4625;provider='Microsoft-Windows-Security-Auditing';content_sha256='abc123'})
Assert ((Assert-NativeInitialExpected $initialRows $observedRows 106).verified) 'initial_expected_exact_record_and_digest'
Assert ((Assert-NativeCheckpointWindow 100 106 104 109 112 10) -eq 5) 'overshoot_is_reported_after_window_check'
Assert ((Assert-NativeFreshCheckpointWindow 0 10 6 7 12 1) -eq 1) 'fresh_target_is_last_matching_record_not_channel_high_water'
Assert ((Assert-NativeFreshCheckpointWindow 0 20 0 0 20 2) -eq 0) 'fresh_zero_match_preserves_checkpoint'
try { Assert-NativeFreshCheckpointWindow 3 20 20 20 20 10; throw 'fresh_nonzero_checkpoint_accepted' }
catch { if ($_.Exception.Message -cne 'native_checkpoint_window_invalid') { throw } }
try { Assert-NativeCheckpointWindow 100 106 104 109 112 102; throw 'retention_gap_accepted' }
catch { if ($_.Exception.Message -cne 'native_checkpoint_window_invalid') { throw } }
try { Assert-NativeCheckpointWindow 100 106 104 113 112 1; throw 'checkpoint_beyond_highwater_accepted' }
catch { if ($_.Exception.Message -cne 'native_checkpoint_window_invalid') { throw } }
try { Assert-NativeInitialExpected $initialRows @() 106; throw 'initial_record_missing_accepted' }
catch { if ($_.Exception.Message -cne 'native_initial_record_missing') { throw } }
try { Assert-NativeInitialExpected $initialRows @(@{record_id=104;event_id=4625;provider='Microsoft-Windows-Security-Auditing';content_sha256='changed'}) 106; throw 'initial_record_modified_accepted' }
catch { if ($_.Exception.Message -cne 'native_initial_record_modified') { throw } }
try { Assert-NativeInitialExpected @($initialRows+$initialRows) $observedRows 106; throw 'initial_duplicate_accepted' }
catch { if ($_.Exception.Message -cne 'native_initial_record_duplicate') { throw } }
$goodReceipt=@{receiptIndexVerified=$true;allRecordsAgentCommitted=$true;pendingPayloadConflict=$false;conflictingIdentities=0;receiptCount=1;categories=@(@{pending=0;unverified=0;conflictingRecords=0;identicalDuplicates=0})}
Assert (Test-NativeReceiptSummary $goodReceipt) 'verified_receipt_summary'
$badReceipt=$goodReceipt.Clone();$badReceipt.categories=@(@{pending=1;unverified=0;conflictingRecords=0;identicalDuplicates=0})
Assert (!(Test-NativeReceiptSummary $badReceipt)) 'pending_receipt_rejected'
$runbookPath=Join-Path $PSScriptRoot 'Phase-2-Final-Native-Acceptance-Runbook.md'
if (!(Test-Path -LiteralPath $runbookPath -PathType Leaf)) {
    $runbookPath=Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'Phase-2-Final-Native-Acceptance-Runbook.md'
}
$runbookText=[IO.File]::ReadAllText($runbookPath)
Assert ($runbookText.Contains('Phase-2-Final-Native-Acceptance-R4.3.zip') -and
    $runbookText.Contains('Preparation-SHA256-R4.3.txt') -and
    $runbookText.Contains('Native-Final-Acceptance-R4.ps1')) 'runbook_r4_paths_and_single_script'
Assert ($runbookText.Contains('Native-Final-Acceptance-R4.ps1') -and
    $runbookText.Contains('C:\Phase2Lab\Live-04\Run-20261226-092836')) 'runbook_invokes_r4_single_script'
$runbookLines=@($runbookText -split "`r?`n")
$firstCode=0
while($firstCode -lt $runbookLines.Count -and !$runbookLines[$firstCode].StartsWith('    $ErrorActionPreference')){$firstCode++}
Assert ($firstCode -lt $runbookLines.Count) 'single_operator_command_present'
$codeLines=[Collections.Generic.List[string]]::new()
for($lineIndex=$firstCode;$lineIndex -lt $runbookLines.Count;$lineIndex++){
    $line=$runbookLines[$lineIndex]
    if($line.StartsWith('    ')){$codeLines.Add($line.Substring(4));continue}
    if([string]::IsNullOrWhiteSpace($line)){$codeLines.Add('');continue}
    break
}
$runbookTokens=$null;$runbookErrors=$null
[System.Management.Automation.Language.Parser]::ParseInput(($codeLines -join [Environment]::NewLine),[ref]$runbookTokens,[ref]$runbookErrors)|Out-Null
Assert ($runbookErrors.Count -eq 0) 'single_operator_command_syntax'
$operatorPath=Join-Path $PSScriptRoot 'Native-Final-Acceptance-R4.ps1'
if (!(Test-Path -LiteralPath $operatorPath -PathType Leaf)) {
    $operatorPath=Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'Native-Final-Acceptance-R4.ps1'
}
$operatorText=[IO.File]::ReadAllText($operatorPath)
Assert ($operatorText.Contains('$Data.c3_state_manifest') -and $operatorText.Contains('native_historical_c3_changed')) 'operator_c3_read_only_integrity'
Assert ($operatorText.Contains('Write-Host') -and $operatorText.Contains('RUN-NATIVE-ACCEPTANCE-R4.3')) 'operator_authorization_uses_non_success_stream'
Assert ($operatorText.Contains('Test-NativeCheckpointAcceptance.ps1') -and
    $operatorText.Contains('Test-NativeOrchestrationIntegration.ps1') -and
    $operatorText.Contains('native_regression_gate_failed') -and
    $operatorText.Contains('native_child_timeout') -and
    $operatorText.Contains('New-NativeChildRunnerResult')) 'operator_runs_bounded_full_regression_gate_before_live'
Assert ($operatorText.Contains('Get-NativeWorkloadAssessment') -and
    $operatorText.Contains("'read-only-workload-preflight.json'")) 'operator_runs_read_only_workload_retention_preflight'
Assert ($operatorText.Contains('abc-a75de9306cad4abb8430270e996e0354') -and $operatorText.Contains('28583eb1c843c6f281230f29c6ecf2a62a021f212ff27c64797f45b1d2c38eca')) 'operator_pins_exact_c3_and_manifest'
Assert ($operatorText.Contains('finally {') -and $operatorText.Contains('Assert-NativeStateManifestContinuity')) 'operator_checks_history_after_failed_or_successful_child'
Assert ($operatorText.Contains('Assert-NativeFreshStateDirectory') -and !$operatorText.Contains('Copy-NativeStateSafely')) 'operator_creates_fresh_state_at_final_path'
$operatorTokens=$null;$operatorErrors=$null
[System.Management.Automation.Language.Parser]::ParseFile($operatorPath,[ref]$operatorTokens,[ref]$operatorErrors)|Out-Null
Assert ($operatorErrors.Count -eq 0) 'operator_script_syntax'
$pwshExecutable=Join-Path $PSHOME 'pwsh.exe'
try { $null=Invoke-NativeBoundedProcess $pwshExecutable @('-NoProfile','-Command','Start-Sleep -Seconds 5') 1 'native_test_timeout'; throw 'bounded_child_timeout_not_enforced' }
catch { if ($_.Exception.Message -cne 'native_test_timeout') { throw } }
$systemPath=Resolve-NativeLogFilePath '%SystemRoot%\System32\Winevt\Logs\System.evtx'
Assert (!$systemPath.Contains('%') -and (Test-Path -LiteralPath $systemPath -PathType Leaf)) 'environment_log_path_expansion'
try { Resolve-NativeLogFilePath '%PHASE2_NATIVE_UNDEFINED_VAR%\missing.evtx'; throw 'unexpanded_environment_path_accepted' }
catch { if ($_.Exception.Message -cne 'native_source_path_unexpanded') { throw } }
$systemIdentity=Get-NativeSourceIdentity 'System'
Assert ($systemIdentity.enabled -and $systemIdentity.record_count -gt 0 -and
    $systemIdentity.oldest_record -ge 1 -and $systemIdentity.high_water -ge $systemIdentity.oldest_record) 'read_only_structured_windows_log_metadata_api'
$systemAfter=[Math]::Max(0L,$systemIdentity.high_water - 500L)
$realSystemRows=@(Get-NativeRecords 'System' @(7036,7045) $systemAfter $systemIdentity.high_water)
Assert (@($realSystemRows | Where-Object { $_.record_id -le $systemAfter -or $_.record_id -gt $systemIdentity.high_water }).Count -eq 0) 'real_windows_system_native_event_query'
$nativePath=Join-Path $PSScriptRoot 'Native-Checkpoint-Acceptance.ps1'
$nativeTokens=$null;$nativeErrors=$null
[System.Management.Automation.Language.Parser]::ParseFile($nativePath,[ref]$nativeTokens,[ref]$nativeErrors)|Out-Null
Assert ($nativeErrors.Count -eq 0) 'native_orchestrator_syntax'
$orchestrationPolicyPath=Join-Path $PSScriptRoot 'Native-Orchestration-Policy.ps1'
$orchestrationPolicyTokens=$null;$orchestrationPolicyErrors=$null
[System.Management.Automation.Language.Parser]::ParseFile($orchestrationPolicyPath,[ref]$orchestrationPolicyTokens,[ref]$orchestrationPolicyErrors)|Out-Null
Assert ($orchestrationPolicyErrors.Count -eq 0) 'native_parent_child_policy_syntax'
$integrationTestPath=Join-Path $PSScriptRoot 'Test-NativeOrchestrationIntegration.ps1'
$integrationTokens=$null;$integrationErrors=$null
[System.Management.Automation.Language.Parser]::ParseFile($integrationTestPath,[ref]$integrationTokens,[ref]$integrationErrors)|Out-Null
Assert ($integrationErrors.Count -eq 0) 'parent_child_integration_regression_syntax'

function New-MockNativeEvent([long]$Record,[string]$Data='safe') {
    $xml="<Event><System><Provider Name=`"Microsoft-Windows-Security-Auditing`"/><EventID>4625</EventID><EventRecordID>$Record</EventRecordID><Channel>Security</Channel><TimeCreated SystemTime=`"2026-12-28T00:00:11.0000000Z`"/></System><EventData><Data>$Data</Data></EventData></Event>"
    return @{record_id=$Record;event_id=[int]4625;channel='Security';provider='Microsoft-Windows-Security-Auditing'
        time_created='2026-12-28T00:00:11.0000000Z';xml=$xml}
}
function Invoke-NativeEventQuery {
    param($Channel,$XPath,$MaxEvents,$TimeoutSeconds)
    $payload=ConvertTo-Json -InputObject @($script:MockEvents) -Compress -Depth 8
    $job=Start-Job -ArgumentList $payload -ScriptBlock {
        param($JobPayload)
        $rows=@($JobPayload | ConvertFrom-Json -AsHashtable -DateKind String)
        return @{status='ok';records=$rows}
    }
    try {
        if (!(Wait-Job -Job $job -Timeout 10)) { throw 'native_test_job_timeout' }
        $response=Receive-Job -Job $job -ErrorAction Stop
        if ($job.State -ne 'Completed' -or $response.status -cne 'ok') { throw 'native_test_job_failed' }
        return @($response.records)
    } finally { if ($job.State -eq 'Running') { Stop-Job $job -ErrorAction SilentlyContinue }; Remove-Job $job -Force -ErrorAction SilentlyContinue }
}
$script:MockEvents=@()
$zeroRows=@(Get-NativeRecords Security @(4625) 100 106)
Assert ($zeroRows.Count -eq 0) 'zero_matching_serialized_hashtable_records'
$script:MockEvents=@((New-MockNativeEvent 104))
$roundTrip=@(Invoke-NativeEventQuery Security '*' 100 10)
Assert ($roundTrip.Count -eq 1 -and $roundTrip[0] -is [System.Collections.IDictionary] -and
    $roundTrip[0].Contains('record_id') -and $roundTrip[0].record_id -eq 104 -and
    $roundTrip[0].time_created -is [string]) 'start_job_hashtable_roundtrip_and_date_kind_string'
$expected=@(Get-NativeRecords Security @(4625) 100 106)
Assert ($expected.Count -eq 1 -and $expected[0].record_id -eq 104) 'exact_native_query_identity'
$script:MockEvents=@((New-MockNativeEvent 104),(New-MockNativeEvent 105))
$multiple=@(Get-NativeRecords Security @(4625) 100 106)
Assert ($multiple.Count -eq 2 -and $multiple[0].record_id -eq 104 -and $multiple[1].record_id -eq 105) 'multiple_serialized_hashtable_records'
$missingKey=@{record_id=[long]104;event_id=[int]4625;channel='Security';provider='Microsoft-Windows-Security-Auditing';time_created='2026-12-28T00:00:11Z'}
$script:MockEvents=@($missingKey)
try { Get-NativeRecords Security @(4625) 100 106; throw 'missing_key_accepted' }
catch { if ($_.Exception.Message -cne 'native_query_record_missing_key') { throw } }
$malformed=@{record_id=[long]104;event_id='4625';channel='Security';provider='Microsoft-Windows-Security-Auditing';time_created='2026-12-28T00:00:11Z';xml=(New-MockNativeEvent 104).xml}
$script:MockEvents=@($malformed)
try { Get-NativeRecords Security @(4625) 100 106; throw 'malformed_dictionary_accepted' }
catch { if ($_.Exception.Message -cne 'native_query_record_type_invalid') { throw } }
$state=@{
    raw_events=@(@{envelope=@{source='Security';source_event_key='v2:11111111-1111-4111-8111-111111111111|104';kind='winevent';xml=$script:MockEvents[0].xml}})
    analyzed_events=@(@{data=@{normalized=@{source='Security';source_event_key='v2:11111111-1111-4111-8111-111111111111|104';windows=@{record_id=104;event_code=4625;provider='Microsoft-Windows-Security-Auditing'}}}})
}
$expectedHash=@(@{channel='Security';record_id=104;sanitized_xml_sha256=(Get-Sha256 ([Text.Encoding]::UTF8.GetBytes($script:MockEvents[0].xml)))})
$root=Join-Path $env:TEMP ('native-checkpoint-test-'+[guid]::NewGuid().ToString('N'))
$copyRoot=$null
$runDir=$null
New-Item -ItemType Directory -Path (Join-Path $root 'logs') -Force|Out-Null
try {
    $archive=@{normalized=@{source='Security';windows=@{record_id=104;event_code=4625;provider='Microsoft-Windows-Security-Auditing'}}}
    [IO.File]::WriteAllText((Join-Path $root 'logs\Auth.log'),($archive|ConvertTo-Json -Compress -Depth 8)+"`n")
    $valid=Compare-NativeStateInterval $state $root 'Security' $expected $expectedHash 100 106
    Assert ($valid.raw -eq 1 -and $valid.normalized -eq 1 -and $valid.archive -eq 1) 'raw_normalized_archive_exact_match'

    $missing=@{raw_events=@();analyzed_events=@()}
    try { Compare-NativeStateInterval $missing $root 'Security' $expected $expectedHash 100 106; throw 'missing_accepted' }
    catch { if ($_.Exception.Message -cne 'native_raw_interval_mismatch') { throw } }

    $extra=$state.Clone()
    $extra.raw_events=@($state.raw_events)+@(@{envelope=@{source='Security';source_event_key='v2:22222222-2222-4222-8222-222222222222|105';kind='winevent';xml=(New-MockNativeEvent 105).xml}})
    try { Compare-NativeStateInterval $extra $root 'Security' $expected $expectedHash 100 106; throw 'extra_accepted' }
    catch { if ($_.Exception.Message -cne 'native_raw_interval_mismatch') { throw } }

    $modified=$state.Clone();$modified.raw_events=@(@{envelope=@{source='Security';source_event_key='v2:11111111-1111-4111-8111-111111111111|104';kind='winevent';xml=(New-MockNativeEvent 104 'changed').xml}})
    try { Compare-NativeStateInterval $modified $root 'Security' $expected $expectedHash 100 106; throw 'modified_accepted' }
    catch { if ($_.Exception.Message -cne 'native_raw_interval_mismatch') { throw } }

    $wrongChannel=$state.Clone();$wrongChannel.raw_events=@(@{envelope=@{source='Security';source_event_key='v2:11111111-1111-4111-8111-111111111111|104';kind='winevent';xml=($script:MockEvents[0].xml -replace '<Channel>Security</Channel>','<Channel>System</Channel>')}})
    try { Compare-NativeStateInterval $wrongChannel $root 'Security' $expected $expectedHash 100 106; throw 'channel_mismatch_accepted' }
    catch { if ($_.Exception.Message -cne 'native_event_identity_mismatch') { throw } }

    $script:MockEvents=@((New-MockNativeEvent 104),(New-MockNativeEvent 104))
    try { Get-NativeRecords Security @(4625) 100 106; throw 'duplicate_accepted' }
    catch { if ($_.Exception.Message -cne 'native_duplicate_record_id') { throw } }
    $script:MockEvents=@((New-MockNativeEvent 104))
    $badProvider=New-MockNativeEvent 104
    $badProvider.provider='Unexpected Provider'
    $script:MockEvents=@($badProvider)
    try { Get-NativeRecords Security @(4625) 100 106; throw 'provider_mismatch_accepted' }
    catch { if ($_.Exception.Message -cne 'native_provider_mismatch') { throw } }
    $badChannel=New-MockNativeEvent 104
    $badChannel.channel='System'
    $script:MockEvents=@($badChannel)
    try { Get-NativeRecords Security @(4625) 100 106; throw 'channel_mismatch_accepted' }
    catch { if ($_.Exception.Message -cne 'native_query_identity_invalid') { throw } }
    $extraKey=New-MockNativeEvent 104
    $extraKey.unreviewed='unexpected'
    $script:MockEvents=@($extraKey)
    try { Get-NativeRecords Security @(4625) 100 106; throw 'extra_query_key_accepted' }
    catch { if ($_.Exception.Message -cne 'native_query_record_keys_invalid') { throw } }

    $runDir=Join-Path $env:TEMP ('native-r4-state-test-'+[guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $runDir -Force|Out-Null
    $stateDir=Join-Path $runDir 'runtime-state\agent'
    Assert ((Assert-NativeFreshStateDirectory $stateDir $runDir) -ceq $stateDir) 'fresh_state_uses_final_runtime_path'
    New-Item -ItemType Directory -Path (Join-Path $stateDir 'archive-control') -Force|Out-Null
    New-Item -ItemType Directory -Path (Join-Path $stateDir 'logs') -Force|Out-Null
    [IO.File]::WriteAllText((Join-Path $stateDir 'pbra.json'),'synthetic path-policy-only state')
    [IO.File]::WriteAllText((Join-Path $stateDir 'logs\Auth.log.scope'),'original-scope-owner')
    try { Assert-NativeFreshStateDirectory $stateDir $runDir | Out-Null; throw 'preexisting_state_accepted' }
    catch { if ($_.Exception.Message -cne 'native_state_path_not_fresh') { throw } }
    $ownersBefore=Get-NativeOwnershipManifest $stateDir
    Assert ($ownersBefore.count -eq 1) 'archive_owner_manifest_hashes_scope_only'
    $historicalBefore=@{path='C:\approved\C-3\state';file_count=2;bytes=42;sha256=('a'*64)}
    $historicalSame=@{path='C:\approved\C-3\state';file_count=2;bytes=42;sha256=('a'*64)}
    Assert (Assert-NativeStateManifestContinuity $historicalBefore $historicalSame) 'historical_state_unchanged_across_native_result'
    $historicalChanged=$historicalSame.Clone();$historicalChanged.sha256=('b'*64)
    try { Assert-NativeStateManifestContinuity $historicalBefore $historicalChanged; throw 'historical_state_mutation_accepted' }
    catch { if ($_.Exception.Message -cne 'native_historical_c3_changed') { throw } }
    $stateBefore=@{checkpoints=@{Security=@{record_id=[long]104}};source_cursors=@{Security=@('cursor-a','cursor-b')}}
    $stateAfter=@{checkpoints=@{Security=@{record_id=[long]105}};source_cursors=@{Security=@('cursor-a','cursor-b')}}
Assert (Assert-NativeRestartContinuity $stateBefore $stateAfter @('Security')) 'restart_checkpoint_and_cursor_continuity'
$emptyStateBefore=@{checkpoints=@{};source_cursors=@{}}
$emptyStateAfter=@{checkpoints=@{};source_cursors=@{}}
Assert (Assert-NativeRestartContinuity $emptyStateBefore $emptyStateAfter @('System')) 'restart_zero_matching_keeps_zero_checkpoint_without_cursor'
$matchingTarget=Get-NativeTargetCheckpoint 100 @(@{record_id=104},@{record_id=109})
Assert ($matchingTarget -eq 109 -and $matchingTarget -lt 500) 'target_uses_highest_matching_record_not_channel_high_water'
Assert ((Get-NativeTargetCheckpoint 109 @()) -eq 109) 'no_match_keeps_existing_checkpoint'
Assert ((Get-NativeRequiredRetentionDays @() 433) -eq 30) 'retention_default_when_workload_has_no_matching_events'
$oldRecord=@{event_time=[DateTimeOffset]::UtcNow.AddDays(-432.2).ToString('o')}
Assert ((Get-NativeRequiredRetentionDays @($oldRecord) 433) -eq 433) 'retention_derived_from_oldest_matching_event'
try { Get-NativeRequiredRetentionDays @(@{event_time=[DateTimeOffset]::UtcNow.AddDays(-434).ToString('o')}) 433; throw 'unapproved_retention_expansion_accepted' }
catch { if ($_.Exception.Message -cne 'native_retention_authorization_exceeded') { throw } }
try { Get-NativeRequiredRetentionDays @(@{event_time='bad-time'}) 433; throw 'invalid_event_time_accepted' }
catch { if ($_.Exception.Message -cne 'native_event_time_invalid') { throw } }
$legacyC3=@{verdict='FAIL';fixture_sha256=('a'*64)}
$legacyC3Check=Assert-NativeHistoricalC3Summary $legacyC3 ('a'*64)
Assert ($legacyC3Check.legacy_scope_fields_missing -and $legacyC3Check.live_evidence_accepted -and
    $legacyC3Check.summary_verdict -ceq 'FAIL') 'legacy_c3_overall_fail_with_independently_passing_sample_allowed'
$incompleteC3=$legacyC3.Clone();$incompleteC3.verdict='HOLD'
try { Assert-NativeHistoricalC3Summary $incompleteC3 ('a'*64); throw 'incomplete_c3_summary_accepted' }
catch { if ($_.Exception.Message -cne 'native_seed_summary_invalid') { throw } }
$replayC3=$legacyC3.Clone();$replayC3.benchmark_scope='deterministic_replay_performance_only'
try { Assert-NativeHistoricalC3Summary $replayC3 ('a'*64); throw 'replay_c3_summary_accepted' }
catch { if ($_.Exception.Message -cne 'native_seed_replay_evidence_rejected') { throw } }
$c3State=@{checkpoints=@{Security=@{record_id=[long]104}}}
$c3Result=@{variant='C';repeat=3;verdict='PASS';gates=@{event_loss='PASS';checkpoint='PASS';archive='PASS';recovery='PASS'}
    after_recovery=@{channels=@(@{channel='Security';checkpoint=104;checkpoint_gate='PASS';event_gate='PASS'
        expected=1;raw_count=1;normalized_count=1;archived_count=1})}}
$c3Check=Assert-NativeHistoricalC3Result $c3Result $c3State @('Security')
Assert ($c3Check.channels_verified -eq 1) 'c3_checkpoint_archive_recovery_and_event_loss_verified'
$allC3Gates=@{event_loss='PASS';checkpoint='PASS';archive='PASS';recovery='PASS'}
$c3Summary=@{verdict='FAIL';fixture_sha256=('a'*64);runs=@(
    @{variant='A';repeat=2;verdict='FAIL'},@{variant='C';repeat=3;verdict='PASS';gates=$allC3Gates})}
Assert ((Assert-NativeHistoricalC3SummarySample $c3Summary).sample_count -eq 1) 'c3_exactly_one_passing_summary_sample_with_historical_fail_preserved'
$duplicateC3Summary=$c3Summary.Clone();$duplicateC3Summary.runs=@($c3Summary.runs)+@(@{variant='C';repeat=3;verdict='PASS'})
try { Assert-NativeHistoricalC3SummarySample $duplicateC3Summary; throw 'duplicate_c3_summary_sample_accepted' }
catch { if ($_.Exception.Message -cne 'native_seed_checkpoint_evidence_invalid') { throw } }
$failedC3Summary=$c3Summary.Clone();$failedC3Summary.runs=@(@{variant='C';repeat=3;verdict='FAIL';gates=$allC3Gates})
try { Assert-NativeHistoricalC3SummarySample $failedC3Summary; throw 'failed_c3_summary_sample_accepted' }
catch { if ($_.Exception.Message -cne 'native_seed_result_invalid') { throw } }
$badC3SummaryGate=$c3Summary.Clone();$badC3SummaryGate.runs=@(@{variant='C';repeat=3;verdict='PASS';gates=@{event_loss='PASS';checkpoint='FAIL';archive='PASS';recovery='PASS'}})
try { Assert-NativeHistoricalC3SummarySample $badC3SummaryGate; throw 'failed_c3_summary_gate_accepted' }
catch { if ($_.Exception.Message -cne 'native_seed_gate_invalid') { throw } }
$badC3Result=$c3Result.Clone();$badC3Result.gates.event_loss='FAIL'
try { Assert-NativeHistoricalC3Result $badC3Result $c3State @('Security'); throw 'failed_c3_event_loss_accepted' }
catch { if ($_.Exception.Message -cne 'native_seed_gate_invalid') { throw } }
    $scopeContinuity=Assert-NativeOwnershipContinuity $ownersBefore (Get-NativeOwnershipManifest $stateDir)
    Assert ($scopeContinuity.prior_scopes_unchanged) 'same_path_scope_stable_across_restart'
    [IO.File]::WriteAllText((Join-Path $stateDir 'logs\Auth.log.scope'),'different-owner-from-copied-state')
    try { Assert-NativeOwnershipContinuity $ownersBefore (Get-NativeOwnershipManifest $stateDir); throw 'copied_scope_change_accepted' }
    catch { if ($_.Exception.Message -cne 'native_archive_ownership_changed') { throw } }
    try { Assert-NativeRestartContinuity $stateAfter $stateBefore @('Security'); throw 'checkpoint_regression_accepted' }
    catch { if ($_.Exception.Message -cne 'native_restart_checkpoint_regression') { throw } }

    $duplicateLine=($archive|ConvertTo-Json -Compress -Depth 8)+"`n"+($archive|ConvertTo-Json -Compress -Depth 8)+"`n"
    [IO.File]::WriteAllText((Join-Path $root 'logs\Auth.log'),$duplicateLine)
    try { Compare-NativeStateInterval $state $root 'Security' $expected $expectedHash 100 106; throw 'duplicate_archive_accepted' }
    catch { if ($_.Exception.Message -cne 'native_archive_interval_mismatch') { throw } }
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force
    if ($runDir -and (Test-Path -LiteralPath $runDir)) { Remove-Item -LiteralPath $runDir -Recurse -Force }
}
Write-Output "$script:AssertionCount synthetic checkpoint assertions plus read-only Windows System API assertions passed"

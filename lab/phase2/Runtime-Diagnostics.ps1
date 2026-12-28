# Shared event source contract of the pinned baseline and candidate SourceProtocol.rs.
function Get-BenchmarkProvider([string]$Channel, [int]$Id) {
    switch -CaseSensitive ($Channel) {
        'Security' { if ($Id -in 4624,4625,4648,4688,4689,4740,4768,4769,4771,4776,4778,4779,5156) { 'Microsoft-Windows-Security-Auditing' } }
        'System' { if ($Id -in 7036,7045) { 'Service Control Manager' } }
        'Microsoft-Windows-Sysmon/Operational' { if ($Id -in 1,3,5,22) { 'Microsoft-Windows-Sysmon' } }
        'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational' { if ($Id -eq 1149) { 'Microsoft-Windows-TerminalServices-RemoteConnectionManager' } }
        'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' { if ($Id -in 21..25) { 'Microsoft-Windows-TerminalServices-LocalSessionManager' } }
    }
}

function Assert-BenchmarkAgentIdle {
    $names = @('crystal-agent','phase2_runtime_probe','phase2_inventory_probe','phase2_recovery_diagnostic_probe','phase2_native_acceptance_probe')
    if (Get-Process -ErrorAction Stop | Where-Object ProcessName -In $names) {
        throw 'other_agent_process'
    }
    $serviceErrors = @()
    $service = Get-Service -Name CrystaLAgent -ErrorAction SilentlyContinue -ErrorVariable serviceErrors
    if (@($serviceErrors | Where-Object FullyQualifiedErrorId -NotLike 'NoServiceFoundForGivenName,*').Count) {
        throw 'agent_service_state_unavailable'
    }
    if ($service -and $service.Status -ne 'Stopped') { throw 'other_agent_service' }
}

function Get-BenchmarkRetentionCheck([DateTimeOffset]$Oldest, [DateTimeOffset]$Now, [int]$Days) {
    # Allow the two 240-second watchdogs plus preflight/audit time for this trial.
    return ($Oldest -ge $Now.AddMinutes(10).AddDays(-$Days) -and $Oldest -le $Now)
}

function Get-BenchmarkRecoveryGate($Collectors, [bool]$AppendPending) {
    # The historical gate includes every collector, not only fixture channels.
    if ($AppendPending -or @($Collectors.Values | Where-Object { $_['last_error'] -or $_['consecutive_failures'] -gt 0 }).Count) {
        return 'FAIL'
    }
    return 'PASS'
}

function Test-BenchmarkAcceptanceSample([string]$Mode, [bool]$AcceptanceSample) {
    return $Mode -ceq 'abc' -and $AcceptanceSample
}

function Get-BenchmarkFailureCode($ErrorRecord) {
    $allowed = @('invalid_fixture_manifest','invalid_fixture_selector','fixture_xml_limit','fixture_record_count',
        'fixture_record_id_duplicate','fixture_unsupported_event','fixture_provider_mismatch','fixture_event_time_invalid',
        'fixture_changed','approved_subset_changed','additional_matching_records','fixture_retention_insufficient','other_agent_process','other_agent_service','agent_service_state_unavailable',
        'native_selector_count_invalid','native_selector_invalid','native_selector_unsupported','native_channel_duplicate',
        'native_run_root_exists_preserve_evidence','approved_state_missing','approved_state_reparse_point','runtime_state_copy_missing',
        'native_checkpoint_seed_required','native_retention_gap','native_source_metadata_unavailable','native_source_metadata_invalid',
        'native_source_metadata_incomplete','native_source_high_water_unavailable','native_source_path_unavailable','native_source_path_unexpanded','native_source_path_invalid','native_source_disabled','native_executable_path_mismatch',
        'native_state_copy_integrity_mismatch','native_initial_record_duplicate','native_initial_record_missing','native_initial_record_modified',
        'native_state_path_invalid','native_state_path_not_fresh','native_state_path_unavailable',
        'native_archive_ownership_invalid','native_archive_ownership_missing','native_archive_ownership_changed',
        'native_restart_checkpoint_regression','native_restart_cursor_invalid',
        'native_historical_c3_changed','preparation_artifact_missing','native_regression_timeout','native_regression_gate_failed',
        'native_seed_summary_invalid','native_seed_replay_evidence_rejected','native_seed_checkpoint_evidence_missing',
        'native_seed_checkpoint_evidence_invalid','native_seed_receipt_timeout','native_seed_receipt_audit_invalid',
        'native_seed_receipt_audit_failed','native_retention_authorization_invalid','native_retention_authorization_exceeded',
        'native_event_time_in_future','native_event_time_invalid','native_target_record_invalid','native_source_checkpoint_ahead',
        'native_checkpoint_overshoot_unverified','native_checkpoint_window_invalid','native_query_timeout','native_query_access_denied','native_source_query_timeout',
        'native_source_access_denied','native_source_metadata_timeout','native_child_start_failed','native_child_output_limit',
        'native_receipt_timeout','native_output_acl_not_private','native_probe_timeout','native_privacy_hash_timeout',
        'native_probe_artifact_changed','native_boundary_or_probe_changed',
        'native_approved_live_seed_not_found','native_operator_authorization_not_given',
        'native_operator_authorization_invalid','native_child_result_invalid','native_child_timeout',
        'native_seed_summary_invalid','native_seed_result_invalid','native_seed_gate_invalid','native_seed_cursor_invalid','native_seed_state_changed',
        'native_seed_manifest_hash_invalid',
        'artifact_manifest_file_set_mismatch',
        'native_summary_missing','native_acceptance_not_pass','native_summary_exit_mismatch','wrong_vm','powershell_version','node_version',
        'preparation_manifest_invalid','preparation_checksum_mismatch','approved_manifest_hash_mismatch',
        'native_interval_invalid','native_query_failed','native_interval_resource_limit','native_query_identity_invalid',
        'native_query_record_type_invalid','native_query_record_keys_invalid','native_query_record_missing_key',
        'native_provider_mismatch','native_event_identity_mismatch','native_duplicate_record_id','native_probe_summary_missing',
        'native_privacy_hash_failed',
        'native_checkpoint_invalid','native_xml_invalid','native_event_identity_missing','native_event_identity_invalid',
        'native_store_key_invalid','native_state_resource_limit',
        'native_probe_not_pass','native_checkpoint_regression','native_source_generation_changed','native_retention_gap',
        'native_current_run_query_missing','native_raw_interval_mismatch','native_normalized_interval_mismatch',
        'native_archive_resource_limit','native_archive_record_invalid','native_archive_interval_mismatch',
        'native_archive_pending','native_receipt_audit_failed','native_positive_event_observation_missing',
        'artifact_hash_mismatch','invalid_diagnostic_probe_arguments','runtime_watchdog','collector_runtime_exit','recovery_watchdog','recovery_runtime_exit',
        'probe_summary_missing','fixture_archive_limit','inventory_gate_protocol_error','inventory_gate_protocol_mismatch')
    $reason = $ErrorRecord.Exception.Message
    if ($reason -cin $allowed) { return $reason }
    # Native descriptions and PowerShell messages may contain host data.
    return 'stage_exception'
}

function Get-BenchmarkSafeExceptionDiagnostic($ErrorRecord,[string]$Stage) {
    $scriptName = $null
    if ($ErrorRecord.InvocationInfo.ScriptName) { $scriptName = [IO.Path]::GetFileName($ErrorRecord.InvocationInfo.ScriptName) }
    return @{stage=$Stage;exception_type=$ErrorRecord.Exception.GetType().FullName
        error_id=[string]$ErrorRecord.FullyQualifiedErrorId
        source_line=[int]$ErrorRecord.InvocationInfo.ScriptLineNumber
        source_file=$scriptName}
}

function Get-BenchmarkCollectorDiagnostic([string]$Id, $Health) {
    $reason = [string]$Health['reason']
    $status = [string]$Health['status']
    $category = switch -CaseSensitive ($reason) {
        { $_ -cin 'query_succeeded','recovered' } { 'healthy_query' }
        'query_failed' { 'query_failure_undifferentiated' }
        { $_ -cin 'channel_absent','channel_disabled','access_denied' } { 'source_availability' }
        { $_ -cin 'invalid_source_identity','invalid_source_time','source_generation_changed','possible_source_gap' } { 'source_identity' }
        'archive_error' { 'archive_write' }
        'privacy_validation' { 'privacy_validation' }
        'collection_error' { 'other_collection' }
        default { 'unknown' }
    }
    if ($category -eq 'unknown') { $reason = 'unknown' }
    if ($status -cnotin 'healthy','degraded','unknown') { $status = 'unknown' }
    # Only UTC times and numbers survive this boundary, never last_error or arbitrary text.
    $parseTime = {
        param($Value)
        $stamp = [DateTimeOffset]::MinValue
        if ($Value -and [DateTimeOffset]::TryParse([string]$Value,[ref]$stamp)) { $stamp.ToUniversalTime().ToString('o') }
    }
    return @{
        source=$Id; status=$status; reason=$reason; category=$category
        consecutive_failures=[long]$Health['consecutive_failures']; last_error_present=[bool]$Health['last_error']
        checkpoint=[long]$Health['checkpoint_position']; last_success=(& $parseTime $Health['last_success'])
        retry_at=(& $parseTime $Health['retry_at'])
    }
}

function Get-BenchmarkStderrDiagnostic([string]$Path) {
    if (!(Test-Path -LiteralPath $Path -PathType Leaf)) { return @{ kind='missing'; bytes=$null } }
    $bytes = (Get-Item -LiteralPath $Path).Length
    $kind = if ($bytes -eq 0) { 'empty' }
    elseif ($bytes -gt 65536) { 'unclassified_size_limit' }
    else {
        $message = [IO.File]::ReadAllText($Path)
        if ($message -match 'storage writer failed; agent stopped for recovery|state writer already active or lock unavailable|open writer lock:|state capacity exceeded; evidence preserved') { 'storage_writer' }
        elseif ($message -match 'archive writer already active|archive resource limit exceeded|corrupt archive record; evidence preserved|incomplete archive without append journal; evidence preserved') { 'archive_integrity_or_writer' }
        elseif ($message -match 'collector command interrupted by service shutdown') { 'collector_shutdown_overlap' }
        elseif ($message -match 'fixture terminal checkpoint not observed|monitor failed') { 'probe_monitor' }
        else { 'unclassified' }
    }
    return @{ kind=$kind; bytes=$bytes }
}

function Get-RecoveryTimingEvidence($Summary, $Audit) {
    $started = [DateTimeOffset]::Parse($Summary.started_at)
    $observed = [DateTimeOffset]::Parse($Summary.fixture_completed_at)
    return @(foreach ($health in $Audit.collector_health) {
        if ($health.retry_at) {
            $retry = [DateTimeOffset]::Parse($health.retry_at)
            $possibleRejection = $retry.AddSeconds(-30)
            @{
                source=$health.source; retry_due_at_stop=($retry -le $observed)
                retry_minus_stop_ms=[math]::Round(($retry - $observed).TotalMilliseconds,3)
                # One rejection in this process records a 30-second retry. This is inferred.
                inferred_rejection_minus_stop_ms=if ($health.consecutive_failures -eq 1 -and $possibleRejection -ge $started) {
                    [math]::Round(($possibleRejection - $observed).TotalMilliseconds,3)
                }
            }
        }
    })
}

#Requires -Version 7.5
param(
    [Parameter(Mandatory)][string]$RunRoot,
    [Parameter(Mandatory)][string]$StateDirectory,
    [Parameter(Mandatory)][string]$ApprovedManifest,
    [Parameter(Mandatory)][string]$ApprovedManifestSha256,
    [Parameter(Mandatory)][string]$NativeProbe,
    [Parameter(Mandatory)][string]$NativeProbeSha256,
    [Parameter(Mandatory)][string]$ReceiptAudit,
    [Parameter(Mandatory)][string]$ReceiptAuditSha256,
    [Parameter(Mandatory)][string]$LabApproved,
    [int]$AuthorizedRetentionMaximumDays = 433,
    [string]$SeedRunSummarySha256 = '',
    [string]$SeedSampleResultSha256 = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Lab-Common.ps1')
. (Join-Path $PSScriptRoot 'Event-Fixture-Reference.ps1')
. (Join-Path $PSScriptRoot 'Runtime-Diagnostics.ps1')
. (Join-Path $PSScriptRoot 'Native-Checkpoint-Policy.ps1')

if ($LabApproved -cne 'KIEMTRA04') { Write-Output '{"verdict":"HOLD","reason":"approved_lab_identity_required"}'; exit 2 }
Assert-BenchmarkAgentIdle
$manifestPath = Assert-LocalArtifact $ApprovedManifest $ApprovedManifestSha256
$probePath = Assert-LocalArtifact $NativeProbe $NativeProbeSha256
$receiptPath = Assert-LocalArtifact $ReceiptAudit $ReceiptAuditSha256
foreach ($seedHash in @($SeedRunSummarySha256,$SeedSampleResultSha256)) {
    if ($seedHash -and $seedHash -notmatch '^[a-fA-F0-9]{64}$') { throw 'native_seed_manifest_hash_invalid' }
}
$manifest = [IO.File]::ReadAllText($manifestPath) | ConvertFrom-Json -AsHashtable
if (!$manifest.channels -or $manifest.channels.Count -lt 1 -or $manifest.channels.Count -gt 4) { throw 'native_selector_count_invalid' }
$selectors = @{}
foreach ($row in $manifest.channels) {
    $channel = [string]$row.channel
    $ids = @($row.event_ids | ForEach-Object { [int]$_ } | Sort-Object -Unique)
    if (!$channel -or !$ids.Count -or $ids.Count -gt 16) { throw 'native_selector_invalid' }
    foreach ($id in $ids) { if (!(Get-BenchmarkProvider $channel $id)) { throw 'native_selector_unsupported' } }
    if ($selectors.ContainsKey($channel)) { throw 'native_channel_duplicate' }
    $selectors[$channel] = $ids
}
$workloadPreflight = Get-NativeWorkloadAssessment $selectors $AuthorizedRetentionMaximumDays
$root = [IO.Path]::GetFullPath($RunRoot)
if (Test-Path -LiteralPath $root) { throw 'native_run_root_exists_preserve_evidence' }
New-Item -ItemType Directory -Path $root | Out-Null
$null = Assert-NativeOutputAcl $root
$stateDir = Assert-NativeFreshStateDirectory $StateDirectory $root
$stateParent = Split-Path -Parent $stateDir
New-Item -ItemType Directory -Path $stateParent -ErrorAction Stop | Out-Null
$statePath = Join-Path $stateDir 'pbra.json'
if (Test-Path -LiteralPath $statePath) { throw 'native_state_path_not_fresh' }
$eventsPath = Join-Path $root 'events.yaml'
$eventLines = [Collections.Generic.List[string]]::new()
$eventLines.Add('groups:')
$index = 0
foreach ($channel in @($selectors.Keys | Sort-Object)) {
    $index++
    $ids = $selectors[$channel] -join ','
    $eventLines.Add("  - name: native_acceptance_$index")
    $eventLines.Add('    category: process')
    $eventLines.Add("    channel: $channel")
    $eventLines.Add("    event_ids: [$ids]")
}
[IO.File]::WriteAllLines($eventsPath, $eventLines, [Text.UTF8Encoding]::new($false))
$envPath = Join-Path $root 'native.env'
[IO.File]::WriteAllText($envPath, '', [Text.UTF8Encoding]::new($false))
$oldEnv = @{}
foreach ($name in @('PBRA_DATA_DIR','PBRA_EVENTS_FILE','PBRA_ENV_FILE','PBRA_LOG_DIR','PBRA_RULES_FILE','PBRA_SNAPSHOT_SECONDS','PBRA_QUEUE_SIZE','PBRA_COLLECT_CMDLINE','PBRA_NORM_RETENTION_DAYS','PATH')) { $oldEnv[$name] = [Environment]::GetEnvironmentVariable($name,'Process') }
$system32 = Join-Path $env:SystemRoot 'System32'
$windowsPowerShell = Join-Path $system32 'WindowsPowerShell\v1.0'
$nodeCommand = Get-Command node.exe -CommandType Application -ErrorAction Stop
$nodeDirectory = Split-Path -Parent $nodeCommand.Source
$env:PATH = @($system32,$windowsPowerShell,$nodeDirectory) -join [IO.Path]::PathSeparator
$nativeCommandPaths = @{
    wevtutil = Assert-NativeCommandResolution 'wevtutil.exe' (Join-Path $system32 'wevtutil.exe')
    powershell = Assert-NativeCommandResolution 'powershell.exe' (Join-Path $windowsPowerShell 'powershell.exe')
    node = Assert-NativeCommandResolution 'node.exe' $nodeCommand.Source
}
$env:PBRA_DATA_DIR = $stateDir
$env:PBRA_EVENTS_FILE = $eventsPath
$env:PBRA_ENV_FILE = $envPath
$env:PBRA_LOG_DIR = Join-Path $stateDir 'logs'
$env:PBRA_RULES_FILE = ''
$env:PBRA_SNAPSHOT_SECONDS = '86400'
$env:PBRA_QUEUE_SIZE = '64'
$env:PBRA_COLLECT_CMDLINE = 'false'
$env:PBRA_NORM_RETENTION_DAYS = [string]$workloadPreflight.required_normalized_retention_days

function Get-NativeBoundary([string]$Phase, [hashtable]$State) {
    $channels = [Collections.Generic.List[object]]::new()
    foreach ($channel in @($selectors.Keys | Sort-Object)) {
        $identity = Get-NativeSourceIdentity $channel
        Assert-NativeSourceEnabled $identity
        if ($null -eq $State -and $Phase -cne 'initial') { throw 'native_state_path_unavailable' }
        $initial = if ($null -eq $State) { [long]0 } else { Get-NativeCheckpoint $State $channel }
        if ($initial -lt 0) { throw 'native_checkpoint_seed_required' }
        $queryAfter = if ($null -eq $State) { [Math]::Max($initial,[long]($identity.oldest_record - 1)) } else { $initial }
        if ($null -ne $State -and $identity.oldest_record -gt ($queryAfter + 1)) { throw 'native_retention_gap' }
        if ($identity.high_water -lt $initial) { throw 'native_source_checkpoint_ahead' }
        $records = @(Get-NativeRecords $channel $selectors[$channel] $queryAfter $identity.high_water)
        $target = Get-NativeTargetCheckpoint $initial $records
        $channels.Add(@{
            channel=$channel; event_ids=@($selectors[$channel]); initial_checkpoint=$initial
            query_after_checkpoint=$queryAfter
            target_checkpoint=$target; initial_high_water=$identity.high_water
            initial_generation=$identity.generation; oldest_record=$identity.oldest_record
            source_record_count=$identity.record_count; source_enabled=$identity.enabled
            initial_expected=@($records | ForEach-Object { @{channel=$channel;record_id=$_.record_id;event_id=$_.event_id
                provider=$_.provider;event_time=$_.event_time;content_sha256=$_.content_sha256} })
        })
    }
    $workloadRows = [Collections.Generic.List[string]]::new()
    foreach ($item in $channels) {
        foreach ($record in $item.initial_expected) {
            $workloadRows.Add("$($record.channel)|$($record.record_id)|$($record.event_id)|$($record.provider)|$($record.content_sha256)")
        }
    }
    return @{schema=1;phase=$Phase;created_at=[DateTimeOffset]::UtcNow.ToString('o')
        workload_sha256=(Get-Sha256 ([Text.Encoding]::UTF8.GetBytes(($workloadRows.ToArray() -join "`n"))))
        normalized_retention_days=$workloadPreflight.required_normalized_retention_days;channels=$channels.ToArray()}
}

$script:NativeSampleStarted = $false
function Invoke-NativePhase([string]$Phase) {
    $state = $null
    if (Test-Path -LiteralPath $statePath -PathType Leaf) {
        $state = [IO.File]::ReadAllText($statePath) | ConvertFrom-Json -AsHashtable -Depth 100
    } elseif ($Phase -cne 'initial') { throw 'native_state_path_unavailable' }
    $boundary = Get-NativeBoundary $Phase $state
    $boundaryRecords = [Collections.Generic.List[object]]::new()
    foreach ($channelBoundary in $boundary.channels) {
        foreach ($record in $channelBoundary.initial_expected) { $boundaryRecords.Add($record) }
    }
    $boundaryRetention = Get-NativeRequiredRetentionDays $boundaryRecords.ToArray() $AuthorizedRetentionMaximumDays
    if ($boundaryRetention -gt $AuthorizedRetentionMaximumDays) { throw 'native_retention_authorization_exceeded' }
    $env:PBRA_NORM_RETENTION_DAYS = [string][Math]::Max([int]$workloadPreflight.required_normalized_retention_days,$boundaryRetention)
    $boundaryPath = Join-Path $root "$Phase-boundary.json"
    Write-LabResult $boundaryPath $boundary
    $boundaryHash = (Get-FileHash -LiteralPath $boundaryPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $probeHashBefore = (Get-FileHash -LiteralPath $probePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($probeHashBefore -cne $NativeProbeSha256.ToLowerInvariant()) { throw 'native_probe_artifact_changed' }
    $probeOut = Join-Path $root "$Phase-probe.stdout"
    $probeErr = Join-Path $root "$Phase-probe.stderr"
    $started = [DateTimeOffset]::UtcNow
    $script:NativeSampleStarted = $true
    $probeRun = Invoke-NativeBoundedProcess $probePath @($boundaryPath) 110 'native_probe_timeout'
    [IO.File]::WriteAllText($probeOut,$probeRun.stdout,[Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText($probeErr,$probeRun.stderr,[Text.UTF8Encoding]::new($false))
    if ((Get-FileHash -LiteralPath $boundaryPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $boundaryHash -or
        (Get-FileHash -LiteralPath $probePath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $probeHashBefore) {
        throw 'native_boundary_or_probe_changed'
    }
    $probeExit = $probeRun.exit_code
    $line = @($probeRun.stdout -split "`r?`n" | Where-Object { $_.StartsWith('phase2_native_probe_result=') })
    if ($line.Count -ne 1) { throw 'native_probe_summary_missing' }
    $probe = $line[0].Substring('phase2_native_probe_result='.Length) | ConvertFrom-Json -AsHashtable
    if ($probeExit -ne 0 -or !(Test-NativeProbeResult $probe $Phase $boundary)) {
        $script:NativeLastFailure = @{phase=$Phase;probe_exit=$probeExit;probe_verdict=[string]$probe.verdict
            runtime_returned=[bool]$probe.runtime_returned;boundary_reached=[bool]$probe.boundary_reached
            generation_stable=[bool]$probe.generation_stable;initialized_fresh_state=[bool]$probe.initialized_fresh_state
            channels=@($probe.channels | ForEach-Object { @{channel=[string]$_.channel;status=[string]$_.status
                reason=[string]$_.reason;final_checkpoint=$_.final_checkpoint;current_run_query_success=[bool]$_.current_run_query_success
                consecutive_failures=$_.consecutive_failures} })}
        throw 'native_probe_not_pass'
    }
    if (!(Test-Path -LiteralPath $statePath -PathType Leaf)) { throw 'native_state_path_unavailable' }
    $after = [IO.File]::ReadAllText($statePath) | ConvertFrom-Json -AsHashtable -Depth 100
    $channelResults = [Collections.Generic.List[object]]::new()
    foreach ($item in $boundary.channels) {
        if ([long]$item.target_checkpoint -gt [long]$item.initial_high_water) { throw 'native_checkpoint_invalid' }
        $channel = [string]$item.channel
        $finalCheckpoint = Get-NativeCheckpoint $after $channel
        $sourceAfter = Get-NativeSourceIdentity $channel
        Assert-NativeSourceEnabled $sourceAfter
        if ($sourceAfter.generation -cne $item.initial_generation) { throw 'native_source_generation_changed' }
        if ($Phase -ceq 'initial') {
            $overshoot = Assert-NativeFreshCheckpointWindow ([long]$item.initial_checkpoint) ([long]$item.initial_high_water) `
                ([long]$item.target_checkpoint) $finalCheckpoint ([long]$sourceAfter.high_water) ([long]$sourceAfter.oldest_record)
        } else {
            $overshoot = Assert-NativeCheckpointWindow ([long]$item.initial_checkpoint) ([long]$item.initial_high_water) `
                ([long]$item.target_checkpoint) $finalCheckpoint ([long]$sourceAfter.high_water) ([long]$sourceAfter.oldest_record)
        }
        $expected = @(Get-NativeRecords $channel $selectors[$channel] ([long]$item.query_after_checkpoint) $finalCheckpoint)
        $initialCheck = Assert-NativeInitialExpected $item.initial_expected $expected ([long]$item.initial_high_water)
        $sanitizedHashes = Get-NativeSanitizedHashes $probePath $root $Phase $channel $expected
        $store = Compare-NativeStateInterval $after $stateDir $channel $expected $sanitizedHashes `
            ([long]$item.query_after_checkpoint) $finalCheckpoint
        $probeChannel = @($probe.channels | Where-Object channel -CEQ $channel)
        if ($probeChannel.Count -ne 1 -or !$probeChannel[0].current_run_query_success) { throw 'native_current_run_query_missing' }
        $channelResults.Add(@{
            channel=$channel; initial_checkpoint=[long]$item.initial_checkpoint; initial_high_water=[long]$item.initial_high_water
            final_checkpoint=$finalCheckpoint; high_water_after=$sourceAfter.high_water
            oldest_record_after=$sourceAfter.oldest_record;record_count_after=$sourceAfter.record_count
            source_enabled_after=$sourceAfter.enabled
            checkpoint_overshoot=$overshoot
            initial_expected=$initialCheck
            expected_matching_records=$expected.Count; raw=$store.raw; normalized=$store.normalized; archive=$store.archive
            pending_after_boundary=@(Get-NativeRecords $channel $selectors[$channel] $finalCheckpoint $sourceAfter.high_water |
                ForEach-Object { @{record_id=$_.record_id;event_id=$_.event_id;content_sha256=$_.content_sha256} })
            source_generation_sha256=$sourceAfter.generation_sha256; accounting='PASS'
        })
    }
    $ownership = Get-NativeOwnershipManifest $stateDir
    if ($Phase -ceq 'initial' -and $channelResults.ToArray().Count -gt 0 -and
        ($channelResults | Measure-Object expected_matching_records -Sum).Sum -gt 0 -and $ownership.count -lt 1) {
        throw 'native_archive_ownership_missing'
    }
    return @{phase=$Phase;verdict='PASS';process_started_at=$started.ToString('o');process_elapsed_ms=$probe.elapsed_ms
        source_results=$channelResults.ToArray();probe=$probe;ownership=$ownership
        target_checkpoint_policy='highest independently verified matching event, or unchanged starting checkpoint when no matches'
        workload_sha256=$boundary.workload_sha256}
}

$phaseResults = @()
$oldestPrevious = $null
$script:NativeLastFailure = $null
try {
    $phaseResults += Invoke-NativePhase 'initial'
    $stateAfterInitial = [IO.File]::ReadAllText($statePath) | ConvertFrom-Json -AsHashtable -Depth 100
    $ownershipAfterInitial = Get-NativeOwnershipManifest $stateDir
    if (Test-Path -LiteralPath (Join-Path $stateDir 'archive-control\append.pending')) { throw 'native_archive_pending' }
    $phaseResults += Invoke-NativePhase 'post_restart'
    $current = [IO.File]::ReadAllText($statePath) | ConvertFrom-Json -AsHashtable -Depth 100
    $restartContinuity = Assert-NativeRestartContinuity $stateAfterInitial $current @($selectors.Keys)
    $ownershipContinuity = Assert-NativeOwnershipContinuity $ownershipAfterInitial (Get-NativeOwnershipManifest $stateDir)
    $total = ($phaseResults | ForEach-Object { $_.source_results } | Measure-Object expected_matching_records -Sum).Sum
    $appendPending = Test-Path -LiteralPath (Join-Path $stateDir 'archive-control\append.pending')
    if ($appendPending) { throw 'native_archive_pending' }
    $receiptOut = Join-Path $root 'receipt-audit.stdout'
    $nodePath = $nativeCommandPaths.node
    $receiptRun = Invoke-NativeBoundedProcess $nodePath @($receiptPath,$stateDir) 60 'native_receipt_timeout'
    [IO.File]::WriteAllText($receiptOut,$receiptRun.stdout,[Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText((Join-Path $root 'receipt-audit.stderr'),$receiptRun.stderr,[Text.UTF8Encoding]::new($false))
    $receiptExit = $receiptRun.exit_code
    try { $receiptSummary = $receiptRun.stdout | ConvertFrom-Json -AsHashtable } catch { throw 'native_receipt_audit_failed' }
    if ($receiptExit -ne 0 -or !(Test-NativeReceiptSummary $receiptSummary)) { throw 'native_receipt_audit_failed' }
    if ($total -le 0) { throw 'native_positive_event_observation_missing' }
    $summary = @{schema=1;verdict='PASS';acceptance_sample=$true;phases=$phaseResults
        positive_matching_records=$total;receipt_exit=$receiptExit;archive_pending=$false
        normalized_retention_days=[int]$env:PBRA_NORM_RETENTION_DAYS
        workload_preflight=@{matching_record_count=$workloadPreflight.matching_record_count
            oldest_matching_age_days=$workloadPreflight.oldest_matching_age_days
            workload_sha256=$workloadPreflight.workload_sha256
            authorized_maximum_days=$workloadPreflight.authorized_maximum_days}
        state_directory_sha256=(Get-Sha256 ([Text.Encoding]::UTF8.GetBytes($stateDir)))
        state_initialized_by_production_agent=$true;same_state_directory_across_restart=$true
        restart_checkpoint_continuity=$restartContinuity;archive_ownership_continuity=$ownershipContinuity
        receipt_summary=$receiptSummary
        seed_run_summary_sha256=$SeedRunSummarySha256.ToLowerInvariant()
        seed_sample_result_sha256=$SeedSampleResultSha256.ToLowerInvariant()
        native_executable_paths=$nativeCommandPaths
        event_xml_retained_in_protected_runtime_state=$true;raw_event_xml_in_summary=$false}
    Write-LabResult (Join-Path $root 'native-acceptance-summary.json') $summary
    $summary | ConvertTo-Json -Depth 8 -Compress
} catch {
    $failure = $_
    $reason = Get-BenchmarkFailureCode $failure
    $failCodes = @('native_probe_not_pass','native_probe_summary_missing','native_checkpoint_regression','native_restart_checkpoint_regression',
        'native_checkpoint_window_invalid','native_checkpoint_overshoot_unverified','native_initial_record_duplicate',
        'native_initial_record_missing','native_initial_record_modified','native_raw_interval_mismatch',
        'native_normalized_interval_mismatch','native_archive_interval_mismatch','native_archive_pending',
        'native_receipt_audit_failed','native_current_run_query_missing','native_source_generation_changed',
        'native_archive_ownership_changed','native_archive_ownership_missing')
    $verdict = if ($script:NativeSampleStarted -and $reason -cin $failCodes) { 'FAIL' } else { 'HOLD' }
    $summary = @{schema=1;verdict=$verdict;acceptance_sample=$false;completed_phases=$phaseResults
        reason=$reason;diagnostic=(Get-BenchmarkSafeExceptionDiagnostic $failure 'native_acceptance')
        probe_diagnostic=$script:NativeLastFailure
        raw_event_xml_in_summary=$false}
    Write-LabResult (Join-Path $root 'native-acceptance-summary.json') $summary
    $summary | ConvertTo-Json -Depth 8 -Compress
    exit 2
} finally {
    foreach ($name in $oldEnv.Keys) {
        if ($null -eq $oldEnv[$name]) { Remove-Item "Env:$name" -ErrorAction SilentlyContinue }
        else { [Environment]::SetEnvironmentVariable($name,$oldEnv[$name],'Process') }
    }
}

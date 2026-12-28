#Requires -Version 7.5
param(
    [Parameter(Mandatory)][string]$WorkRoot,
    [Parameter(Mandatory)][string]$FixtureManifest,
    [Parameter(Mandatory)][string]$FixtureSha256,
    [Parameter(Mandatory)][string]$BaselineProbe,
    [Parameter(Mandatory)][string]$BaselineSha256,
    [Parameter(Mandatory)][string]$CandidateProbe,
    [Parameter(Mandatory)][string]$CandidateSha256,
    [Parameter(Mandatory)][string]$InventoryProbe,
    [Parameter(Mandatory)][string]$InventorySha256,
    [Parameter(Mandatory)][string]$ReceiptAudit,
    [Parameter(Mandatory)][string]$ReceiptAuditSha256,
    [Parameter(Mandatory)][string]$InventoryContract,
    [Parameter(Mandatory)][string]$InventoryContractSha256,
    [Parameter(Mandatory)][string]$InventoryReference,
    [Parameter(Mandatory)][string]$InventoryReferenceSha256,
    [Parameter(Mandatory)][string]$InventoryCoverageReport,
    [Parameter(Mandatory)][string]$InventoryCoverageSha256,
    [ValidateSet('strict','scoped-inventory-v1')][string]$InventoryPolicy = 'strict',
    [ValidateRange(1,3650)][int]$NormalizedRetentionDays = 30,
    [switch]$DiagnosticBaselineAOnce,
    [string]$DiagnosticRetryProbe,
    [string]$DiagnosticRetryProbeSha256,
    [string]$ReplayShim,
    [string]$ReplayShimSha256,
    [switch]$LabApproved
)
. (Join-Path $PSScriptRoot 'Lab-Common.ps1')
. (Join-Path $PSScriptRoot 'Event-Fixture-Reference.ps1')
. (Join-Path $PSScriptRoot 'Runtime-Diagnostics.ps1')
. (Join-Path $PSScriptRoot 'Replay-Fixture.ps1')
if (!$LabApproved) { Write-Output '{"verdict":"HOLD","reason":"lab_approval_required"}'; exit 2 }
$preflightStage = 'artifacts'
$fixtureAudits = [Collections.Generic.List[object]]::new()
try {
$retryProbe = $null
$replayMode = [bool]($ReplayShim -or $ReplayShimSha256)
if ($replayMode -and (!$ReplayShim -or !$ReplayShimSha256 -or $DiagnosticBaselineAOnce -or $DiagnosticRetryProbe)) {
    throw 'invalid_replay_arguments'
}
if ($DiagnosticRetryProbe -or $DiagnosticRetryProbeSha256) {
    if (!$DiagnosticBaselineAOnce -or !$DiagnosticRetryProbe -or !$DiagnosticRetryProbeSha256) { throw 'invalid_diagnostic_probe_arguments' }
    $retryProbe = Assert-LocalArtifact $DiagnosticRetryProbe $DiagnosticRetryProbeSha256
}
$baseline = Assert-LocalArtifact $BaselineProbe $BaselineSha256
$candidate = Assert-LocalArtifact $CandidateProbe $CandidateSha256
$inventory = Assert-LocalArtifact $InventoryProbe $InventorySha256
$manifestPath = Assert-LocalArtifact $FixtureManifest $FixtureSha256
$replayAdapter = if ($replayMode) { Assert-LocalArtifact $ReplayShim $ReplayShimSha256 }
$auditPath = Assert-LocalArtifact $ReceiptAudit $ReceiptAuditSha256
$contract = Assert-LocalArtifact $InventoryContract $InventoryContractSha256
$reference = Assert-LocalArtifact $InventoryReference $InventoryReferenceSha256
$coverageReport = Assert-LocalArtifact $InventoryCoverageReport $InventoryCoverageSha256
$preflightStage = 'inventory_reference'
$approvedInventory = Invoke-InventoryBenchmarkGate $contract $reference $coverageReport $InventoryCoverageSha256 -Policy $InventoryPolicy
if ($approvedInventory.verdict -ne 'PASS') {
    $approvedInventory | ConvertTo-Json -Depth 15
    if ($approvedInventory.verdict -eq 'FAIL') { exit 1 }
    exit 2
}
$preflightStage = 'fixture_manifest'
$fixture = [IO.File]::ReadAllText($manifestPath) | ConvertFrom-Json -AsHashtable
if (!$fixture.approval_reference -or !$fixture.channels.Count -or $fixture.channels.Count -gt 4 -or
    @($fixture.channels.channel | Sort-Object -Unique).Count -ne $fixture.channels.Count) { throw 'invalid_fixture_manifest' }
$replayValidation = $null
if ($replayMode) {
    $preflightStage = 'immutable_replay_fixture'
    $replayValidation = Read-ReplayFixture $manifestPath $FixtureSha256
    foreach ($probe in @($baseline,$candidate)) {
        if ([IO.Path]::GetFileName($probe) -cne 'phase2_runtime_replay_probe.exe') { throw 'replay_probe_identity_invalid' }
    }
}
$preflightStage = 'agent_isolation'
Assert-BenchmarkAgentIdle
$preflightStage = 'event_sources_and_retention'
if ($replayMode) {
    $fixturePreflight = @(foreach ($source in $fixture.channels) {
        $oldest = Convert-InventoryTime $source.oldest_event_time
        if (!(Get-BenchmarkRetentionCheck $oldest ([DateTimeOffset]::UtcNow) $NormalizedRetentionDays)) {
            throw 'fixture_retention_insufficient'
        }
        @{ source=$source.channel; count=$source.record_ids.Count; oldest=$oldest }
    })
} else {
    $fixturePreflight = @(foreach ($source in $fixture.channels) {
        $actual = Read-FixtureChannel $source.channel $source.event_ids -CheckBenchmarkContract
        $audit = Compare-FixtureChannel $source $actual
        $fixtureAudits.Add($audit)
        if (!$audit.pinned_subset_matches) { throw 'approved_subset_changed' }
        if (!$audit.full_source_matches) { throw 'additional_matching_records' }
        if (!(Get-BenchmarkRetentionCheck $actual.oldest_event_time ([DateTimeOffset]::UtcNow) $NormalizedRetentionDays)) {
            throw 'fixture_retention_insufficient'
        }
        @{ source=$source.channel; count=$actual.record_ids.Count; oldest=$actual.oldest_event_time }
    })
}
} catch {
    @{ verdict='HOLD'; phase='preflight'; stage=$preflightStage; reason=(Get-BenchmarkFailureCode $_)
        fixture_audit=@($fixtureAudits) } | ConvertTo-Json -Depth 8 -Compress
    exit 2
}
$trialPrefix = if ($DiagnosticBaselineAOnce) { 'diagnostic-a-' } elseif ($replayMode) { 'replay-abc-' } else { 'abc-' }
$trial = New-LabDirectory $WorkRoot ($trialPrefix + [Guid]::NewGuid().ToString('N'))
$fixtureCopy = Join-Path $trial 'fixture-manifest.json'
[IO.File]::Copy($manifestPath, $fixtureCopy)
if ((Get-FileHash -LiteralPath $fixtureCopy -Algorithm SHA256).Hash -ine $FixtureSha256) { throw 'fixture_copy_hash_mismatch' }
$recoveryFixturePath = $null
$recoveryFixture = $null
$recoveryFixtureSha256 = $null
if ($replayMode) {
    $recoveryFixturePath = Join-Path $trial 'recovery-replay-fixture.json'
    $recoveryCreated = New-ReplayRecoveryFixture $fixture $recoveryFixturePath
    $recoveryFixtureSha256 = $recoveryCreated.sha256
    $recoveryFixture = Read-ReplayRecoveryFixture $recoveryFixturePath $recoveryFixtureSha256 $fixture
}
$fixtureGuard = if ($replayMode) {
    try { [IO.File]::Open($fixtureCopy,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read) }
    catch { throw 'fixture_read_lock_unavailable' }
}
$recoveryFixtureGuard = if ($replayMode) {
    try { [IO.File]::Open($recoveryFixturePath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read) }
    catch { throw 'recovery_fixture_read_lock_unavailable' }
}
$events = Join-Path $trial 'events.yaml'
$envFile = Join-Path $trial 'lab.env'
$env:PBRA_EVENTS_FILE = $events
$env:PBRA_ENV_FILE = $envFile
$env:PBRA_LOG_FALLBACK_DIRS = ''
$env:PBRA_COLLECT_CMDLINE = 'false'
$env:PBRA_SNAPSHOT_SECONDS = '86400'
$env:PBRA_RULES_FILE = ''
$env:PBRA_QUEUE_SIZE = '1024'
$env:PBRA_RAW_RETENTION_DAYS = '14'
$env:PBRA_NORM_RETENTION_DAYS = [string]$NormalizedRetentionDays
$env:PBRA_RESOLVED_RETENTION_DAYS = '90'
[IO.File]::WriteAllText($envFile, '')
$yaml = [Collections.Generic.List[string]]::new()
$yaml.Add('groups:')
$i = 0
foreach ($source in $fixture.channels) {
    $i++
    $yaml.Add("  - name: phase2_fixture_$i")
    $yaml.Add('    category: process')
    $yaml.Add('    channel: ' + $source.channel)
    $yaml.Add('    event_ids: [' + ($source.event_ids -join ', ') + ']')
}
[IO.File]::WriteAllLines($events, $yaml)

function Confirm-FrozenFixture {
    if ($replayMode) {
        try {
            $null = Read-ReplayFixture $fixtureCopy $FixtureSha256
            if ((Get-FileHash -LiteralPath $fixtureCopy -Algorithm SHA256).Hash -ine $FixtureSha256) { return $false }
            $null = Assert-LocalArtifact $fixtureCopy $FixtureSha256
            $null = Read-ReplayRecoveryFixture $recoveryFixturePath $recoveryFixtureSha256 $fixture
            if ((Get-FileHash -LiteralPath $recoveryFixturePath -Algorithm SHA256).Hash -ine $recoveryFixtureSha256) { return $false }
            return $true
        }
        catch { return $false }
    }
    foreach ($source in $fixture.channels) {
        $actual = Read-FixtureChannel $source.channel $source.event_ids
        if ($actual.xml_sha256 -cne $source.xml_sha256 -or
            ($actual.record_ids -join ',') -cne ($source.record_ids -join ',')) { return $false }
    }
    return $true
}

function Parse-ProcessSummary($Output, [string]$Prefix) {
    $matching = @(Get-Content -LiteralPath $Output | Where-Object { $_.StartsWith($Prefix) })
    if ($matching.Count -ne 1) { throw 'probe_summary_missing' }
    return $matching[0].Substring($Prefix.Length) | ConvertFrom-Json -AsHashtable -DateKind String
}

function Read-RunAudit($Data, [hashtable]$Trace, [string]$Phase, $AuditFixture = $fixture) {
    $Trace.stage = $Phase + '_state_audit'
    $state = Get-Content -LiteralPath (Join-Path $Data 'pbra.json') -Raw | ConvertFrom-Json -AsHashtable -Depth 100 -DateKind String
    $Trace.stage = $Phase + '_archive_audit'
    $logs = Get-ChildItem (Join-Path $Data 'logs') -File |
        Where-Object { $_.Name -match '^(Auth|Network|Sysmon)(\.[0-9]{6})?\.log$' }
    $archiveRecords = foreach ($log in $logs) {
        if ($log.Length -gt 32MB) { throw 'fixture_archive_limit' }
        Get-Content -LiteralPath $log.FullName | ForEach-Object {
            $row = $_ | ConvertFrom-Json -AsHashtable -Depth 100
            if ($row.source -cin $fixture.channels.channel) { $row }
        }
    }
    $keys = @()
    foreach ($channel in $AuditFixture.channels) {
        $name = $channel.channel
        $current = $state.checkpoints[$name].record_id
        $health = $state.collectors[$name]
        $raw = @($state.raw_events | Where-Object { $_.envelope.source -ceq $name })
        $normalized = @($state.analyzed_events | ForEach-Object { $_.data.normalized } | Where-Object { $_.source -ceq $name })
        $archived = @($archiveRecords | Where-Object { $_.source -ceq $name })
        $expectedIds = $channel.record_ids -join ','
        $parsedRaw = @($raw | ForEach-Object { [long]($_.envelope.source_event_key -split '\|')[-1] } | Sort-Object)
        $parsedNormalized = @($normalized | ForEach-Object { [long]($_.source_event_key -split '\|')[-1] } | Sort-Object)
        $parsedArchive = @($archived | ForEach-Object { [long]($_.normalized.source_event_key -split '\|')[-1] } | Sort-Object)
        $keys += @{
            channel=$name; checkpoint=$current; expected=$channel.record_ids.Count
            raw_count=$raw.Count; normalized_count=$normalized.Count; archived_count=$archived.Count
            event_gate=if (($parsedRaw -join ',') -ceq $expectedIds -and ($parsedNormalized -join ',') -ceq $expectedIds -and
                ($parsedArchive -join ',') -ceq $expectedIds -and $health.committed_events -eq $channel.record_ids.Count -and
                !(@($raw | Where-Object { !$_.processed -or !$_.archive_written }).Count)) {'PASS'} else {'FAIL'}
            checkpoint_gate=if ((Test-FixtureCheckpoint $current $channel.record_ids[-1]) -and $health.checkpoint_position -eq $current) {'PASS'} else {'FAIL'}
        }
    }
    $Trace.stage = $Phase + '_receipt_audit'
    $result = & node $auditPath $Data 2>$null
    $code = $LASTEXITCODE
    $audit = $result | ConvertFrom-Json -AsHashtable
    $archiveGate = if ($code -eq 0 -and $audit.allRecordsAgentCommitted -and
        !(@($audit.categories | Where-Object { $_.identicalDuplicates -ne 0 -or $_.pending -ne 0 -or $_.unverified -ne 0 }).Count)) {
        'PASS'
    } else {'FAIL'}
    $pending = Test-Path -LiteralPath (Join-Path $Data 'archive-control/append.pending')
    $recoveryGate = Get-BenchmarkRecoveryGate $state.collectors $pending
    $allowedSources = @($fixture.channels.channel) + @('snapshot','snapshot.process','snapshot.network')
    $health = @(foreach ($id in $state.collectors.Keys) {
        $name = if ($id -cin $allowedSources) { $id } else { 'other_source' }
        Get-BenchmarkCollectorDiagnostic $name $state.collectors[$id]
    })
    return @{
        channels=$keys; receipt_count=$audit.receiptCount; archive_total=($audit.categories.records | Measure-Object -Sum).Sum
        receipt_audit_exit=$code; append_pending=$pending; collector_health=$health
        gates=@{
            event_loss=(Get-Gate @($keys.event_gate)); checkpoint=(Get-Gate @($keys.checkpoint_gate))
            archive=$archiveGate; recovery=$recoveryGate
        }
    }
}

function Run-Configuration([string]$Variant, [int]$Repeat, [hashtable]$Trace) {
    $Trace.stage = 'trial_preflight'
    Assert-BenchmarkAgentIdle
    foreach ($entry in $fixturePreflight) {
        if (!(Get-BenchmarkRetentionCheck $entry.oldest ([DateTimeOffset]::UtcNow) $NormalizedRetentionDays)) {
            return @{ variant=$Variant; repeat=$Repeat; verdict='HOLD'; reason='fixture_retention_insufficient'; phase=$Trace.stage }
        }
    }
    if (!(Confirm-FrozenFixture)) { return @{ variant=$Variant; repeat=$Repeat; verdict='HOLD'; reason='fixture_changed' } }
    $Trace.stage = 'trial_setup'
    $dir = New-LabDirectory $trial "$Variant-$Repeat"
    $data = New-LabDirectory $dir 'state'
    $out = New-LabDirectory $dir 'export'
    $env:PBRA_DATA_DIR = $data
    $env:PBRA_LOG_DIR = Join-Path $data 'logs'
    [IO.File]::WriteAllText((Join-Path $data 'agent-id'), 'phase2-fixed-fixture')
    $binary = if ($Variant -eq 'A') { $baseline } else { $candidate }
    if ($replayMode) {
        $runtimeBin = New-LabDirectory $dir 'runtime-bin'
        $sourceBinaryHash = if ($Variant -eq 'A') { $BaselineSha256 } else { $CandidateSha256 }
        $runtimeCopy = Join-Path $runtimeBin 'phase2_runtime_replay_probe.exe'
        Copy-Item -LiteralPath $binary -Destination $runtimeCopy
        $shimCopy = Join-Path $runtimeBin 'wevtutil.exe'
        Copy-Item -LiteralPath $replayAdapter -Destination $shimCopy
        if ((Get-FileHash -LiteralPath $runtimeCopy -Algorithm SHA256).Hash -ine $sourceBinaryHash -or
            (Get-FileHash -LiteralPath $shimCopy -Algorithm SHA256).Hash -ine $ReplayShimSha256) {
            throw 'replay_runtime_copy_hash_mismatch'
        }
        $binary = $runtimeCopy
    }
    $runtimeOut = Join-Path $dir 'runtime.stdout'
    $Trace.stage = 'fresh_runtime'
    $marker = Join-Path $dir 'active.marker'
    $runtimeErr = Join-Path $dir 'runtime.stderr'
    $freshReplayAudit = $null
    if ($replayMode) {
        $freshReplayPath = Join-Path $dir 'replay-fresh.jsonl'
        $env:PBRA_REPLAY_FIXTURE = $fixtureCopy
        $env:PBRA_REPLAY_AUDIT_PATH = $freshReplayPath
        $freshMode = 'replay-fresh'
    } else { $freshMode = 'fresh' }
    $process = Start-LabProcess $binary @($fixtureCopy,$marker,$freshMode) $runtimeOut $runtimeErr
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $scan = $null
    $inventoryRun = $null
    try {
        do {
            if ($timer.Elapsed.TotalSeconds -gt 240) { throw 'runtime_watchdog' }
            if ($Variant -eq 'C' -and !$scan -and !$process.HasExited -and (Test-Path -LiteralPath $marker)) {
                $Trace.stage = 'inventory_launch'
                $scan = Start-InventoryScan $inventory $out
                $Trace.stage = 'fresh_runtime'
            }
            if ($scan -and !$inventoryRun) {
                $Trace.stage = 'inventory_completion'
                $inventoryRun = Complete-InventoryScan $scan -DeferContractValidation
                $Trace.stage = 'fresh_runtime'
            }
            if (!$process.HasExited -or ($scan -and !$inventoryRun)) { Start-Sleep -Milliseconds 25 }
        } until ($process.HasExited -and (!$scan -or $inventoryRun))
        $process.WaitForExit()
        $Trace.fresh_exit = $process.ExitCode
        if ($process.ExitCode -ne 0) { throw 'collector_runtime_exit' }
    } finally {
        if (!$process.HasExited) { $process.Kill(); $process.WaitForExit() }
        if ($scan -and !$scan.process.HasExited) { $scan.process.Kill($true); $scan.process.WaitForExit() }
        $Trace.fresh_stderr = Get-BenchmarkStderrDiagnostic $runtimeErr
    }
    $Trace.stage = 'fresh_summary'
    $runtime = Parse-ProcessSummary $runtimeOut 'phase2_runtime_result='
    if ($replayMode) {
        $Trace.stage = 'fresh_replay_audit'
        $freshReplayAudit = Test-ReplayQueryAudit $freshReplayPath $fixture fresh $shimCopy $ReplayShimSha256
    }
    $Trace.stage = 'fresh_audit'
    $before = Read-RunAudit $data $Trace 'fresh'
    $Trace.fresh_gates = $before.gates
    $Trace.stage = 'recovery_runtime'
    $recoveryOut = Join-Path $dir 'recovery.stdout'
    $recoveryErr = Join-Path $dir 'recovery.stderr'
    $recoveryReplayAudit = $null
    if ($replayMode) {
        $recoveryReplayPath = Join-Path $dir 'replay-recovery.jsonl'
        $env:PBRA_REPLAY_AUDIT_PATH = $recoveryReplayPath
        $env:PBRA_REPLAY_FIXTURE = $recoveryFixturePath
    }
    $recoveryExe = if ($retryProbe) { $retryProbe } else { $binary }
    $recoveryMode = if ($retryProbe) { 'diagnostic-observe-retry' } elseif ($replayMode) { 'replay-recovery' } else { 'recovery' }
    $recoveryExpectedPath = if ($replayMode) { $recoveryFixturePath } else { $fixtureCopy }
    $retry = Start-LabProcess $recoveryExe @($recoveryExpectedPath,(Join-Path $dir 'recovery.marker'),$recoveryMode) $recoveryOut $recoveryErr
    if (!$retry.WaitForExit(240000)) {
        $retry.Kill(); $retry.WaitForExit()
        $Trace.recovery_stderr = Get-BenchmarkStderrDiagnostic $recoveryErr
        throw 'recovery_watchdog'
    }
    $Trace.recovery_exit = $retry.ExitCode
    $Trace.recovery_stderr = Get-BenchmarkStderrDiagnostic $recoveryErr
    if ($retry.ExitCode -ne 0) { throw 'recovery_runtime_exit' }
    $Trace.stage = 'recovery_summary'
    $recoverySummary = Parse-ProcessSummary $recoveryOut 'phase2_runtime_result='
    $retryObservation = if ($retryProbe) { @(Parse-ProcessSummary $recoveryOut 'phase2_recovery_observation=') }
    if ($replayMode) {
        $Trace.stage = 'recovery_replay_audit'
        $recoveryReplayAudit = Test-ReplayQueryAudit $recoveryReplayPath $recoveryFixture recovery $shimCopy $ReplayShimSha256
    }
    $Trace.stage = 'recovery_audit'
    $after = Read-RunAudit $data $Trace 'recovery' $(if ($replayMode) { $recoveryFixture } else { $fixture })
    $Trace.stage = 'final_fixture_check'
    $gates = [ordered]@{
        event_loss=(Get-Gate @($before.gates.event_loss,$after.gates.event_loss))
        checkpoint=(Get-Gate @($before.gates.checkpoint,$after.gates.checkpoint))
        archive=(Get-Gate @($before.gates.archive,$after.gates.archive))
        recovery=(Get-Gate @($before.gates.recovery,$after.gates.recovery))
        frozen_fixture=if (Confirm-FrozenFixture) {'PASS'} else {'HOLD'}
        collector_measurement=if ($null -ne $runtime.resources.cpu_ms -and $runtime.resources.peak_bytes -gt 0 -and $runtime.runtime_ms -gt 0) {'PASS'} else {'HOLD'}
    }
    if ($replayMode) { $gates.replay_query_audit = Get-Gate @($freshReplayAudit.verdict,$recoveryReplayAudit.verdict) }
    $scanSummary = $null
    if ($Variant -eq 'C') {
        $Trace.stage = 'inventory_acceptance'
        $gates.inventory_overlap = 'HOLD'
        $gates.inventory_contract = 'HOLD'
        $gates.inventory_supported_sources = 'HOLD'
        $gates.inventory_resource_coverage = 'HOLD'
        $gates.inventory_workload = 'HOLD'
        $gates.inventory_fresh_sample = 'HOLD'
        if ($inventoryRun -and $inventoryRun.ContainsKey('export')) {
            foreach ($name in $inventoryRun.gates.Keys) { $gates["inventory_$name"] = $inventoryRun.gates[$name] }
            $validation = Invoke-InventoryBenchmarkGate $contract $reference $coverageReport $InventoryCoverageSha256 $inventoryRun.export $InventoryPolicy
            foreach ($name in $validation.gates.Keys) { $gates[$name] = $validation.gates[$name] }
            if ($validation.ContainsKey('snapshot_id') -and $validation.snapshot_id -cne $inventoryRun.snapshot_id) {
                $gates.inventory_contract = 'FAIL'
            }
            $collectionMs = $null
            if ($validation.ContainsKey('started_at') -and $gates.inventory_contract -eq 'PASS') {
                $started = Convert-InventoryTime $validation.started_at
                $ended = Convert-InventoryTime $validation.ended_at
                $collectionMs = ($ended - $started).TotalMilliseconds
                $overlap = $started -lt [DateTimeOffset]::Parse($runtime.fixture_completed_at) -and
                    $ended -gt [DateTimeOffset]::Parse($runtime.started_at)
                $gates.inventory_overlap = if ($overlap) {'PASS'} else {'HOLD'}
                if ($collectionMs -gt 15000) { $gates.inventory_duration = 'FAIL' }
            }
            $scanSummary = @{
                collection_ms=$collectionMs; process_ms=$inventoryRun.process_ms
                cpu_ms=$inventoryRun.cpu_ms; peak_bytes=$inventoryRun.peak_bytes; export_bytes=$inventoryRun.bytes
                qfe_failure_stage=$inventoryRun.qfe_failure_stage
                validation=$validation
            }
        } else {
            $gates.inventory_export = if ($inventoryRun) {'FAIL'} else {'HOLD'}
            foreach ($name in 'duration','cpu','working_set','export_bytes') { $gates["inventory_$name"] = 'HOLD' }
            if ($inventoryRun) {
                if ($inventoryRun.reason -eq 'inventory_watchdog') { $gates.inventory_duration = 'FAIL' }
                if ($inventoryRun.reason -eq 'export_size') { $gates.inventory_export_bytes = 'FAIL' }
                $scanSummary = @{ reason=$inventoryRun.reason }
            }
        }
    }
    $Trace.stage = 'complete'
    return @{
        variant=$Variant; repeat=$Repeat; verdict=(Get-Gate @($gates.Values)); gates=$gates
        runtime=$runtime; inventory=$scanSummary; fresh=$before; after_recovery=$after
        recovery_runtime=$recoverySummary; recovery_timing=(Get-RecoveryTimingEvidence $recoverySummary $after)
        replay_query_audits=if ($replayMode) { @{ fresh=$freshReplayAudit; recovery=$recoveryReplayAudit } } else { $null }
        base_workload_sha256=if ($replayMode) { $fixture.workload_sha256 } else { $null }
        recovery_workload_sha256=if ($replayMode) { $recoveryFixture.workload_sha256 } else { $null }
        recovery_fixture_sha256=if ($replayMode) { $recoveryFixtureSha256 } else { $null }
        recovery_synthetic_record_count=if ($replayMode) { @($recoveryFixture.channels | ForEach-Object { @($_.recovery_record_ids).Count } | Measure-Object -Sum).Sum } else { 0 }
        retry_observation=$retryObservation
        diagnostics=$Trace
    }
}

$all = [Collections.Generic.List[object]]::new()
function Invoke-BenchmarkTrial([string]$Variant, [int]$Repeat) {
    $trace = @{ stage='trial_preflight' }
    try { Run-Configuration $Variant $Repeat $trace }
    catch {
        @{ variant=$Variant; repeat=$Repeat; verdict=if ($trace.stage -eq 'trial_preflight') {'HOLD'} else {'FAIL'}
            phase=$trace.stage; reason=(Get-BenchmarkFailureCode $_); diagnostics=$trace }
    }
}
if ($DiagnosticBaselineAOnce) {
    $result = Invoke-BenchmarkTrial A 1
    $diagnostic = @{ verdict=if ($result.verdict -eq 'FAIL') {'FAIL'} else {'HOLD'}
        mode='diagnostic_baseline_once'; acceptance_sample=(Test-BenchmarkAcceptanceSample 'diagnostic_baseline_once' $false); fixture_sha256=$FixtureSha256
        extended_retry_observation=[bool]$retryProbe; retry_probe_sha256=$DiagnosticRetryProbeSha256
        normalized_retention_days=$NormalizedRetentionDays; run=$result }
    Write-LabResult (Join-Path $trial 'runtime-diagnostic.json') $diagnostic
    $diagnostic | ConvertTo-Json -Depth 15
    if ($diagnostic.verdict -eq 'FAIL') { exit 1 }
    exit 2
}
$orders = @(@('A','B','C'), @('B','C','A'), @('C','A','B'))
for ($repeat=1; $repeat -le 3; $repeat++) {
    foreach ($variant in $orders[$repeat-1]) {
        $result = Invoke-BenchmarkTrial $variant $repeat
        $all.Add($result)
        Write-LabResult (Join-Path $trial "$variant-$repeat-result.json") $result
    }
}

function Median-Wall($Variant) {
    $samples = @($all | Where-Object { $_.variant -eq $Variant -and $_.verdict -eq 'PASS' } | ForEach-Object { $_.runtime.runtime_ms } | Sort-Object)
    if ($samples.Count -eq 3) { return $samples[1] }
    return $null
}
$a = Median-Wall 'A'
$b = Median-Wall 'B'
$c = Median-Wall 'C'
$overhead = if ($b -gt 0 -and $null -ne $c) { 100.0 * ($c - $b) / $b }
$overheadGate = if ($null -eq $overhead) {'HOLD'} elseif ($overhead -le 20.0) {'PASS'} else {'FAIL'}
$finalFixtureGate = if (Confirm-FrozenFixture) {'PASS'} else {'HOLD'}
$summary = @{
    verdict=(Get-Gate (@($all.verdict) + @($overheadGate) + @($finalFixtureGate)))
    benchmark_scope=if ($replayMode) {'deterministic_replay_performance_only'} else {'live_windows_event_log'}
    live_acceptance=(!$replayMode)
    phase2_acceptance='HOLD'
    fixture_sha256=$FixtureSha256; repeats_per_configuration=3
    workload_sha256=(Get-FixtureWorkloadFingerprint $fixture.channels)
    base_performance_fixture_sha256=if ($replayMode) { $FixtureSha256 } else { $null }
    base_workload_sha256=if ($replayMode) { $fixture.workload_sha256 } else { $null }
    recovery_fixture_sha256=if ($replayMode) { $recoveryFixtureSha256 } else { $null }
    recovery_workload_sha256=if ($replayMode) { $recoveryFixture.workload_sha256 } else { $null }
    recovery_synthetic_record_count=if ($replayMode) { @($recoveryFixture.channels | ForEach-Object { @($_.recovery_record_ids).Count } | Measure-Object -Sum).Sum } else { 0 }
    source_manifest_sha256=if ($replayMode) { $fixture.source_manifest_sha256 } else { $null }
    source_expansion_observed=if ($replayMode) { !$replayValidation.current_source_stable } else { $null }
    inventory_policy=$InventoryPolicy
    normalized_retention_days=$NormalizedRetentionDays
    preflight=@{ fixture_counts=@($fixturePreflight | ForEach-Object { @{source=$_.source; count=$_.count} }); other_agent_detected=$false }
    approved_inventory_reference=$approvedInventory
    approved_inventory_report_sha256=$InventoryCoverageSha256
    baseline_median_ms=$a; candidate_median_ms=$b; concurrent_median_ms=$c
    concurrent_overhead_percent=$overhead; overhead_gate=$overheadGate; runs=$all.ToArray()
    fixture_integrity=$finalFixtureGate
    replay_resource_scope=if ($replayMode) { 'probe metrics exclude child shim; each shim invocation reports child CPU and peak working set separately' } else { $null }
}
Write-LabResult (Join-Path $trial 'runtime-abc.json') $summary
$summary | ConvertTo-Json -Depth 15
if ($fixtureGuard) { $fixtureGuard.Dispose() }
if ($recoveryFixtureGuard) { $recoveryFixtureGuard.Dispose() }
switch ($summary.verdict) { 'FAIL' {exit 1}; 'HOLD' {exit 2}; default {exit 0} }

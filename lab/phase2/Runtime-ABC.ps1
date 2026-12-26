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
    [switch]$LabApproved
)
. (Join-Path $PSScriptRoot 'Lab-Common.ps1')
. (Join-Path $PSScriptRoot 'Event-Fixture-Reference.ps1')
if (!$LabApproved) { Write-Output '{"verdict":"HOLD","reason":"lab_approval_required"}'; exit 2 }
$baseline = Assert-LocalArtifact $BaselineProbe $BaselineSha256
$candidate = Assert-LocalArtifact $CandidateProbe $CandidateSha256
$inventory = Assert-LocalArtifact $InventoryProbe $InventorySha256
$manifestPath = Assert-LocalArtifact $FixtureManifest $FixtureSha256
$auditPath = Assert-LocalArtifact $ReceiptAudit $ReceiptAuditSha256
$contract = Assert-LocalArtifact $InventoryContract $InventoryContractSha256
$reference = Assert-LocalArtifact $InventoryReference $InventoryReferenceSha256
$coverageReport = Assert-LocalArtifact $InventoryCoverageReport $InventoryCoverageSha256
$approvedInventory = Invoke-InventoryBenchmarkGate $contract $reference $coverageReport $InventoryCoverageSha256 -Policy $InventoryPolicy
if ($approvedInventory.verdict -ne 'PASS') {
    $approvedInventory | ConvertTo-Json -Depth 15
    if ($approvedInventory.verdict -eq 'FAIL') { exit 1 }
    exit 2
}
$fixture = [IO.File]::ReadAllText($manifestPath) | ConvertFrom-Json -AsHashtable
if (!$fixture.approval_reference -or !$fixture.channels.Count -or $fixture.channels.Count -gt 4 -or
    @($fixture.channels.channel | Sort-Object -Unique).Count -ne $fixture.channels.Count) { throw 'invalid_fixture_manifest' }
$trial = New-LabDirectory $WorkRoot ('abc-' + [Guid]::NewGuid().ToString('N'))
$fixtureCopy = Join-Path $trial 'fixture-manifest.json'
[IO.File]::Copy($manifestPath, $fixtureCopy)
$events = Join-Path $trial 'events.yaml'
$envFile = Join-Path $trial 'lab.env'
$env:PBRA_EVENTS_FILE = $events
$env:PBRA_ENV_FILE = $envFile
$env:PBRA_LOG_FALLBACK_DIRS = ''
$env:PBRA_COLLECT_CMDLINE = 'false'
$env:PBRA_SNAPSHOT_SECONDS = '86400'
$env:PBRA_RULES_FILE = ''
$env:PBRA_QUEUE_SIZE = '1024'
[IO.File]::WriteAllText($envFile, '')
$yaml = [Collections.Generic.List[string]]::new()
$yaml.Add('groups:')
$i = 0
foreach ($source in $fixture.channels) {
    $i++
    $null = Read-FixtureChannel $source.channel $source.event_ids
    $yaml.Add("  - name: phase2_fixture_$i")
    $yaml.Add('    category: process')
    $yaml.Add('    channel: ' + $source.channel)
    $yaml.Add('    event_ids: [' + ($source.event_ids -join ', ') + ']')
}
[IO.File]::WriteAllLines($events, $yaml)

function Confirm-FrozenFixture {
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

function Read-RunAudit($Data) {
    $state = Get-Content -LiteralPath (Join-Path $Data 'pbra.json') -Raw | ConvertFrom-Json -AsHashtable -Depth 100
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
    foreach ($channel in $fixture.channels) {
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
            checkpoint_gate=if ($current -eq $channel.record_ids[-1] -and $health.checkpoint_position -eq $current) {'PASS'} else {'FAIL'}
        }
    }
    $result = & node $auditPath $Data
    $code = $LASTEXITCODE
    $audit = $result | ConvertFrom-Json -AsHashtable
    $archiveGate = if ($code -eq 0 -and $audit.allRecordsAgentCommitted -and
        !(@($audit.categories | Where-Object { $_.identicalDuplicates -ne 0 -or $_.pending -ne 0 -or $_.unverified -ne 0 }).Count)) {
        'PASS'
    } else {'FAIL'}
    $recoveryGate = if ((Test-Path (Join-Path $Data 'archive-control/append.pending')) -or
        @($state.collectors.Values | Where-Object { $_['last_error'] -or $_['consecutive_failures'] -gt 0 }).Count) {'FAIL'} else {'PASS'}
    return @{
        channels=$keys; receipt_count=$audit.receiptCount; archive_total=($audit.categories.records | Measure-Object -Sum).Sum
        gates=@{
            event_loss=(Get-Gate @($keys.event_gate)); checkpoint=(Get-Gate @($keys.checkpoint_gate))
            archive=$archiveGate; recovery=$recoveryGate
        }
    }
}

function Run-Configuration([string]$Variant, [int]$Repeat) {
    if (!(Confirm-FrozenFixture)) { return @{ variant=$Variant; repeat=$Repeat; verdict='HOLD'; reason='fixture_changed' } }
    $dir = New-LabDirectory $trial "$Variant-$Repeat"
    $data = New-LabDirectory $dir 'state'
    $out = New-LabDirectory $dir 'export'
    $env:PBRA_DATA_DIR = $data
    $env:PBRA_LOG_DIR = Join-Path $data 'logs'
    [IO.File]::WriteAllText((Join-Path $data 'agent-id'), 'phase2-fixed-fixture')
    $binary = if ($Variant -eq 'A') { $baseline } else { $candidate }
    $runtimeOut = Join-Path $dir 'runtime.stdout'
    $marker = Join-Path $dir 'active.marker'
    $process = Start-LabProcess $binary @($fixtureCopy,$marker,'fresh') $runtimeOut (Join-Path $dir 'runtime.stderr')
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $scan = $null
    $inventoryRun = $null
    try {
        do {
            if ($timer.Elapsed.TotalSeconds -gt 240) { throw 'runtime_watchdog' }
            if ($Variant -eq 'C' -and !$scan -and !$process.HasExited -and (Test-Path -LiteralPath $marker)) {
                $scan = Start-InventoryScan $inventory $out
            }
            if ($scan -and !$inventoryRun) { $inventoryRun = Complete-InventoryScan $scan -DeferContractValidation }
            if (!$process.HasExited -or ($scan -and !$inventoryRun)) { Start-Sleep -Milliseconds 25 }
        } until ($process.HasExited -and (!$scan -or $inventoryRun))
        $process.WaitForExit()
        if ($process.ExitCode -ne 0) { throw 'collector_runtime_exit' }
    } finally {
        if (!$process.HasExited) { $process.Kill(); $process.WaitForExit() }
        if ($scan -and !$scan.process.HasExited) { $scan.process.Kill($true); $scan.process.WaitForExit() }
    }
    $runtime = Parse-ProcessSummary $runtimeOut 'phase2_runtime_result='
    $before = Read-RunAudit $data
    $recoveryOut = Join-Path $dir 'recovery.stdout'
    $retry = Start-LabProcess $binary @($fixtureCopy,(Join-Path $dir 'recovery.marker'),'recovery') $recoveryOut (Join-Path $dir 'recovery.stderr')
    if (!$retry.WaitForExit(240000)) { $retry.Kill(); $retry.WaitForExit(); throw 'recovery_watchdog' }
    if ($retry.ExitCode -ne 0) { throw 'recovery_runtime_exit' }
    $null = Parse-ProcessSummary $recoveryOut 'phase2_runtime_result='
    $after = Read-RunAudit $data
    $gates = [ordered]@{
        event_loss=(Get-Gate @($before.gates.event_loss,$after.gates.event_loss))
        checkpoint=(Get-Gate @($before.gates.checkpoint,$after.gates.checkpoint))
        archive=(Get-Gate @($before.gates.archive,$after.gates.archive))
        recovery=(Get-Gate @($before.gates.recovery,$after.gates.recovery))
        frozen_fixture=if (Confirm-FrozenFixture) {'PASS'} else {'HOLD'}
        collector_measurement=if ($null -ne $runtime.resources.cpu_ms -and $runtime.resources.peak_bytes -gt 0 -and $runtime.runtime_ms -gt 0) {'PASS'} else {'HOLD'}
    }
    $scanSummary = $null
    if ($Variant -eq 'C') {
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
    return @{
        variant=$Variant; repeat=$Repeat; verdict=(Get-Gate @($gates.Values)); gates=$gates
        runtime=$runtime; inventory=$scanSummary; fresh=$before; after_recovery=$after
    }
}

$all = [Collections.Generic.List[object]]::new()
$orders = @(@('A','B','C'), @('B','C','A'), @('C','A','B'))
for ($repeat=1; $repeat -le 3; $repeat++) {
    foreach ($variant in $orders[$repeat-1]) {
        $result = try { Run-Configuration $variant $repeat }
            catch { @{ variant=$variant; repeat=$repeat; verdict='FAIL'; reason='runtime_or_audit_error' } }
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
$summary = @{
    verdict=(Get-Gate (@($all.verdict) + @($overheadGate)))
    fixture_sha256=$FixtureSha256; repeats_per_configuration=3
    inventory_policy=$InventoryPolicy
    approved_inventory_reference=$approvedInventory
    approved_inventory_report_sha256=$InventoryCoverageSha256
    baseline_median_ms=$a; candidate_median_ms=$b; concurrent_median_ms=$c
    concurrent_overhead_percent=$overhead; overhead_gate=$overheadGate; runs=$all.ToArray()
}
Write-LabResult (Join-Path $trial 'runtime-abc.json') $summary
$summary | ConvertTo-Json -Depth 15
switch ($summary.verdict) { 'FAIL' {exit 1}; 'HOLD' {exit 2}; default {exit 0} }

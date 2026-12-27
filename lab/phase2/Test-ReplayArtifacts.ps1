#Requires -Version 7.5
param(
    [Parameter(Mandatory)][string]$BaselineProbe,
    [Parameter(Mandatory)][string]$BaselineSha256,
    [Parameter(Mandatory)][string]$CandidateProbe,
    [Parameter(Mandatory)][string]$CandidateSha256,
    [Parameter(Mandatory)][string]$ReplayShim,
    [Parameter(Mandatory)][string]$ReplayShimSha256
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Lab-Common.ps1')
. (Join-Path $PSScriptRoot 'Event-Fixture-Reference.ps1')
. (Join-Path $PSScriptRoot 'Replay-Fixture.ps1')

function Assert-Artifact([string]$Path, [string]$Hash) {
    if (!(Test-Path -LiteralPath $Path -PathType Leaf) -or
        (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ine $Hash) {
        throw 'replay_artifact_hash_mismatch'
    }
}

$artifacts = @(
    @{path=$BaselineProbe;hash=$BaselineSha256},
    @{path=$CandidateProbe;hash=$CandidateSha256},
    @{path=$ReplayShim;hash=$ReplayShimSha256}
)
foreach ($artifact in $artifacts) { Assert-Artifact $artifact.path $artifact.hash }

$root = Join-Path $env:TEMP ('phase2-replay-artifact-smoke-' + [guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($root) | Out-Null
try {
    $fixturePath = Join-Path $root 'fixture.json'
    $xml = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Service Control Manager"/><EventID>7036</EventID><TimeCreated SystemTime="2026-12-27T12:00:00.000Z"/><EventRecordID>17</EventRecordID><Channel>System</Channel><Computer>synthetic-host</Computer></System><EventData><Data Name="param1">Synthetic service</Data><Data Name="param2">running</Data></EventData></Event>'
    $fixture = @{ schema_version=1;source_manifest_sha256='28583eb1c843c6f281230f29c6ecf2a62a021f212ff27c64797f45b1d2c38eca';workload_sha256=('a' * 64);channels=@(@{channel='System';event_ids=@(7036);record_ids=@(17);xml_sha256=('b' * 64)
        records=@(@{record_id=17;event_id=7036;provider='Service Control Manager';xml_sha256=('c' * 64);xml=$xml})}) }
    [IO.File]::WriteAllText($fixturePath,($fixture | ConvertTo-Json -Depth 8 -Compress),[Text.UTF8Encoding]::new($false))
    $recoveryFixturePath = Join-Path $root 'recovery-fixture.json'
    $recoveryCreated = New-ReplayRecoveryFixture $fixture $recoveryFixturePath
    $recoveryFixture = Read-ReplayRecoveryFixture $recoveryFixturePath $recoveryCreated.sha256 $fixture
    $eventsPath = Join-Path $root 'events.yaml'
    [IO.File]::WriteAllLines($eventsPath,@('groups:','  - name: replay_smoke','    category: process','    channel: System','    event_ids: [7036]'))

    foreach ($probe in @($BaselineProbe,$CandidateProbe)) {
        $probeHash = (Get-FileHash $probe -Algorithm SHA256).Hash.ToLowerInvariant()
        $probeDir = Join-Path $root ([IO.Path]::GetFileNameWithoutExtension($probeHash))
        [IO.Directory]::CreateDirectory($probeDir) | Out-Null
        $probeCopy = Join-Path $probeDir 'phase2_runtime_replay_probe.exe'
        $shimCopy = Join-Path $probeDir 'wevtutil.exe'
        Copy-Item $probe $probeCopy
        Copy-Item $ReplayShim $shimCopy
        if ((Get-FileHash $probeCopy -Algorithm SHA256).Hash -ine $probeHash -or
            (Get-FileHash $shimCopy -Algorithm SHA256).Hash -ine $ReplayShimSha256) { throw 'smoke_copy_hash_mismatch' }
        $data = Join-Path $probeDir 'state'
        $logs = Join-Path $data 'logs'
        [IO.Directory]::CreateDirectory($data) | Out-Null
        [IO.Directory]::CreateDirectory($logs) | Out-Null
        [IO.File]::WriteAllText((Join-Path $data 'agent-id'),'phase2-replay-smoke')
        foreach ($phase in @('fresh','recovery')) {
            $phaseFixturePath = if ($phase -eq 'fresh') { $fixturePath } else { $recoveryFixturePath }
            $phaseFixture = if ($phase -eq 'fresh') { $fixture } else { $recoveryFixture }
            $auditPath = Join-Path $probeDir ($phase + '.jsonl')
            $start = [Diagnostics.ProcessStartInfo]::new()
            $start.FileName = $probeCopy
            $start.WorkingDirectory = $probeDir
            $start.UseShellExecute = $false
            $start.RedirectStandardOutput = $true
            $start.RedirectStandardError = $true
            $start.Environment['PBRA_DATA_DIR'] = $data
            $start.Environment['PBRA_LOG_DIR'] = $logs
            $start.Environment['PBRA_EVENTS_FILE'] = $eventsPath
            $start.Environment['PBRA_ENV_FILE'] = Join-Path $probeDir 'lab.env'
            $start.Environment['PBRA_LOG_FALLBACK_DIRS'] = ''
            $start.Environment['PBRA_COLLECT_CMDLINE'] = 'false'
            $start.Environment['PBRA_SNAPSHOT_SECONDS'] = '86400'
            $start.Environment['PBRA_RULES_FILE'] = ''
            $start.Environment['PBRA_QUEUE_SIZE'] = '1024'
            $start.Environment['PBRA_RAW_RETENTION_DAYS'] = '14'
            $start.Environment['PBRA_NORM_RETENTION_DAYS'] = '433'
            $start.Environment['PBRA_RESOLVED_RETENTION_DAYS'] = '90'
            $start.Environment['PBRA_REPLAY_FIXTURE'] = $phaseFixturePath
            $start.Environment['PBRA_REPLAY_AUDIT_PATH'] = $auditPath
            foreach ($argument in @($phaseFixturePath,(Join-Path $probeDir ($phase + '.marker')),"replay-$phase")) { $start.ArgumentList.Add($argument) }
            $process = [Diagnostics.Process]::Start($start)
            $stdoutTask = $process.StandardOutput.ReadToEndAsync()
            $stderrTask = $process.StandardError.ReadToEndAsync()
            if (!$process.WaitForExit(120000)) {
                $diag = @{ phase=$phase; process_id=$process.Id; audit_rows=0; audit_kinds=@(); health_status=$null
                    health_reason=$null; checkpoint=$null; last_success=$null
                    health_proof=(Test-Path -LiteralPath (Join-Path $probeDir ($phase + '.health-proof')))
                    audit_proof=(Test-Path -LiteralPath (Join-Path $probeDir ($phase + '.audit-proof')))
                    shutdown_ready=(Test-Path -LiteralPath (Join-Path $probeDir ($phase + '.ready'))) }
                if (Test-Path -LiteralPath $auditPath) {
                    $auditRows = @(Get-Content -LiteralPath $auditPath | ForEach-Object { $_ | ConvertFrom-Json -AsHashtable })
                    $diag.audit_rows=$auditRows.Count
                    $diag.audit_kinds=@($auditRows | ForEach-Object { $_.kind })
                }
                $statePath = Join-Path $data 'pbra.json'
                if (Test-Path -LiteralPath $statePath) {
                    $state = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json -AsHashtable
                    $health = $state.collectors.System
                    $diag.health_status=$health.status; $diag.health_reason=$health.reason
                    $diag.checkpoint=$state.checkpoints.System.record_id; $diag.last_success=$health.last_success
                }
                if (Test-Path -LiteralPath $auditPath) {
                    try { $diag.audit_validation = Test-ReplayQueryAudit $auditPath $phaseFixture $phase $shimCopy $ReplayShimSha256 }
                    catch { $diag.audit_validation = $_.Exception.Message }
                }
                Write-Output ('synthetic_runtime_watchdog_diagnostic=' + ($diag | ConvertTo-Json -Compress))
                $process.Kill($true)
                $process.WaitForExit()
                throw ('synthetic_' + $phase + '_runtime_watchdog')
            }
            $stdout = $stdoutTask.GetAwaiter().GetResult()
            $stderr = $stderrTask.GetAwaiter().GetResult()
            if ($process.ExitCode -ne 0 -or $stderr -or $stdout -notmatch 'phase2_runtime_result=') {
                throw ('synthetic_' + $phase + '_runtime_smoke_failed')
            }
            $summaryLine = @($stdout -split "`r?`n" | Where-Object { $_.StartsWith('phase2_runtime_result=') })
            if ($summaryLine.Count -ne 1) { throw 'runtime_summary_missing' }
            $summary = $summaryLine[0].Substring('phase2_runtime_result='.Length) | ConvertFrom-Json -AsHashtable
            if ($summary.replay_phase -cne $phase -or $summary.resource_scope -notmatch 'shim child measured separately') {
                throw 'runtime_summary_scope_invalid'
            }
            $rows = @(Get-Content -LiteralPath $auditPath | ForEach-Object { $_ | ConvertFrom-Json -AsHashtable })
            $expectedShimPath = [IO.Path]::GetFullPath($shimCopy)
            if (!$rows.Count -or @($rows | Where-Object { $_.adapter_executable -ine $expectedShimPath }).Count -or
                @($rows | Where-Object { !$_.adapter_pid -or $null -eq $_.adapter_cpu_ms -or !$_.adapter_peak_bytes }).Count) {
                throw 'runtime_did_not_use_local_shim'
            }
            if ((Test-ReplayQueryAudit $auditPath $phaseFixture $phase $shimCopy $ReplayShimSha256).verdict -cne 'PASS') {
                throw 'runtime_replay_audit_failed'
            }
            Write-Output ('synthetic_' + $phase + '_runtime=PASS probe_sha256=' + $probeHash +
                ' shim_sha256=' + $ReplayShimSha256.ToLowerInvariant() + ' shim_queries=' + $rows.Count)
        }
    }
} finally {
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}

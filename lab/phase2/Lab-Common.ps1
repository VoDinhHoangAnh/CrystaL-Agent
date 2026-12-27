Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Inventory-ExportName.ps1')

function Get-Sha256([byte[]]$Bytes) {
    $digest = [Security.Cryptography.SHA256]::HashData($Bytes)
    return [Convert]::ToHexString($digest).ToLowerInvariant()
}

function Assert-LocalArtifact([string]$Path, [string]$ExpectedHash) {
    $resolved = (Resolve-Path -LiteralPath $Path).ProviderPath
    if ($ExpectedHash -notmatch '^[a-fA-F0-9]{64}$' -or (Get-FileHash -LiteralPath $resolved -Algorithm SHA256).Hash -ine $ExpectedHash) {
        throw 'artifact_hash_mismatch'
    }
    return $resolved
}

function New-LabDirectory([string]$Root, [string]$Leaf) {
    if ($Leaf -notmatch '^[a-zA-Z0-9_-]+$') { throw 'invalid_workspace_leaf' }
    $directory = Join-Path (Resolve-Path -LiteralPath $Root).ProviderPath $Leaf
    if (Test-Path -LiteralPath $directory) { throw 'workspace_already_exists' }
    [IO.Directory]::CreateDirectory($directory).FullName
}

function Get-Gate([string[]]$States) {
    if ('FAIL' -in $States) { return 'FAIL' }
    if (!$States -or @($States | Where-Object { $_ -cne 'PASS' }).Count) { return 'HOLD' }
    return 'PASS'
}

function Start-LabProcess([string]$Program, [string[]]$Arguments, [string]$Output, [string]$ErrorOutput,
    [string]$WorkingDirectory = (Split-Path -Parent $Program)) {
    $quoted = foreach ($arg in $Arguments) {
        if ($arg.Contains('"') -or $arg.EndsWith('\')) { throw 'unsupported_process_argument' }
        '"' + $arg + '"'
    }
    if (!(Test-Path -LiteralPath $WorkingDirectory -PathType Container)) { throw 'process_working_directory_missing' }
    $process = Start-Process -FilePath $Program -ArgumentList $quoted -WorkingDirectory $WorkingDirectory -WindowStyle Hidden -PassThru -RedirectStandardOutput $Output -RedirectStandardError $ErrorOutput
    $null = $process.Handle
    return $process
}

function Start-InventoryScan([string]$Agent, [string]$Directory) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $p = Start-LabProcess $Agent @('inventory','scan','--output-dir',$Directory) (Join-Path $Directory 'inventory.stdout') (Join-Path $Directory 'inventory.stderr')
    return @{ process = $p; time = $timer; directory = $Directory; finished = $null }
}

function Read-LabInventoryMetrics([string[]]$Lines) {
    $metrics = @($Lines | Where-Object { $_.StartsWith('phase2_inventory_metrics=') })
    if ($metrics.Count -ne 1) {
        return @{ cpu_ms = $null; peak_bytes = $null; qfe_failure_stage = $null; qfe_diagnostic_valid = $false }
    }
    $sample = $metrics[0].Substring('phase2_inventory_metrics='.Length) | ConvertFrom-Json -AsHashtable
    $isNumber = { param($v) ($v -is [int] -or $v -is [long] -or $v -is [double]) -and [double]::IsFinite($v) }
    $cpu = if ((& $isNumber $sample['cpu_ms']) -and (& $isNumber $sample['qfe_cpu_ms']) -and
        $sample['qfe_cpu_ms'] -ge 0 -and $sample['cpu_ms'] -ge $sample['qfe_cpu_ms']) { $sample['cpu_ms'] }
    $peak = if ((& $isNumber $sample['peak_bytes']) -and (& $isNumber $sample['qfe_peak_bytes']) -and
        $sample['qfe_peak_bytes'] -gt 0 -and $sample['peak_bytes'] -ge $sample['qfe_peak_bytes']) { $sample['peak_bytes'] }
    $validStages = @('com_initialization','wmi_locator_create','wmi_connect','proxy_security','wmi_query',
        'wmi_enumeration','wmi_enumeration_timeout','record_limit','worker_launch','worker_job','worker_reader',
        'worker_deadline','worker_exit','worker_output','worker_cleanup')
    $hasStage = $sample.ContainsKey('qfe_failure_stage')
    $stage = $sample['qfe_failure_stage']
    $stageValid = $hasStage -and $null -ne $cpu -and $null -ne $peak -and
        ($null -eq $stage -or ($stage -is [string] -and $stage -cin $validStages))
    return @{ cpu_ms = $(if ($stageValid) { $cpu }); peak_bytes = $(if ($stageValid) { $peak })
        qfe_failure_stage = $stage; qfe_diagnostic_valid = $stageValid }
}

function Complete-InventoryScan($Scan, [switch]$DeferContractValidation) {
    $p = $Scan.process
    if ($Scan.time.Elapsed.TotalSeconds -ge 30 -and !$p.HasExited) {
        $p.Kill($true)
        $p.WaitForExit()
        return @{ status = 'FAIL'; reason = 'inventory_watchdog' }
    }
    if (!$p.HasExited) { return $null }
    if ($null -ne $Scan.finished) { return $Scan.finished }
    $p.WaitForExit()
    $Scan.time.Stop()
    if ($p.ExitCode -ne 0) { return @{ status = 'FAIL'; reason = 'inventory_exit'; exit = $p.ExitCode } }
    $cpu = $null
    $peak = $null
    try { $cpu = $p.TotalProcessorTime.TotalMilliseconds } catch [System.InvalidOperationException] {}
    try { $peak = $p.PeakWorkingSet64 } catch [System.InvalidOperationException] {}
    $output = @(Get-Content -LiteralPath (Join-Path $Scan.directory 'inventory.stdout'))
    if ($DeferContractValidation) {
        # The benchmark uses the probe and requires both Agent and worker measurements.
        $measured = Read-LabInventoryMetrics $output
        $cpu = $measured.cpu_ms
        $peak = $measured.peak_bytes
    }
    $summaries = @($output | Where-Object { $_.StartsWith('{') })
    if ($summaries.Count -ne 1) { throw 'invalid_inventory_summary' }
    $summary = $summaries[0] | ConvertFrom-Json -AsHashtable
    $export = Resolve-InventoryExportPath $Scan.directory $summary.file $summary.snapshot_id
    $bytes = (Get-Item -LiteralPath $export).Length
    if ($bytes -gt 16MB) { return @{ status = 'FAIL'; reason = 'export_size'; bytes = $bytes } }
    if ($DeferContractValidation) {
        $gates = [ordered]@{
            duration = if ($Scan.time.Elapsed.TotalSeconds -le 15) { 'PASS' } else { 'FAIL' }
            cpu = if ($null -eq $cpu -or $cpu -lt 0) { 'HOLD' } elseif ($cpu -le 5000) { 'PASS' } else { 'FAIL' }
            working_set = if ($null -eq $peak -or $peak -le 0) { 'HOLD' } elseif ($peak -le 192MB) { 'PASS' } else { 'FAIL' }
            export_bytes = 'PASS'
            qfe_diagnostic = if ($measured.qfe_diagnostic_valid) { 'PASS' } else { 'HOLD' }
        }
        $Scan.finished = @{
            status = (Get-Gate @($gates.Values)); gates = $gates; export = $export; snapshot_id = $summary.snapshot_id
            process_ms = $Scan.time.Elapsed.TotalMilliseconds; cpu_ms = $cpu; peak_bytes = $peak; bytes = $bytes
            qfe_failure_stage = $measured.qfe_failure_stage
        }
        return $Scan.finished
    }
    $envelope = [IO.File]::ReadAllText($export) -split "\n", 3
    if ($envelope.Count -ne 3 -or $envelope[0] -cne 'CRYSTAL-INVENTORY/1' -or $envelope[1] -notmatch '^[a-f0-9]{64}$') {
        throw 'invalid_inventory_envelope'
    }
    $payload = $envelope[2]
    if (!$payload.EndsWith("`n")) { throw 'incomplete_inventory_envelope' }
    if ((Get-Sha256 ([Text.Encoding]::UTF8.GetBytes($payload.Substring(0, $payload.Length - 1)))) -cne $envelope[1]) {
        throw 'inventory_integrity_failure'
    }
    $snapshot = $payload | ConvertFrom-Json -AsHashtable -DateKind String
    if ($summary.snapshot_id -cne $snapshot.snapshot_id -or $summary.complete -cne $snapshot.complete) { throw 'inventory_summary_payload_mismatch' }
    $begin = [DateTimeOffset]::Parse([regex]::Replace($snapshot.started_at, '(\.\d{7})\d+Z$', '$1Z'))
    $end = [DateTimeOffset]::Parse([regex]::Replace($snapshot.ended_at, '(\.\d{7})\d+Z$', '$1Z'))
    if ($end -lt $begin) { throw 'inventory_invalid_times' }
    $gates = [ordered]@{
        duration = if (($end - $begin).TotalSeconds -le 15 -and $Scan.time.Elapsed.TotalSeconds -le 15) { 'PASS' } else { 'FAIL' }
        cpu = if ($null -eq $cpu) { 'HOLD' } elseif ($cpu -le 5000) { 'PASS' } else { 'FAIL' }
        working_set = if ($null -eq $peak -or $peak -le 0) { 'HOLD' } elseif ($peak -le 192MB) { 'PASS' } else { 'FAIL' }
        export_bytes = 'PASS'
    }
    $Scan.finished = @{
        status = (Get-Gate @($gates.Values)); gates = $gates; export = $export; snapshot_id = $summary.snapshot_id; snapshot = $snapshot
        started = $begin; ended = $end; collection_ms = ($end - $begin).TotalMilliseconds
        process_ms = $Scan.time.Elapsed.TotalMilliseconds; cpu_ms = $cpu; peak_bytes = $peak; bytes = $bytes
    }
    return $Scan.finished
}

function Invoke-InventoryEngine([string]$Cli, [string[]]$Arguments) {
    $output = & node $Cli inventory @Arguments
    if ($LASTEXITCODE -ne 0) { throw ('inventory_engine_exit_' + $LASTEXITCODE) }
    return $output | ConvertFrom-Json -AsHashtable -DateKind String
}

function Write-LabResult([string]$Path, $Result) {
    $Result | ConvertTo-Json -Depth 16 | Set-Content -LiteralPath $Path -Encoding utf8NoBOM
}


function Convert-InventoryTime([string]$Timestamp) {
    # The candidate validator normalizes timestamps to UTC nanoseconds. DateTimeOffset uses 100 ns.
    [DateTimeOffset]::Parse([regex]::Replace($Timestamp, '(\.\d{7})\d+Z$', '$1Z'))
}

function Invoke-InventoryBenchmarkGate([string]$Contract, [string]$Reference, [string]$Report, [string]$ReportHash, [string]$Scan, [string]$Policy = 'strict') {
    $PSNativeCommandUseErrorActionPreference = $false
    $script = Join-Path $PSScriptRoot 'inventory-benchmark-gate.mjs'
    $arguments = @($script, $Contract, $Reference, $Report, $ReportHash.ToLowerInvariant())
    if ($Scan) { $arguments += $Scan }
    $arguments += @('--policy', $Policy)
    $output = & node @arguments
    $exitCode = $LASTEXITCODE
    if ($exitCode -notin 0,1,2 -or !$output) { throw 'inventory_gate_protocol_error' }
    $result = $output | ConvertFrom-Json -AsHashtable -DateKind String
    $expected = switch ($exitCode) { 0 {'PASS'} 1 {'FAIL'} 2 {'HOLD'} }
    if ($result.verdict -cne $expected -or !$result.gates.Count) { throw 'inventory_gate_protocol_mismatch' }
    return $result
}

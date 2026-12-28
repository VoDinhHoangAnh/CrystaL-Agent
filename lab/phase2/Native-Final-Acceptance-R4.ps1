#Requires -Version 7.5
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$LabRoot = 'C:\Phase2Lab\Live-04\Run-20261226-092836'
$ZipPath = Join-Path $LabRoot 'Phase-2-Final-Native-Acceptance-R4.3.zip'
$Sidecar = Join-Path $LabRoot 'Preparation-SHA256-R4.3.txt'
$Kit = Join-Path $LabRoot 'Phase-2-Final-Native-Acceptance-R4.3'
$Harness = Join-Path $Kit 'harness\phase2'
$Manifest = Join-Path $LabRoot 'Benchmark-20261226-094758\Final-Retention-20261226-112253\postboot-manifest.json'
$ManifestSha256 = '28583eb1c843c6f281230f29c6ecf2a62a021f212ff27c64797f45b1d2c38eca'
$C3Root = Join-Path $LabRoot 'Benchmark-20261226-094758\Final-Retention-20261226-112253\ABC\abc-a75de9306cad4abb8430270e996e0354'
$C3SummaryPath = Join-Path $C3Root 'runtime-abc.json'
$C3ResultPath = Join-Path $C3Root 'C-3-result.json'
$C3StateDirectory = Join-Path $C3Root 'C-3\state'
$OrchestrationRoot = Join-Path $LabRoot ('Native-Final-R4.3-' + [DateTimeOffset]::UtcNow.ToString('yyyyMMdd-HHmmss-fff'))
$NativeRunRoot = Join-Path $OrchestrationRoot 'native-sample'
$SummaryPath = Join-Path $OrchestrationRoot 'native-acceptance-summary.json'
$Stage = 'preflight'
$OriginalPath = $env:PATH
$NodeCommand = $null
$Verdict = 'HOLD'

function Write-R42EarlySummary([string]$Reason,$Failure) {
    if (!(Test-Path -LiteralPath $OrchestrationRoot -PathType Container)) {
        New-Item -ItemType Directory -Path $OrchestrationRoot -Force | Out-Null
    }
    if (Test-Path -LiteralPath $SummaryPath) { return }
    $diagnosticFunction = Get-Command Get-BenchmarkSafeExceptionDiagnostic -CommandType Function -ErrorAction SilentlyContinue
    if ($diagnosticFunction) {
        $diagnostic = Get-BenchmarkSafeExceptionDiagnostic $Failure $Stage
    } else {
        $sourceFile = $null
        if ($Failure.InvocationInfo.ScriptName) { $sourceFile = [IO.Path]::GetFileName($Failure.InvocationInfo.ScriptName) }
        $diagnostic = @{stage=$Stage;exception_type=$Failure.Exception.GetType().FullName
            error_id=[string]$Failure.FullyQualifiedErrorId;source_line=[int]$Failure.InvocationInfo.ScriptLineNumber
            source_file=$sourceFile}
    }
    $summary = @{schema=1;verdict='HOLD';acceptance_sample=$false;stage=$Stage;reason=$Reason
        diagnostic=$diagnostic;raw_event_xml_in_summary=$false}
    $stream = [IO.File]::Open($SummaryPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    try { $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($summary|ConvertTo-Json -Depth 10));$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true) }
    finally { $stream.Dispose() }
}

try {
    if ($env:COMPUTERNAME -ine 'KIEMTRA04') { throw 'wrong_vm' }
    if ($PSVersionTable.PSVersion -lt [version]'7.5') { throw 'powershell_version' }
    $NodeCommand = Get-Command node.exe -CommandType Application -ErrorAction Stop
    $nodeVersion = & $NodeCommand.Source --version
    if ($LASTEXITCODE -ne 0 -or $nodeVersion -notmatch '^v24\.') { throw 'node_version' }
    $system32 = Join-Path $env:SystemRoot 'System32'
    $windowsPowerShell = Join-Path $system32 'WindowsPowerShell\v1.0'
    $env:PATH = @($system32,$windowsPowerShell,(Split-Path -Parent $NodeCommand.Source)) -join [IO.Path]::PathSeparator
    if (!(Test-Path -LiteralPath $ZipPath -PathType Leaf) -or !(Test-Path -LiteralPath $Sidecar -PathType Leaf)) { throw 'preparation_artifact_missing' }
    $sideLine = ([IO.File]::ReadAllText($Sidecar)).Trim()
    if ($sideLine -notmatch '^([0-9a-f]{64}) \*Phase-2-Final-Native-Acceptance-R4\.2\.zip$') { throw 'preparation_manifest_invalid' }
    if ((Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Matches[1]) { throw 'preparation_checksum_mismatch' }
    if (!(Test-Path -LiteralPath $Kit -PathType Container)) { Expand-Archive -LiteralPath $ZipPath -DestinationPath $Kit }

    $expectedFiles = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $null = $expectedFiles.Add('Artifact-SHA256.txt')
    foreach ($manifestName in @('Artifact-SHA256.txt','Source-SHA256.txt')) {
        foreach ($line in Get-Content -LiteralPath (Join-Path $Kit $manifestName)) {
            if ($line -notmatch '^([0-9a-f]{64}) \*(.+)$') { throw 'artifact_manifest_invalid' }
            $expected = $Matches[1]
            $relative = $Matches[2]
            if ($relative -match '(^|/)\.\.(/|$)|^[/\\]') { throw 'artifact_manifest_invalid' }
            $relativePath = $relative.Replace('/','\')
            $null = $expectedFiles.Add($relativePath)
            $path = Join-Path $Kit $relativePath
            if (!(Test-Path -LiteralPath $path -PathType Leaf) -or
                (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expected) {
                throw 'artifact_hash_mismatch'
            }
        }
    }
    $kitPrefix = [IO.Path]::GetFullPath($Kit).TrimEnd('\') + '\'
    $actualFiles = @(Get-ChildItem -LiteralPath $Kit -File -Recurse | ForEach-Object { $_.FullName.Substring($kitPrefix.Length) })
    if ($actualFiles.Count -ne $expectedFiles.Count -or @($actualFiles | Where-Object { !$expectedFiles.Contains($_) }).Count -gt 0) {
        throw 'artifact_manifest_file_set_mismatch'
    }

    . (Join-Path $Harness 'Lab-Common.ps1')
    . (Join-Path $Harness 'Event-Fixture-Reference.ps1')
    . (Join-Path $Harness 'Runtime-Diagnostics.ps1')
    . (Join-Path $Harness 'Native-Checkpoint-Policy.ps1')
    . (Join-Path $Harness 'Native-Orchestration-Policy.ps1')
    Assert-NativeCommandResolution 'wevtutil.exe' (Join-Path $system32 'wevtutil.exe') | Out-Null
    Assert-NativeCommandResolution 'powershell.exe' (Join-Path $windowsPowerShell 'powershell.exe') | Out-Null
    Assert-NativeCommandResolution 'node.exe' $NodeCommand.Source | Out-Null
    Assert-BenchmarkAgentIdle
    $null = Assert-NativeOutputAcl $LabRoot
    if ((Get-FileHash -LiteralPath $Manifest -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ManifestSha256) { throw 'approved_manifest_hash_mismatch' }
    if (Test-Path -LiteralPath $OrchestrationRoot) { throw 'native_run_root_exists_preserve_evidence' }
    New-Item -ItemType Directory -Path $OrchestrationRoot -ErrorAction Stop | Out-Null
    $null = Assert-NativeOutputAcl $OrchestrationRoot
    if (Test-Path -LiteralPath $NativeRunRoot) { throw 'native_run_root_exists_preserve_evidence' }

    $RegressionRunner = {
        $checkpointPath = Join-Path $Harness 'Test-NativeCheckpointAcceptance.ps1'
        $integrationPath = Join-Path $Harness 'Test-NativeOrchestrationIntegration.ps1'
        $checkpointRun = Invoke-NativeBoundedProcess (Join-Path $PSHOME 'pwsh.exe') @('-NoLogo','-NoProfile','-File',$checkpointPath) 300 'native_regression_timeout'
        $integrationRun = Invoke-NativeBoundedProcess (Join-Path $PSHOME 'pwsh.exe') @('-NoLogo','-NoProfile','-File',$integrationPath) 180 'native_regression_timeout'
        $stdout = "CHECKPOINT:`n$($checkpointRun.stdout)`nINTEGRATION:`n$($integrationRun.stdout)"
        $stderr = "CHECKPOINT:`n$($checkpointRun.stderr)`nINTEGRATION:`n$($integrationRun.stderr)"
        [IO.File]::WriteAllText((Join-Path $OrchestrationRoot 'regression.stdout'),$stdout,[Text.UTF8Encoding]::new($false))
        [IO.File]::WriteAllText((Join-Path $OrchestrationRoot 'regression.stderr'),$stderr,[Text.UTF8Encoding]::new($false))
        $passed = $checkpointRun.exit_code -eq 0 -and $integrationRun.exit_code -eq 0 -and
            $checkpointRun.stdout -match 'synthetic checkpoint assertions plus read-only Windows System API assertions passed' -and
            $integrationRun.stdout -match 'native orchestration integration assertions passed'
        return @{exit_code=if ($passed) {0} else {1};passed=$passed
            reason=if ($checkpointRun.exit_code -eq 124 -or $integrationRun.exit_code -eq 124) {'native_regression_timeout'} else {'native_regression_gate_failed'}}
    }

    $PreflightRunner = {
        if (Test-Path -LiteralPath $NativeRunRoot) { throw 'native_run_root_exists_preserve_evidence' }
        foreach ($path in @($C3SummaryPath,$C3ResultPath,(Join-Path $C3StateDirectory 'pbra.json'))) {
            if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw 'native_approved_c3_evidence_missing' }
        }
        $manifestObject = [IO.File]::ReadAllText($Manifest) | ConvertFrom-Json -AsHashtable
        if (!$manifestObject.channels -or $manifestObject.channels.Count -lt 1 -or $manifestObject.channels.Count -gt 4) { throw 'native_selector_count_invalid' }
        $selectors = @{}
        foreach ($row in $manifestObject.channels) {
            $channel = [string]$row.channel
            $ids = @($row.event_ids | ForEach-Object { [int]$_ } | Sort-Object -Unique)
            if (!$channel -or !$ids.Count -or $ids.Count -gt 16) { throw 'native_selector_invalid' }
            foreach ($id in $ids) { if (!(Get-BenchmarkProvider $channel $id)) { throw 'native_selector_unsupported' } }
            if ($selectors.ContainsKey($channel)) { throw 'native_channel_duplicate' }
            $selectors[$channel] = $ids
            $identity = Get-NativeSourceIdentity $channel
            Assert-NativeSourceEnabled $identity
        }

        $summary = [IO.File]::ReadAllText($C3SummaryPath) | ConvertFrom-Json -AsHashtable
        $summaryCheck = Assert-NativeHistoricalC3Summary $summary $ManifestSha256
        $summarySampleCheck = Assert-NativeHistoricalC3SummarySample $summary
        $sample = [IO.File]::ReadAllText($C3ResultPath) | ConvertFrom-Json -AsHashtable
        $state = [IO.File]::ReadAllText((Join-Path $C3StateDirectory 'pbra.json')) | ConvertFrom-Json -AsHashtable -Depth 100
        $sampleCheck = Assert-NativeHistoricalC3Result $sample $state @($selectors.Keys)
        $stateManifest = Get-NativeStateManifest $C3StateDirectory
        $summaryHash = (Get-FileHash -LiteralPath $C3SummaryPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $sampleHash = (Get-FileHash -LiteralPath $C3ResultPath -Algorithm SHA256).Hash.ToLowerInvariant()

        $receiptAuditPath = Join-Path $Kit 'engine\tools\receipt-audit.mjs'
        $receipt = Invoke-NativeBoundedProcess $NodeCommand.Source @($receiptAuditPath,$C3StateDirectory) 60 'native_seed_receipt_timeout'
        try { $receiptSummary = $receipt.stdout | ConvertFrom-Json -AsHashtable } catch { throw 'native_seed_receipt_audit_invalid' }
        if ($receipt.exit_code -ne 0 -or !(Test-NativeReceiptSummary $receiptSummary)) { throw 'native_seed_receipt_audit_failed' }
        if (!(Assert-NativeStateManifestContinuity $stateManifest (Get-NativeStateManifest $C3StateDirectory))) { throw 'native_historical_c3_changed' }

        $workload = Get-NativeWorkloadAssessment $selectors 433
        if ($workload.matching_record_count -lt 1) { throw 'native_positive_event_observation_missing' }
        $safe = @{c3_summary_verdict=$summaryCheck.summary_verdict;c3_summary_sample=$summarySampleCheck;c3_sample=$sampleCheck
            c3_state_sha256=$stateManifest.sha256;c3_summary_sha256=$summaryHash;c3_result_sha256=$sampleHash
            required_normalized_retention_days=$workload.required_normalized_retention_days
            authorized_maximum_days=$workload.authorized_maximum_days;matching_record_count=$workload.matching_record_count
            oldest_matching_age_days=$workload.oldest_matching_age_days;workload_sha256=$workload.workload_sha256
            sources=@($workload.records | Group-Object channel | ForEach-Object { @{channel=$_.Name;matching_records=$_.Count} })}
        [IO.File]::WriteAllText((Join-Path $OrchestrationRoot 'read-only-workload-preflight.json'),
            ($safe | ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
        return @{verdict='PASS';safe_summary=$safe;data=@{selectors=$selectors;workload_retention_days=$workload.required_normalized_retention_days
            c3_summary_path=$C3SummaryPath;c3_result_path=$C3ResultPath;c3_state_directory=$C3StateDirectory
            c3_state_manifest=$stateManifest;c3_summary_sha256=$summaryHash;c3_result_sha256=$sampleHash
            c3_summary_verdict=$summaryCheck.summary_verdict;receipt_audit_path=$receiptAuditPath}}
    }

    $AuthorizationRunner = {
        Write-Host 'Regression, C-3, receipt and native workload preflight all PASS. The native child run root is still absent.'
        $confirmed = (Read-Host 'Type RUN-NATIVE-ACCEPTANCE-R4.3 to start one fresh-state native acceptance attempt') -ceq 'RUN-NATIVE-ACCEPTANCE-R4.3'
        return [bool]$confirmed
    }

    $ChildRunner = {
        param($ChildRoot,$Data)
        if (Test-Path -LiteralPath $ChildRoot) { throw 'native_run_root_exists_preserve_evidence' }
        $stateDirectory = Join-Path $ChildRoot 'runtime-state\agent'
        $null = Assert-NativeFreshStateDirectory $stateDirectory $ChildRoot
        $probe = Join-Path $Kit 'bin\phase2_native_acceptance_probe.exe'
        $probeHash = (Get-FileHash -LiteralPath $probe -Algorithm SHA256).Hash.ToLowerInvariant()
        $receiptHash = (Get-FileHash -LiteralPath $Data.receipt_audit_path -Algorithm SHA256).Hash.ToLowerInvariant()
        $processResult = Invoke-NativeBoundedProcess (Join-Path $PSHOME 'pwsh.exe') @(
            '-NoLogo','-NoProfile','-File',(Join-Path $Harness 'Native-Checkpoint-Acceptance.ps1'),
            '-RunRoot',$ChildRoot,'-StateDirectory',$stateDirectory,
            '-ApprovedManifest',$Manifest,'-ApprovedManifestSha256',$ManifestSha256,
            '-NativeProbe',$probe,'-NativeProbeSha256',$probeHash,
            '-ReceiptAudit',$Data.receipt_audit_path,'-ReceiptAuditSha256',$receiptHash,
            '-LabApproved','KIEMTRA04','-AuthorizedRetentionMaximumDays','433',
            '-SeedRunSummarySha256',$Data.c3_summary_sha256,'-SeedSampleResultSha256',$Data.c3_result_sha256
        ) 1800 'native_child_timeout'
        $childSummary = $null
        $childSummaryPath = Join-Path $ChildRoot 'native-acceptance-summary.json'
        if (Test-Path -LiteralPath $childSummaryPath -PathType Leaf) {
            try { $childSummary = [IO.File]::ReadAllText($childSummaryPath) | ConvertFrom-Json -AsHashtable }
            catch { throw 'native_summary_invalid' }
        }
        return (New-NativeChildRunnerResult $processResult $childSummary)
    }

    $HistoryVerifier = {
        param($Data)
        $after = Get-NativeStateManifest $Data.c3_state_directory
        $preserved = (Assert-NativeStateManifestContinuity $Data.c3_state_manifest $after) -and
            ((Get-FileHash -LiteralPath $Data.c3_summary_path -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $Data.c3_summary_sha256) -and
            ((Get-FileHash -LiteralPath $Data.c3_result_path -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $Data.c3_result_sha256)
        return @{preserved=$preserved;safe_summary=@{state_sha256=$after.sha256
            summary_sha256=$Data.c3_summary_sha256;result_sha256=$Data.c3_result_sha256
            original_summary_verdict=$Data.c3_summary_verdict}}
    }

    $result = Invoke-NativeAcceptanceOrchestration -OrchestrationRoot $OrchestrationRoot -ChildRunRoot $NativeRunRoot `
        -RegressionRunner $RegressionRunner -PreflightRunner $PreflightRunner -AuthorizationRunner $AuthorizationRunner `
        -ChildRunner $ChildRunner -HistoryVerifier $HistoryVerifier
    $Verdict = [string]$result.verdict
} catch {
    $failure = $_
    try { $reason = Get-BenchmarkFailureCode $failure } catch { $reason = 'stage_exception' }
    if ($reason -ceq 'stage_exception' -and $failure.Exception.Message -match '^native_[a-z0-9_]+$') { $reason = $failure.Exception.Message }
    Write-R42EarlySummary $reason $failure
    $Verdict = 'HOLD'
} finally {
    [Environment]::SetEnvironmentVariable('PATH',$OriginalPath,'Process')
}

Write-Output ('NATIVE_ACCEPTANCE_SUMMARY=' + $SummaryPath)
if (Test-Path -LiteralPath $SummaryPath -PathType Leaf) { Get-Content -LiteralPath $SummaryPath -Raw }
if ($Verdict -cne 'PASS') { exit 2 }

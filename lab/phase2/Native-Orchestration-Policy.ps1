function Invoke-NativeAcceptanceOrchestration {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$OrchestrationRoot,
        [Parameter(Mandatory)][string]$ChildRunRoot,
        [Parameter(Mandatory)][scriptblock]$RegressionRunner,
        [Parameter(Mandatory)][scriptblock]$PreflightRunner,
        [Parameter(Mandatory)][scriptblock]$AuthorizationRunner,
        [Parameter(Mandatory)][scriptblock]$ChildRunner,
        [Parameter(Mandatory)][scriptblock]$HistoryVerifier
    )
    Set-StrictMode -Version Latest
    $orchestration = [IO.Path]::GetFullPath($OrchestrationRoot).TrimEnd('\')
    $childRoot = [IO.Path]::GetFullPath($ChildRunRoot).TrimEnd('\')
    if (!(Test-Path -LiteralPath $orchestration -PathType Container)) { throw 'native_orchestration_root_unavailable' }
    if (!$childRoot.StartsWith($orchestration + '\',[StringComparison]::OrdinalIgnoreCase)) {
        throw 'native_child_root_invalid'
    }
    if (Test-Path -LiteralPath $childRoot) { throw 'native_run_root_exists_preserve_evidence' }

    $summaryPath = Join-Path $orchestration 'native-acceptance-summary.json'
    if (Test-Path -LiteralPath $summaryPath) { throw 'native_summary_exists_preserve_evidence' }
    $summary = @{schema=1;verdict='HOLD';acceptance_sample=$false;stage='regression_gate'
        reason='native_regression_not_run';raw_event_xml_in_summary=$false}
    $preflightData = $null
    $childAttempted = $false
    try {
        $regression = & $RegressionRunner
        if ($null -eq $regression) {
            $summary.reason = 'native_regression_gate_failed'
            return $summary
        }
        if ([int]$regression.exit_code -ne 0 -or !$regression.passed) {
            $summary.reason = if ($regression.reason) { [string]$regression.reason } else { 'native_regression_gate_failed' }
            return $summary
        }
        $summary.regression_gate = 'PASS'

        $summary.stage = 'preflight'
        $preflight = & $PreflightRunner
        if ($null -eq $preflight) {
            $summary.reason = 'native_preflight_not_pass'
            return $summary
        }
        if ($preflight.verdict -cne 'PASS') {
            $summary.verdict = if ($preflight.verdict -ceq 'FAIL') { 'FAIL' } else { 'HOLD' }
            $summary.reason = if ($preflight.reason) { [string]$preflight.reason } else { 'native_preflight_not_pass' }
            $summary.preflight = $preflight.safe_summary
            return $summary
        }
        $preflightData = $preflight.data
        $summary.preflight = $preflight.safe_summary
        if (Test-Path -LiteralPath $childRoot) { throw 'native_run_root_exists_preserve_evidence' }

        $summary.stage = 'operator_authorization'
        $authorizationOutput = @(& $AuthorizationRunner)
        if ($authorizationOutput.Count -ne 1 -or $authorizationOutput[0] -isnot [bool]) {
            $summary.reason = 'native_operator_authorization_invalid'
            return $summary
        }
        if ($authorizationOutput[0] -ne $true) {
            $summary.reason = 'native_operator_authorization_not_given'
            return $summary
        }

        $summary.stage = 'native_child'
        $childAttempted = $true
        $childOutput = @(& $ChildRunner $childRoot $preflightData)
        if ($childOutput.Count -ne 1 -or !(Test-NativeChildRunnerResult $childOutput[0])) {
            throw 'native_child_result_invalid'
        }
        $child = $childOutput[0]
        $summary.child_process = @{exit_code=[int]$child.exit_code;stdout_bytes=[long]$child.stdout_bytes
            stderr_bytes=[long]$child.stderr_bytes;stdout_sha256=[string]$child.stdout_sha256
            stderr_sha256=[string]$child.stderr_sha256}
        if ($null -eq $child -or $null -eq $child.summary) {
            $summary.verdict = 'HOLD'
            $summary.reason = 'native_child_summary_missing'
        } elseif ([int]$child.exit_code -eq 0 -and $child.summary.verdict -ceq 'PASS' -and
            $child.summary.acceptance_sample -eq $true) {
            $summary.verdict = 'PASS'
            $summary.acceptance_sample = $true
            $summary.reason = $null
            $summary.native_summary = $child.summary
        } else {
            $summary.verdict = if ($child.summary.verdict -ceq 'FAIL') { 'FAIL' } else { 'HOLD' }
            $summary.reason = if ($child.summary.reason) { [string]$child.summary.reason } else { 'native_child_not_pass' }
            $summary.native_summary = $child.summary
        }
    } catch {
        $failure = $_
        try { $reason = Get-BenchmarkFailureCode $failure } catch { $reason = 'stage_exception' }
        if ($reason -ceq 'stage_exception' -and $failure.Exception.Message -match '^native_[a-z0-9_]+$') {
            $reason = $failure.Exception.Message
        }
        $summary.verdict = if ($childAttempted) { 'HOLD' } else { 'HOLD' }
        $summary.acceptance_sample = $false
        $summary.reason = $reason
        $summary.diagnostic = Get-BenchmarkSafeExceptionDiagnostic $failure ([string]$summary.stage)
    } finally {
        if ($childAttempted) {
            $summary.stage = 'historical_integrity'
            try {
                $history = & $HistoryVerifier $preflightData
                if ($null -eq $history -or $history.preserved -ne $true) {
                    $summary.verdict = 'FAIL'
                    $summary.acceptance_sample = $false
                    $summary.reason = 'native_historical_c3_changed'
                    $summary.historical_c3_integrity = 'FAIL'
                } else {
                    $summary.historical_c3_integrity = 'PASS'
                    $summary.historical_c3 = $history.safe_summary
                }
            } catch {
                $summary.verdict = 'FAIL'
                $summary.acceptance_sample = $false
                $summary.reason = 'native_historical_c3_changed'
                $summary.historical_c3_integrity = 'FAIL'
                $summary.historical_diagnostic = Get-BenchmarkSafeExceptionDiagnostic $_ 'historical_integrity'
            }
        }
        if ($summary.stage -ne 'historical_integrity') { $summary.final_stage = [string]$summary.stage }
        $summary.stage = 'complete'
        $json = $summary | ConvertTo-Json -Depth 16
        $stream = [IO.File]::Open($summaryPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
        try {
            $bytes = [Text.UTF8Encoding]::new($false).GetBytes($json)
            $stream.Write($bytes,0,$bytes.Length)
            $stream.Flush($true)
        } finally { $stream.Dispose() }
    }
    return $summary
}

function New-NativeChildRunnerResult($ProcessResult,$Summary) {
    if ($null -eq $ProcessResult -or $ProcessResult -isnot [System.Collections.IDictionary] -or
        !$ProcessResult.Contains('exit_code') -or !$ProcessResult.Contains('stdout') -or !$ProcessResult.Contains('stderr') -or
        $ProcessResult.exit_code -isnot [int] -or $ProcessResult.stdout -isnot [string] -or
        $ProcessResult.stderr -isnot [string]) { throw 'native_child_result_invalid' }
    if ($null -ne $Summary -and $Summary -isnot [System.Collections.IDictionary]) { throw 'native_child_result_invalid' }
    $utf8 = [Text.Encoding]::UTF8
    return @{
        exit_code=[int]$ProcessResult.exit_code
        summary=$Summary
        stdout_bytes=[long]$utf8.GetByteCount($ProcessResult.stdout)
        stderr_bytes=[long]$utf8.GetByteCount($ProcessResult.stderr)
        stdout_sha256=(Get-Sha256 ($utf8.GetBytes($ProcessResult.stdout)))
        stderr_sha256=(Get-Sha256 ($utf8.GetBytes($ProcessResult.stderr)))
    }
}

function Test-NativeChildRunnerResult($Result) {
    if ($null -eq $Result -or $Result -isnot [System.Collections.IDictionary]) { return $false }
    foreach ($key in @('exit_code','summary','stdout_bytes','stderr_bytes','stdout_sha256','stderr_sha256')) {
        if (!$Result.Contains($key)) { return $false }
    }
    if ($Result.Keys.Count -ne 6) { return $false }
    if ($Result.exit_code -isnot [int] -or $Result.stdout_bytes -isnot [long] -or
        $Result.stderr_bytes -isnot [long] -or $Result.stdout_bytes -lt 0 -or $Result.stderr_bytes -lt 0 -or
        $Result.stdout_sha256 -isnot [string] -or $Result.stdout_sha256 -notmatch '^[0-9a-f]{64}$' -or
        $Result.stderr_sha256 -isnot [string] -or $Result.stderr_sha256 -notmatch '^[0-9a-f]{64}$') { return $false }
    if ($null -ne $Result.summary -and $Result.summary -isnot [System.Collections.IDictionary]) { return $false }
    return $true
}

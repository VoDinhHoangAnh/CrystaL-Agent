#Requires -Version 7.5
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Runtime-Diagnostics.ps1')
. (Join-Path $PSScriptRoot 'Lab-Common.ps1')
. (Join-Path $PSScriptRoot 'Native-Checkpoint-Policy.ps1')
. (Join-Path $PSScriptRoot 'Native-Orchestration-Policy.ps1')

$script:AssertionCount = 0
function Assert-Integration([bool]$Condition,[string]$Name) {
    $script:AssertionCount++
    if (!$Condition) { throw "native_orchestration_integration_failed:$Name" }
}

$passingC3Gates = @{event_loss='PASS';checkpoint='PASS';archive='PASS';recovery='PASS'}
$historicalSummary = @{verdict='FAIL';fixture_sha256=('a'*64);runs=@(
    @{variant='A';repeat=2;verdict='FAIL';gates=$passingC3Gates},
    @{variant='C';repeat=3;verdict='PASS';gates=$passingC3Gates})}
$sampleCheck = Assert-NativeHistoricalC3SummarySample $historicalSummary
Assert-Integration ($sampleCheck.sample_count -eq 1 -and $sampleCheck.gates.recovery -ceq 'PASS' -and
    $historicalSummary.verdict -ceq 'FAIL') 'c3-summary-four-gates-pass-historical-fail-preserved'
$c3State = @{checkpoints=@{Security=@{record_id=[long]104}}}
$c3Result = @{variant='C';repeat=3;verdict='PASS';gates=$passingC3Gates
    after_recovery=@{channels=@(@{channel='Security';checkpoint_gate='PASS';event_gate='PASS';checkpoint=[long]104
        expected=1;raw_count=1;normalized_count=1;archived_count=1})}}
Assert-Integration ((Assert-NativeHistoricalC3Result $c3Result $c3State @('Security')).channels_verified -eq 1) 'c3-result-four-gates-and-accounting-pass'
$boundedShape = New-NativeChildRunnerResult @{exit_code=[int]0;stdout='out';stderr='err'} @{verdict='PASS';acceptance_sample=$true}
Assert-Integration ((Test-NativeChildRunnerResult $boundedShape)) 'child-result-valid-hashtable-shape'
$unexpectedChildKey = $boundedShape.Clone()
$unexpectedChildKey.extra = 'unreviewed'
Assert-Integration (!(Test-NativeChildRunnerResult $unexpectedChildKey)) 'child-result-extra-key-rejected'
foreach ($gateName in @('event_loss','checkpoint','archive','recovery')) {
    $badGates = $passingC3Gates.Clone()
    $badGates[$gateName] = 'FAIL'
    $badSummary = @{runs=@(@{variant='C';repeat=3;verdict='PASS';gates=$badGates})}
    try { Assert-NativeHistoricalC3SummarySample $badSummary | Out-Null; throw "summary-$gateName-failure-accepted" }
    catch { if ($_.Exception.Message -cne 'native_seed_gate_invalid') { throw } }
    $badResult = $c3Result.Clone()
    $badResult.gates = $badGates
    try { Assert-NativeHistoricalC3Result $badResult $c3State @('Security') | Out-Null; throw "result-$gateName-failure-accepted" }
    catch { if ($_.Exception.Message -cne 'native_seed_gate_invalid') { throw } }
    Assert-Integration ($historicalSummary.verdict -ceq 'FAIL') "historical-summary-remains-fail-after-$gateName-check"
}

$tempRoot = Join-Path $env:TEMP ('native-orchestration-integration-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $tempRoot
try {
    foreach ($mode in @('PASS','FAIL','HOLD')) {
        $orchestrationRoot = Join-Path $tempRoot $mode
        $childRoot = Join-Path $orchestrationRoot 'native-sample'
        $null = New-Item -ItemType Directory -Path $orchestrationRoot
        $childAbsentMarker = Join-Path $orchestrationRoot 'child-observed-absent.txt'
        $historyMarker = Join-Path $orchestrationRoot 'history-verifier-called.txt'
        $regressionRunner = { return @{exit_code=0;passed=$true} }.GetNewClosure()
        $preflightRunner = { return @{verdict='PASS';safe_summary=@{fixture='pinned'};data=@{token='synthetic'}} }.GetNewClosure()
        $authorizationRunner = { Write-Host 'synthetic confirmation accepted'; return $true }.GetNewClosure()
        $childRunner = {
            param($RequestedRoot,$Data)
            if (Test-Path -LiteralPath $RequestedRoot) { throw 'native_run_root_exists_preserve_evidence' }
            [IO.File]::WriteAllText($childAbsentMarker,'child path absent before child callback')
            $null = New-Item -ItemType Directory -Path $RequestedRoot
            $null = New-Item -ItemType Directory -Path (Join-Path $RequestedRoot 'runtime-state\agent')
            $exit = if ($mode -ceq 'PASS') {0} elseif ($mode -ceq 'FAIL') {1} else {2}
            $sample = @{verdict=$mode;acceptance_sample=($mode -ceq 'PASS');reason=if ($mode -ceq 'PASS') {$null} else {"synthetic_$($mode.ToLowerInvariant())"}}
            [IO.File]::WriteAllText((Join-Path $RequestedRoot 'native-acceptance-summary.json'),($sample|ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))
            $process = @{exit_code=[int]$exit;stdout="child stdout $mode";stderr="child stderr $mode"}
            return (New-NativeChildRunnerResult $process $sample)
        }.GetNewClosure()
        $historyVerifier = { param($Data) [IO.File]::WriteAllText($historyMarker,'history checked'); return @{preserved=$true;safe_summary=@{preserved=$true}} }.GetNewClosure()

        $result = Invoke-NativeAcceptanceOrchestration -OrchestrationRoot $orchestrationRoot -ChildRunRoot $childRoot `
            -RegressionRunner $regressionRunner -PreflightRunner $preflightRunner -AuthorizationRunner $authorizationRunner `
            -ChildRunner $childRunner -HistoryVerifier $historyVerifier
        $expectedVerdict = if ($mode -ceq 'PASS') {'PASS'} elseif ($mode -ceq 'FAIL') {'FAIL'} else {'HOLD'}
        Assert-Integration ((Test-Path -LiteralPath $childAbsentMarker -PathType Leaf)) "$mode-parent-did-not-create-child-root"
        Assert-Integration ((Test-Path -LiteralPath $childRoot -PathType Container)) "$mode-child-created-root"
        Assert-Integration ($result.verdict -ceq $expectedVerdict) "$mode-parent-verdict"
        Assert-Integration ($result.acceptance_sample -eq ($mode -ceq 'PASS')) "$mode-acceptance-sample-flag"
        Assert-Integration ((Test-Path -LiteralPath $historyMarker -PathType Leaf)) "$mode-history-integrity-ran"
        $finalPath = Join-Path $orchestrationRoot 'native-acceptance-summary.json'
        Assert-Integration ((Test-Path -LiteralPath $finalPath -PathType Leaf)) "$mode-final-summary-exists"
        $persisted = [IO.File]::ReadAllText($finalPath) | ConvertFrom-Json -AsHashtable
        Assert-Integration ($persisted.verdict -ceq $expectedVerdict -and $persisted.stage -ceq 'complete') "$mode-final-summary-matches"
        Assert-Integration ($persisted.child_process.stdout_bytes -gt 0 -and $persisted.child_process.stderr_bytes -gt 0 -and
            $persisted.child_process.stdout_sha256 -match '^[0-9a-f]{64}$' -and $persisted.child_process.stderr_sha256 -match '^[0-9a-f]{64}$') "$mode-child-streams-isolated-and-hashed"
    }

    foreach ($authCase in @('false','null','string','multiple')) {
        $orchestrationRoot = Join-Path $tempRoot ("auth-$authCase")
        $childRoot = Join-Path $orchestrationRoot 'native-sample'
        $null = New-Item -ItemType Directory -Path $orchestrationRoot
        $childCalledMarker = Join-Path $orchestrationRoot 'child-called.txt'
        $authRunner = switch ($authCase) {
            'false' { { return $false } }
            'null' { { return $null } }
            'string' { { return 'true' } }
            'multiple' { { Write-Output $true; return $true } }
        }
        $result = Invoke-NativeAcceptanceOrchestration -OrchestrationRoot $orchestrationRoot -ChildRunRoot $childRoot `
            -RegressionRunner { return @{exit_code=0;passed=$true} } `
            -PreflightRunner { return @{verdict='PASS';safe_summary=@{};data=@{}} } `
            -AuthorizationRunner $authRunner `
            -ChildRunner { [IO.File]::WriteAllText($childCalledMarker,'unexpected'); throw 'child_must_not_run' } `
            -HistoryVerifier { throw 'history_must_not_run' }
        $expectedReason = if ($authCase -ceq 'false') {'native_operator_authorization_not_given'} else {'native_operator_authorization_invalid'}
        Assert-Integration ($result.verdict -ceq 'HOLD' -and $result.reason -ceq $expectedReason) "authorization-$authCase-rejected"
        Assert-Integration (!(Test-Path -LiteralPath $childCalledMarker) -and !(Test-Path -LiteralPath $childRoot)) "authorization-$authCase-blocks-child"
    }

    $noisyRoot = Join-Path $tempRoot 'child-stdout-noise'
    $noisyChild = Join-Path $noisyRoot 'native-sample'
    $null = New-Item -ItemType Directory -Path $noisyRoot
    $noisyResult = Invoke-NativeAcceptanceOrchestration -OrchestrationRoot $noisyRoot -ChildRunRoot $noisyChild `
        -RegressionRunner { return @{exit_code=0;passed=$true} } `
        -PreflightRunner { return @{verdict='PASS';safe_summary=@{};data=@{}} } `
        -AuthorizationRunner { return $true } `
        -ChildRunner { Write-Output 'synthetic stdout must not become child result'; return (New-NativeChildRunnerResult @{exit_code=[int]0;stdout='captured separately';stderr=''} @{verdict='PASS';acceptance_sample=$true}) } `
        -HistoryVerifier { return @{preserved=$true;safe_summary=@{preserved=$true}} }
    Assert-Integration ($noisyResult.verdict -ceq 'HOLD' -and $noisyResult.reason -ceq 'native_child_result_invalid' -and
        !$noisyResult.acceptance_sample) 'child-extra-stdout-object-rejected'

    if ($PSVersionTable.PSVersion.Major -ge 7) {
        $command = '[Console]::Out.WriteLine("R43-CHILD-STDOUT"); [Console]::Error.WriteLine("R43-CHILD-STDERR"); exit 0'
        $bounded = Invoke-NativeBoundedProcess (Join-Path $PSHOME 'pwsh.exe') @('-NoLogo','-NoProfile','-Command',$command) 15 'native_test_child_timeout'
        $wrapped = New-NativeChildRunnerResult $bounded @{verdict='PASS';acceptance_sample=$true}
        Assert-Integration ($bounded.exit_code -eq 0 -and $bounded.stdout -match 'R43-CHILD-STDOUT' -and
            $bounded.stderr -match 'R43-CHILD-STDERR') 'real-bounded-process-captures-stdout-and-stderr-separately'
        Assert-Integration ((Test-NativeChildRunnerResult $wrapped) -and $wrapped.stdout_bytes -gt 0 -and $wrapped.stderr_bytes -gt 0) 'bounded-process-produces-one-valid-child-hashtable'
    }

    $blockedRoot = Join-Path $tempRoot 'preflight-hold'
    $blockedChild = Join-Path $blockedRoot 'native-sample'
    $null = New-Item -ItemType Directory -Path $blockedRoot
    $blockedChildMarker = Join-Path $blockedRoot 'child-must-not-run.txt'
    $blockedResult = Invoke-NativeAcceptanceOrchestration -OrchestrationRoot $blockedRoot -ChildRunRoot $blockedChild `
        -RegressionRunner { return @{exit_code=0;passed=$true} } `
        -PreflightRunner { return @{verdict='HOLD';reason='synthetic_preflight_hold';safe_summary=@{}} } `
        -AuthorizationRunner { throw 'authorization_must_not_run' } `
        -ChildRunner { [IO.File]::WriteAllText($blockedChildMarker,'unexpected child call'); throw 'child_must_not_run' } `
        -HistoryVerifier { throw 'history_must_not_run' }
    Assert-Integration ($blockedResult.verdict -ceq 'HOLD' -and !(Test-Path -LiteralPath $blockedChildMarker)) 'preflight-hold-blocks-child'
    Assert-Integration (!(Test-Path -LiteralPath $blockedChild)) 'preflight-hold-keeps-child-root-absent'

    $existingRoot = Join-Path $tempRoot 'already-existing'
    $existingChild = Join-Path $existingRoot 'native-sample'
    $null = New-Item -ItemType Directory -Path $existingChild -Force
    $marker = Join-Path $existingChild 'preserve.txt'
    [IO.File]::WriteAllText($marker,'historical marker')
    try {
        Invoke-NativeAcceptanceOrchestration -OrchestrationRoot $existingRoot -ChildRunRoot $existingChild `
            -RegressionRunner { throw 'callback_must_not_run' } -PreflightRunner { throw 'callback_must_not_run' } `
            -AuthorizationRunner { throw 'callback_must_not_run' } -ChildRunner { throw 'callback_must_not_run' } `
            -HistoryVerifier { throw 'callback_must_not_run' } | Out-Null
        throw 'existing child path was accepted'
    } catch { if ($_.Exception.Message -cne 'native_run_root_exists_preserve_evidence') { throw } }
    Assert-Integration ([IO.File]::ReadAllText($marker) -ceq 'historical marker') 'existing-child-evidence-preserved'
}
finally {
    Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Output "$script:AssertionCount native orchestration integration assertions passed"

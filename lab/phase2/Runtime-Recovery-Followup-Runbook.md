# Phase 2 runtime recovery follow-up on the approved VM

The original A-2 and A/B/C benchmark retain **FAIL**. This runbook prepares one diagnostic attempt. Its output provides no qualifying A/B/C sample. Preserve the original result directories and return only reviewed JSON summaries. A missing or changed fixture, a preflight hold, or a run where the failure does not recur concludes this attempt without a retry.

## 1. After reboot

Use a dedicated PowerShell 7.5+ session under the same approved account. Confirm the VM and its approved snapshot, the protected lab path and the previously approved fixture. Ask the lab owner to stop any other CrystaL Agent before proceeding. The harness checks the known service and process names. The owner checks any renamed executables. The harness does not stop a running service or process during preflight.

Place the reviewed package at a local path and obtain its SHA-256 separately. Verify the package and every extracted preparation member as in section 2 of the [Windows acceptance runbook](Live-03-Windows-Acceptance-Runbook.md). Use the updated package's lab directory with the verified baseline, candidate and Inventory probe binaries. Reuse the approved fixture manifest and independently reviewed inventory snapshot/report pair. `Runtime-ABC.ps1` checks their hashes and validates the inventory reference with the selected policy before running the collector. If the Windows log changed on reboot, keep HOLD and report the preflight result. Do not generate a replacement reference to make this diagnostic pass.

Use a separate, empty output directory under the protected lab root. Supply the original approved fixture and reviewed inventory reference pair and the approved hashes. Run the following before starting the diagnostic.

~~~powershell
$ExpectedComputer = Read-Host 'Approved VM computer name'
if (!$ExpectedComputer -or $env:COMPUTERNAME -ine $ExpectedComputer) { throw 'Wrong VM' }
if ($PSVersionTable.PSVersion -lt [version]'7.5') { throw 'PowerShell 7.5+ required' }
$NodeVersion = node --version
if ($LASTEXITCODE -ne 0 -or $NodeVersion -notmatch '^v24\.') { throw 'Node.js 24 is required' }
$Kit = Read-Host 'Verified updated preparation directory'
$Lab = Join-Path $Kit 'lab'
$WorkRoot = Read-Host 'Existing empty protected diagnostic output directory'
Get-Acl -LiteralPath $WorkRoot | Format-List Owner,AccessToString
$Hashes = @{}
foreach ($line in Get-Content -LiteralPath (Join-Path $Kit 'Artifact-SHA256.txt')) {
    if ($line -notmatch '^([a-f0-9]{64})  ([A-Za-z0-9._/-]+)$') { throw 'Invalid artifact manifest' }
    $Hashes[$Matches[2]] = $Matches[1]
}
$Fixture = Read-Host 'Original approved fixture manifest path'
$FixtureHash = Read-Host 'Previously approved fixture manifest SHA-256'
$Report = Read-Host 'Reviewed inventory coverage report path'
$ReportHash = Read-Host 'Previously approved inventory coverage report SHA-256'
$Reference = Read-Host 'Reviewed inventory export path'
$ReferenceHash = Read-Host 'Previously approved inventory export SHA-256'
$Engine = Join-Path $WorkRoot 'Engine'
New-Item -ItemType Directory -Path $Engine -ErrorAction Stop | Out-Null
tar.exe -xf (Join-Path $Kit 'artifacts/aegispulse-engine-1.0.2-phase2-r3.tgz') -C $Engine
if ($LASTEXITCODE -ne 0) { throw 'Cannot extract packaged Engine' }
$Abc = @{
    LabApproved=$true; WorkRoot=$WorkRoot; FixtureManifest=$Fixture; FixtureSha256=$FixtureHash
    BaselineProbe=(Join-Path $Kit 'probes/baseline/phase2_runtime_probe.exe')
    BaselineSha256=$Hashes['probes/baseline/phase2_runtime_probe.exe']
    CandidateProbe=(Join-Path $Kit 'probes/candidate/phase2_runtime_probe.exe')
    CandidateSha256=$Hashes['probes/candidate/phase2_runtime_probe.exe']
    InventoryProbe=(Join-Path $Kit 'probes/candidate/phase2_inventory_probe.exe')
    InventorySha256=$Hashes['probes/candidate/phase2_inventory_probe.exe']
    InventoryContract=(Join-Path $Engine 'package/src/inventory-contract.mjs')
    InventoryContractSha256='8d31e2d2912d09dc060fa24319ae1877f1f59f979f2cc191ee3220565fd305d6'
    ReceiptAudit=(Join-Path $Engine 'package/tools/receipt-audit.mjs')
    ReceiptAuditSha256='29f2c0804487e361fbdfbd57bc45575e6f59d6a70f7a9a54c928320a467784dd'
    InventoryReference=$Reference; InventoryReferenceSha256=$ReferenceHash
    InventoryCoverageReport=$Report; InventoryCoverageSha256=$ReportHash
    InventoryPolicy='scoped-inventory-v1'; NormalizedRetentionDays=433
}
~~~

The 433-day setting applies only to the lab processes started by this invocation. Use it for this approved historical fixture while the retention preflight remains valid. The preflight requires the oldest fixture event to survive the next trial, including reopening state. Normalized retention uses event time. Raw retention uses observed time for processed records. Production defaults are unchanged. A retention hold goes back to the lab owner for a documented fixture and retention decision.

## 2. One optional direct query diagnostic

This checks local Event Log query paths before the diagnostic trial. It reports exit codes and elapsed times for local log info, one exact-anchor lookup, and one provider-filtered lookup past the pinned terminal checkpoint. It discards Windows output and is not the original production call. A successful command does not validate the anchor fingerprint or prove the old failure was transient.

~~~powershell
& (Join-Path $Lab 'Test-RecoveryEventQueries.ps1') -LabApproved -FixtureManifest $Abc.FixtureManifest -FixtureSha256 $Abc.FixtureSha256
$QueryDiagnosticExit = $LASTEXITCODE
~~~

## 3. One baseline recovery diagnostic

Pick one observation and record the selection before starting. The normal-cutoff diagnostic preserves the 3-second recovery window and checks whether the symptom recurs. The approved extended diagnostic uses the original baseline binary for the fresh phase and a separate baseline-based probe for one recovery process. It observes for at least 45 seconds with already-persisted terminal checkpoints and records changes in persisted health. It leaves the 30-second production retry schedule in place. It could miss a late retry or show no failure if the original failure was tied to stopping at three seconds. The harness does not turn a clean diagnostic or a later recovery into a historical benchmark PASS.

~~~powershell
# Choose exactly one invocation for this investigation. Save the selected command and input hashes.
$DiagnosticProbe = Join-Path $Kit 'probes\diagnostic\phase2_recovery_diagnostic_probe.exe'
$DiagnosticHash = $Hashes['probes/diagnostic/phase2_recovery_diagnostic_probe.exe']
$Diagnostic = @{ DiagnosticBaselineAOnce=$true }
# To use the existing 3-second probe, omit the next two assignments before running the single invocation.
$Diagnostic.DiagnosticRetryProbe = $DiagnosticProbe
$Diagnostic.DiagnosticRetryProbeSha256 = $DiagnosticHash
& (Join-Path $Lab 'Runtime-ABC.ps1') @Abc @Diagnostic
$DiagnosticExit = $LASTEXITCODE
~~~

The result is `diagnostic-a-*/runtime-diagnostic.json` under `WorkRoot`. `acceptance_sample` must be false. Preserve both `fresh` and `after_recovery` gates, the sanitized collector status and reason, `recovery_runtime`, stderr classification and byte count, retry timing, and the timeline when extended mode was selected. `FAIL` diagnoses a failed trial and `HOLD` marks a nonqualifying or incomplete investigation result. The diagnostic uses fresh state to avoid modifying historical A-2 evidence. Close this dedicated PowerShell session to discard its lab-only environment.

## 4. Return evidence and stop

Return the reviewed JSON summaries, binary/report/fixture hashes and the original A-2 sanitized post-fresh and post-recovery collector health, including `last_success`, `retry_at` and checkpoint. If available, provide original recovery start and stop timestamps, graceful exit time, process exit code and a sanitized Event Log error code or query stage. Keep original stderr/stdout, Event Log XML, captures, identifiers and SQLite in the protected VM. Do not clear logs, change Windows Event Log configuration, inject an error, disable a service, run extra attempts, or replace any failed sample.

A separate decision is required before applying an extended recovery window to the acceptance benchmark. The normal A/B/C command still uses the original probes, existing checkpoints and archive checks, and the same resource and 20% gates. Do not launch a replacement A/B/C run under this diagnostic plan.

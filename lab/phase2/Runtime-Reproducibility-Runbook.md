# Phase 2 runtime replay and live acceptance runbook

**Phase 2 final verdict: PASS.** Historical A-2 recovery FAIL and original A/B/C FAIL remain unchanged. Offline replay evaluates deterministic runtime/performance behavior; it does not replace native Windows Event Log acceptance.

## Reviewed identities and artifact hashes

| Artifact | SHA-256 | Scope |
|---|---|---|
| Baseline source | `602fc72ab683dbdab51d2b3c3867770c6faf0707` | Accepted Phase 1 commit |
| Candidate source | `8f2efe0cbd177f3c85e9422700494489a7ea1f33` | Reviewed Phase 2 candidate |
| Baseline replay probe | `7dd124b2bf0157199a39947de1eed3fec03ca0318f5136def7906edfaaca6e83` | Harness binary, not production Agent |
| Candidate replay probe | `ad6a31b7d4673e6e013be969d4871682089afacaa55c2e88090cd475c2d6d1a9` | Harness binary, not production Agent |
| Replay shim | `1cc4373deea9f4c81f9544a2ea8660d6383cc30dda994f587e75a4a35b02ebd7` | Harness-only `wevtutil.exe` |
| Approved inventory probe | `d6f3b47847a39f4dca07a5f1a96b7cb5fab31c13e2243ea72bc3176a2d839cc4` | Previously accepted measurement probe |
| Packaged Engine | `da7bca0082a94c6404aa2800793d1ca88ca01b56d3938e0b7489e177d9c18dd3` | AegisPulse Engine package archive |
| Original approved source manifest | `28583eb1c843c6f281230f29c6ecf2a62a021f212ff27c64797f45b1d2c38eca` | `postboot-manifest.json` |
| Approved scoped inventory coverage report | `8801f4d9b985187b97b64d22be13a80fe304918a899c04550bdc86352cf19ec1` | VM protected storage; never copy into prep ZIP |
| Approved inventory reference | `7db880dee4f876f24d06c34e49a8eadacf34fe5f3939c7d588ca1d06d565fb48` | VM protected storage; never copy into prep ZIP |

The replay probe and shim source are identical in both detached build worktrees where applicable, and were built with locked dependencies. Their CPU and working-set data describe the probe process and replay-shim child process separately. They do not describe native Windows Event Log collection resource use.

## Fixed VM paths

Use only the approved isolated Windows Server 2022 VM. These paths refer to its prior accepted run:

```powershell
$Root = 'C:\Phase2Lab\Live-04\Run-20261226-092836'
$OriginalFixtureDir = Join-Path $Root 'Benchmark-20261226-094758\Final-Retention-20261226-112253'
$OriginalManifest = Join-Path $OriginalFixtureDir 'postboot-manifest.json'
$PreparationZip = Join-Path $Root 'Phase-2-Replay-Final-Preparation.zip'
$PreparationDir = Join-Path $Root 'Phase-2-Replay-Final-Preparation'
$ReplayOutputRoot = Join-Path $Root 'Replay-Final-Runs'
$CoverageReport = Join-Path $OriginalFixtureDir 'Coverage\coverage-19d77b445d014d4ab58dea3818825716\coverage.json'
$InventoryReference = Join-Path $OriginalFixtureDir 'Coverage\coverage-19d77b445d014d4ab58dea3818825716\33f3dc1f-e933-47ea-a7ae-b05d6a4ba8b9.inventory'
```

The original manifest must hash to the value above. The replay harness uses the approved Security subset (247 records) and System subset (27 records); the four additional Security records observed later remain outside the fixture and outside the replay workload. The source manifest and fixture XML stay in protected VM storage.

The coverage report and inventory reference already exist in the protected VM folder shown above. They are inputs to `scoped-inventory-v1` preflight only. Do not copy either file, their contents, or a regenerated inventory export into the preparation ZIP. Verify both exact hashes before invoking the benchmark. The accepted snapshot ID is `33f3dc1f-e933-47ea-a7ae-b05d6a4ba8b9`.

## Offline replay architecture and shutdown proof

The replay probe starts the unchanged production runtime from either reviewed source revision. A small shim named `wevtutil.exe` is copied only into each trial's private `runtime-bin` directory beside that probe. The probe is launched with that directory as its working directory. No system executable is replaced and the global PATH is not changed. Every audit row must identify that exact shim path and PID; any native `wevtutil.exe` path, absent shim audit, hash mismatch, or unexpected channel makes the replay fail.

Each A/B/C configuration gets fresh isolated Agent state. Fresh collection uses the same hash-validated original performance fixture containing exactly the approved 274 records (247 Security + 27 System). Record its independently recomputed `base_workload_sha256` once; do not include synthetic recovery records in that value. Recovery uses a distinct deterministic extension generated once before the trials: it preserves every original event and adds one synthetic record at the next Record ID in each channel. Record its independently recomputed `recovery_workload_sha256` separately. The recovery fixture is checked against the base fixture, per-record XML digests, channel aggregates, selector/provider identity, and a recomputed workload digest. The same immutable recovery fixture bytes are used for all nine trials, held read-only during execution, and hashed before and after each trial. The recovery sentinel is not part of the original 274-record performance workload and must never be reported as a Windows event or live fixture record.

Recovery is complete only after the current run has audited the initial anchor, delivered exactly its expected synthetic record once, reached the exact extended checkpoint, persisted healthy `query_succeeded` state with a `last_success` from the current process run, and audited subsequent anchor/empty polls. Audit completion or an old checkpoint alone cannot request shutdown. Repeated legitimate anchor and empty queries are allowed; repeated event delivery, a missing/extra/modified record, a checkpoint overshoot, missing receipt, pending archive, or incomplete state fails. The synthetic recovery extension exists only to make a new committed checkpoint observable; it is not evidence of native recovery.

## Required VM preflight

After the final package and external `Phase-2-Replay-Final-Preparation-SHA256.txt` are copied to the VM, verify the package hash against that manifest before extracting. Extract into a new destination; do not overwrite an existing directory. Verify the package Artifact-SHA256 manifest and every listed file. The following PowerShell 7.5+ commands verify the approved inputs and package contents without copying the private inventory files:

```powershell
$ErrorActionPreference = 'Stop'
$Root = 'C:\Phase2Lab\Live-04\Run-20261226-092836'
$OriginalFixtureDir = Join-Path $Root 'Benchmark-20261226-094758\Final-Retention-20261226-112253'
$OriginalManifest = Join-Path $OriginalFixtureDir 'postboot-manifest.json'
$CoverageReport = Join-Path $OriginalFixtureDir 'Coverage\coverage-19d77b445d014d4ab58dea3818825716\coverage.json'
$InventoryReference = Join-Path $OriginalFixtureDir 'Coverage\coverage-19d77b445d014d4ab58dea3818825716\33f3dc1f-e933-47ea-a7ae-b05d6a4ba8b9.inventory'
$PreparationZip = Join-Path $Root 'Phase-2-Replay-Final-Preparation.zip'
$PreparationManifest = Join-Path $Root 'Phase-2-Replay-Final-Preparation-SHA256.txt'
$PreparationDir = Join-Path $Root 'Phase-2-Replay-Final-Preparation'
$ExpectedFiles = @(
    @{Path=$OriginalManifest;Hash='28583eb1c843c6f281230f29c6ecf2a62a021f212ff27c64797f45b1d2c38eca'},
    @{Path=$CoverageReport;Hash='8801f4d9b985187b97b64d22be13a80fe304918a899c04550bdc86352cf19ec1'},
    @{Path=$InventoryReference;Hash='7db880dee4f876f24d06c34e49a8eadacf34fe5f3939c7d588ca1d06d565fb48'}
)
foreach ($item in $ExpectedFiles) {
    if (!(Test-Path -LiteralPath $item.Path -PathType Leaf) -or
        (Get-FileHash -LiteralPath $item.Path -Algorithm SHA256).Hash -ine $item.Hash) {
        throw "approved_input_hash_mismatch:$($item.Path)"
    }
}
$archiveHash = (Get-FileHash -LiteralPath $PreparationZip -Algorithm SHA256).Hash.ToLowerInvariant()
if (!(Select-String -LiteralPath $PreparationManifest -SimpleMatch $archiveHash -Quiet)) {
    throw 'preparation_archive_hash_mismatch'
}
if (Test-Path -LiteralPath $PreparationDir) { throw 'preparation_destination_exists' }
Expand-Archive -LiteralPath $PreparationZip -DestinationPath $PreparationDir
$ArtifactManifest = Join-Path $PreparationDir 'Artifact-SHA256.txt'
foreach ($line in Get-Content -LiteralPath $ArtifactManifest) {
    if ($line -notmatch '^([a-f0-9]{64})  (.+)$') { throw 'artifact_manifest_format_invalid' }
    $expectedHash = $Matches[1]
    $relative = $Matches[2]
    $path = [IO.Path]::GetFullPath((Join-Path $PreparationDir $relative))
    $rootPrefix = [IO.Path]::GetFullPath($PreparationDir) + [IO.Path]::DirectorySeparatorChar
    if (!$path.StartsWith($rootPrefix,[StringComparison]::OrdinalIgnoreCase) -or
        !(Test-Path -LiteralPath $path -PathType Leaf) -or
        (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine $expectedHash) {
        throw "artifact_integrity_failed:$relative"
    }
}
```

Confirm Node.js 24, the approved isolated VM, accessible Security and System channels, no other Agent process, and protected output ACLs. Do not create channels, change audit policy, clear logs, install/uninstall applications, or modify registry values.

## Generate and pin the original performance fixture

This is a read-only Windows Event Log query and must run only on the approved VM after independent review authorizes the lab step. The exporter verifies the original 274 approved records against the pinned source manifest, records later source expansion, and writes raw XML only to protected VM storage. Its output is the original performance fixture. It does not contain recovery sentinels.

```powershell
$Lab = Join-Path $PreparationDir 'harness-source\lab\phase2'
$ReplayDir = Join-Path $Root 'Replay-Final-Fixtures'
if (!(Test-Path -LiteralPath $ReplayDir)) { New-Item -ItemType Directory -Path $ReplayDir | Out-Null }
$ReplayFixture = Join-Path $ReplayDir 'approved-274-record-performance.json'
& (Join-Path $Lab 'Export-ApprovedReplayFixture.ps1') -FixtureManifest $OriginalManifest `
    -FixtureSha256 '28583eb1c843c6f281230f29c6ecf2a62a021f212ff27c64797f45b1d2c38eca' `
    -OutputPath $ReplayFixture -LabApproved
if ($LASTEXITCODE -ne 0) { throw "fixture_export_exit:$LASTEXITCODE" }
$BasePerformanceFixtureSha256 = (Get-FileHash -LiteralPath $ReplayFixture -Algorithm SHA256).Hash.ToLowerInvariant()
. (Join-Path $Lab 'Lab-Common.ps1')
. (Join-Path $Lab 'Event-Fixture-Reference.ps1')
. (Join-Path $Lab 'Replay-Fixture.ps1')
$BaseValidation = Read-ReplayFixture $ReplayFixture $BasePerformanceFixtureSha256
if ($BaseValidation.record_count -ne 274) { throw 'base_performance_workload_not_274' }
$BaseWorkloadSha256 = $BaseValidation.workload_sha256
```

Record `$BasePerformanceFixtureSha256` and `$BaseWorkloadSha256` separately. The fixture must report Security 247 and System 27. Source stability may remain HOLD because of later Security records; those records are not added to the approved base fixture and must not be silently ignored. Do not replace or edit the approved source manifest.

The original approved inventory measurement inputs are the packaged `probes\candidate\phase2_inventory_probe.exe`, the packaged Engine contract and receipt audit modules, plus the exact inventory reference and coverage report from the accepted scoped-inventory-v1 run. The reference and coverage report remain only at the protected VM paths above. Before the benchmark, verify those hashes directly there. Do not use synthetic inventory output or generate a replacement reference/report.

The final A/B/C invocation passes these exact inputs to `Runtime-ABC.ps1`: package candidate inventory probe hash `d6f3b47847a39f4dca07a5f1a96b7cb5fab31c13e2243ea72bc3176a2d839cc4`, Engine `package/src/inventory-contract.mjs`, Engine `package/tools/receipt-audit.mjs`, and the two protected VM files above. Use policy `scoped-inventory-v1`, lab-only normalized retention `433`, and `-LabApproved`. No result may be discarded: exactly three A, three B, and three C trials are required.

After the independent review authorizes execution and all preflight checks above pass, run this exact command. It does not rebuild probes on the VM:

```powershell
$ErrorActionPreference = 'Stop'
$Root = 'C:\Phase2Lab\Live-04\Run-20261226-092836'
$PreparationDir = Join-Path $Root 'Phase-2-Replay-Final-Preparation'
$Lab = Join-Path $PreparationDir 'harness-source\lab\phase2'
$ReplayFixture = Join-Path $Root 'Replay-Final-Fixtures\approved-274-record-performance.json'
$BasePerformanceFixtureSha256 = (Get-FileHash -LiteralPath $ReplayFixture -Algorithm SHA256).Hash.ToLowerInvariant()
$WorkRoot = Join-Path $Root 'Replay-Final-Runs'
if (!(Test-Path -LiteralPath $WorkRoot)) { New-Item -ItemType Directory -Path $WorkRoot | Out-Null }
$BaselineProbe = Join-Path $PreparationDir 'probes\replay\baseline\phase2_runtime_replay_probe.exe'
$CandidateProbe = Join-Path $PreparationDir 'probes\replay\candidate\phase2_runtime_replay_probe.exe'
$ReplayShim = Join-Path $PreparationDir 'probes\replay\shim\wevtutil.exe'
$InventoryProbe = Join-Path $PreparationDir 'probes\candidate\phase2_inventory_probe.exe'
$InventoryContract = Join-Path $PreparationDir 'engine\package\src\inventory-contract.mjs'
$ReceiptAudit = Join-Path $PreparationDir 'engine\package\tools\receipt-audit.mjs'
& (Join-Path $Lab 'Runtime-ABC.ps1') `
    -WorkRoot $WorkRoot `
    -FixtureManifest $ReplayFixture -FixtureSha256 $BasePerformanceFixtureSha256 `
    -BaselineProbe $BaselineProbe -BaselineSha256 '7dd124b2bf0157199a39947de1eed3fec03ca0318f5136def7906edfaaca6e83' `
    -CandidateProbe $CandidateProbe -CandidateSha256 'ad6a31b7d4673e6e013be969d4871682089afacaa55c2e88090cd475c2d6d1a9' `
    -ReplayShim $ReplayShim -ReplayShimSha256 '1cc4373deea9f4c81f9544a2ea8660d6383cc30dda994f587e75a4a35b02ebd7' `
    -InventoryProbe $InventoryProbe -InventorySha256 'd6f3b47847a39f4dca07a5f1a96b7cb5fab31c13e2243ea72bc3176a2d839cc4' `
    -InventoryContract $InventoryContract -InventoryContractSha256 '8d31e2d2912d09dc060fa24319ae1877f1f59f979f2cc191ee3220565fd305d6' `
    -ReceiptAudit $ReceiptAudit -ReceiptAuditSha256 '29f2c0804487e361fbdfbd57bc45575e6f59d6a70f7a9a54c928320a467784dd' `
    -InventoryReference $InventoryReference -InventoryReferenceSha256 '7db880dee4f876f24d06c34e49a8eadacf34fe5f3939c7d588ca1d06d565fb48' `
    -InventoryCoverageReport $CoverageReport -InventoryCoverageSha256 '8801f4d9b985187b97b64d22be13a80fe304918a899c04550bdc86352cf19ec1' `
    -InventoryPolicy scoped-inventory-v1 -NormalizedRetentionDays 433 -LabApproved
$exitCode = $LASTEXITCODE
if ($exitCode -ne 0) { throw "runtime_abc_exit:$exitCode" }
```

Each output must keep `base_performance_fixture_sha256` / `base_workload_sha256` separate from `recovery_fixture_sha256` / `recovery_workload_sha256`; expected synthetic recovery record count is 2, one per channel. The recovery hash and sentinels do not change the original 274-record workload. The existing performance/resource and event/checkpoint/archive/recovery thresholds are unchanged. A replay PASS is a deterministic harness result only, never live Windows acceptance.

## Replay versus live acceptance

Replay exercises runtime scheduling, the collector's channel identity/generation checks, event XML parsing, normalization, storage, checkpoint commits, archive receipts, and controlled concurrent inventory only insofar as the harness invokes those code paths. It replaces child `wevtutil qe` output. It does not test native query permissions/results, Windows Event Log service behavior, native transient failures, real arrivals, or live retry/recovery.

The live acceptance criteria remain unchanged pending independent approval. A static full-source equality check is unsuitable for a growing channel, but no revised policy is authorized here. Proposed review-only observation policy: capture an independently verified starting checkpoint and channel generation; pin the approved matching Record ID/content-hash set through that boundary; record every matching event arriving after it in a separately timestamped tail; require exact accounting of each tail record as collected once or explicitly pending at the observation cutoff; and fail/HOLD on unexplained gaps, duplicates, modifications, identity/generation changes, or unreadable observations. Keep the historic approved subset intact. After restart, require native query success evidence after the restart, successful processing/commit or a verified empty query, exact checkpoint/receipt integrity, and observation beyond retry due time. This proposal has not been implemented or executed and needs independent review before any live run.

## Operator execution status

No Windows live command was executed during this preparation. The development host did not have the prior VM folder mounted. The final synthetic smoke used one synthetic System Event 7036 record only, in isolated replay directories; no real Security event payload was read. A/B/C with the accepted inventory input set, native Windows collection, native recovery, and the live observation policy remain unexecuted. Preserve the original A-2 and A/B/C FAIL results.

## Historical A-2 recovery diagnostic limits

The separate diagnostic plan was a one-attempt investigation only and could never qualify as an A/B/C acceptance sample. It required a stable approved fixture, fresh isolated state, and preservation of original results. A preflight hold or non-recurrence ended that diagnostic without retrying until PASS. The initial recovery probe's roughly three-second observation could stop before the production collector's roughly 30-second retry schedule; any extended observation had to leave production retry behavior unchanged and still could not rewrite the historical A-2 verdict. The available A-2 evidence did not establish whether the failure was a transient native query error, shutdown overlap, source identity problem, retry scheduling issue, or recovery/storage defect. The causal finding remains inconclusive.

The checkpoint-bounded native acceptance procedure and final outcome are documented separately in `Phase-2-Final-Native-Acceptance-Runbook.md` and `Phase-2-Final-Acceptance-Report.md`. Those records include the successful R4.3 native sample; this historical diagnostic discussion does not request a rerun.

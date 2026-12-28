# Phase 2 Windows acceptance runbook

**Current verdict is HOLD.** The operator reported R3 live inventory and controlled lifecycle results. Scoped policy review and verification, the real application lifecycle and the actual Runtime A/B/C benchmark are pending. Run the procedure only on the specifically approved isolated Windows VM. Preserve the same VM, execution account and stable fixture inputs throughout each comparison. Retain original logs and data in the protected VM. Share only reviewed and sanitized evidence.

## 1. Approved inputs and identities

Record the VM name, VM snapshot or image ID, approval reference, approved execution account, approved data directories, approved event channels and approved application actions in the lab record. Stop if a prerequisite is unavailable or an action exceeds that record.

- A uses accepted baseline commit 602fc72ab683dbdab51d2b3c3867770c6faf0707.
- B and C use the working tree on feat/phase-2-software-inventory. The reviewed R3 production source manifest SHA-256 is c24c66c2fcaa06de60ebc0f6df48c1a49e4a16992a710b50954302cd34e85f8d. The ZIP and the separate baseline archive are pinned below.
- Use the three separately hashed probes in probes, if supplied. The baseline and candidate Runtime probes compile the same lab wrapper against each respective source. The candidate inventory probe calls the production manual collection path and includes the isolated QFE worker in the probe totals. Probe build logs are included.
- Pin both approved app installer SHA-256 values, their signer/expected version, their relevant registry identities, and the vendor-prescribed upgrade and removal commands. Supply these in the approved lab record and the application plan. Select approved benign versions and use the lab's approved elevation policy if the vendor operation requires it.

| Artifact | SHA-256 |
|---|---|
| artifacts/aegispulse-engine-1.0.2-phase2-r3.tgz | da7bca0082a94c6404aa2800793d1ca88ca01b56d3938e0b7489e177d9c18dd3 |
| artifacts/baseline.tar | 9ce84154cdcfe4ec9244c8ef9a50b87d6e8fd0c9baab29eddfc778843c22946d |
| artifacts/crystal-agent.exe | ed7385c1eff34cb504293ee848b7ec443487ffe377c87ecec5e39be28320eb97 |
| artifacts/Phase-2-Candidate-Source.zip | 00120aec0ab601443819b3080c46bcb2dc27e827c77042237476caa3cb3343b1 |
| artifacts/Source-SHA256.txt | c24c66c2fcaa06de60ebc0f6df48c1a49e4a16992a710b50954302cd34e85f8d |
| probes/baseline/phase2_runtime_probe.exe | 805ad137566807f1d21df9f1494ac0fdf4076557ae8892f1ac2fd16c3bb37893 |
| probes/candidate/phase2_inventory_probe.exe | d6f3b47847a39f4dca07a5f1a96b7cb5fab31c13e2243ea72bc3176a2d839cc4 |
| probes/candidate/phase2_runtime_probe.exe | 534beb05571f731dca9ebf2a6165bbeee800922da8cddeb4acc7aee60eda6311 |
| Packaged inventory-contract.mjs | 8d31e2d2912d09dc060fa24319ae1877f1f59f979f2cc191ee3220565fd305d6 |
| Packaged inventory-migration-2.sql | a864d79c8987166955e42660c39c391667f5fbfd0eb329bc5df3c2c4c7353660 |
| Packaged receipt-audit.mjs | 29f2c0804487e361fbdfbd57bc45575e6f59d6a70f7a9a54c928320a467784dd |

The PowerShell runner requires 7.5 or later for JSON timestamp handling. Use Node.js 24, Rust and Cargo, and Windows MSVC build tools if rebuilding the probes. Prebuilt probes remain optional. [PowerShell ConvertFrom-Json documentation](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/convertfrom-json?view=powershell-7.5)

## 2. Verify the host and stage only authorized lab files

Use the VM console or approved session, with the owner-reviewed ACL on the fixed local work root. Run the read-only identity/tool commands first. Set the approved values before proceeding. Starting a run creates local files in the assigned directories. Obtain approval for those writes first.

~~~powershell
# Run in PowerShell 7.5+ on the isolated VM.
$ExpectedVm = Read-Host 'Approved VM computer name'
$Approval = Read-Host 'Approved lab record reference'
if (!$Approval -or $env:COMPUTERNAME -ine $ExpectedVm) { throw 'Lab identity not confirmed' }
if ($PSVersionTable.PSVersion -lt [version]'7.5') { throw 'PowerShell 7.5+ required' }
$NodeVersion = node --version
if ($LASTEXITCODE -ne 0 -or $NodeVersion -notmatch '^v24\.') { throw 'Node.js 24 required' }
rustc --version
if ($LASTEXITCODE -ne 0) { throw 'Rust toolchain unavailable' }
cargo --version
if ($LASTEXITCODE -ne 0) { throw 'Cargo unavailable' }

$Root = 'D:\Phase2Lab-R3'
$Kit = Join-Path $Root 'Preparation'
$Inputs = Join-Path $Root 'Inputs'
$Coverage = Join-Path $Root 'Coverage'
$Controlled = Join-Path $Root 'Controlled'
$Real = Join-Path $Root 'Real'
$Bench = Join-Path $Root 'ABC'
$Exports = Join-Path $Root 'Reviewed-Evidence'
$AgentData = Join-Path $Root 'InventoryAgent'
$Pack = Join-Path $Root 'Engine'
$Artifact = Join-Path $Kit 'artifacts'
$Lab = Join-Path $Kit 'lab'
function Get-VerifiedHash([string]$p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() }
function Confirm-Hash([string]$p, [string]$Expected) {
    if ((Get-VerifiedHash $p) -cne $Expected.ToLowerInvariant()) { throw "Digest mismatch for $p" }
}
function Require-ExitZero([string]$Step) {
    if ($global:LASTEXITCODE -ne 0) { throw "$Step stopped with exit $global:LASTEXITCODE" }
}
Get-Acl -LiteralPath $Root | Format-List Owner,AccessToString
~~~

Verify the ZIP against the independently supplied ZIP checksum before extracting. Use a new Preparation directory under the approved local root. Then verify every member listed in Preparation-SHA256.txt and every binary or source payload listed in Artifact-SHA256.txt.

~~~powershell
$Zip = Read-Host 'Path to approved Phase-2-Acceptance-Preparation.zip'
$ZipHash = Read-Host 'Expected SHA-256 from the independently received .zip.sha256 sidecar'
if ($ZipHash -notmatch '^[a-fA-F0-9]{64}$') { throw 'Invalid ZIP digest' }
Confirm-Hash $Zip $ZipHash
if (Test-Path -LiteralPath $Kit) { throw 'Use a fresh preparation directory' }
Expand-Archive -LiteralPath $Zip -DestinationPath $Kit
foreach ($line in Get-Content -LiteralPath (Join-Path $Kit 'Preparation-SHA256.txt')) {
    if ($line -notmatch '^([a-f0-9]{64})  ([A-Za-z0-9._/-]+)$') { throw 'Invalid preparation manifest line' }
    $digest = $Matches[1]; $relative = $Matches[2]
    if ($relative.StartsWith('/') -or $relative.Split('/') -contains '..') { throw 'Invalid preparation path' }
    Confirm-Hash (Join-Path $Kit $relative) $digest
}
~~~

Review trustees and inherited permissions. Keep raw state away from shared or synced directories. The directory screen in the readiness script catches common broad grants; the owner still confirms the intended account and that raw captures stay private.

~~~powershell
# These commands require permission to create files under the protected lab root.
foreach ($path in $Inputs,$Coverage,$Controlled,$Real,$Bench,$Exports,$AgentData,$Pack) {
    if (!(Test-Path -LiteralPath $path)) { New-Item -ItemType Directory -Path $path | Out-Null }
}
foreach ($line in Get-Content -LiteralPath (Join-Path $Kit 'Artifact-SHA256.txt')) {
    if ($line -notmatch '^([a-f0-9]{64})  (.+)$') { throw 'Invalid artifact manifest line' }
    Confirm-Hash (Join-Path $Kit $Matches[2]) $Matches[1]
}
$Agent = Join-Path $Artifact 'crystal-agent.exe'
$AgentHash = Get-VerifiedHash $Agent
$Tgz = Join-Path $Artifact 'aegispulse-engine-1.0.2-phase2-r3.tgz'
tar.exe -xf $Tgz -C $Pack
Require-ExitZero 'Extract packaged Engine'
$EngineCli = Join-Path $Pack 'package\src\cli.mjs'
$Contract = Join-Path $Pack 'package\src\inventory-contract.mjs'
$ReceiptAudit = Join-Path $Pack 'package\tools\receipt-audit.mjs'
$ContractHash = '8d31e2d2912d09dc060fa24319ae1877f1f59f979f2cc191ee3220565fd305d6'
$ReceiptHash = '29f2c0804487e361fbdfbd57bc45575e6f59d6a70f7a9a54c928320a467784dd'
Confirm-Hash $Contract $ContractHash
Confirm-Hash (Join-Path $Pack 'package\src\inventory-migration-2.sql') 'a864d79c8987166955e42660c39c391667f5fbfd0eb329bc5df3c2c4c7353660'
Confirm-Hash $ReceiptAudit $ReceiptHash

$AgentIdPath = Join-Path $AgentData 'agent-id'
if (!(Test-Path -LiteralPath $AgentIdPath)) {
    $file = [IO.File]::Open($AgentIdPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
    try {
        $bytes = [Text.Encoding]::ASCII.GetBytes("phase2-fixed-fixture" + [char]10)
        $file.Write($bytes,0,$bytes.Length)
    } finally { $file.Dispose() }
}
if ([IO.File]::ReadAllText($AgentIdPath).Trim() -cne 'phase2-fixed-fixture') {
    throw 'Select a separate, approved AgentData directory. Existing Agent ID preserved.'
}
~~~

Manually fill Inputs\event-fixture-selectors.json and Inputs\approved-application.json from the supplied lab templates. Review the stable, pre-provisioned benign channels and the exact record filters. If the VM has no matching channels or the fixture is too small to overlap an inventory scan, mark HOLD and take the fixture provisioning decision back to the owner. The manifest creator only reads pre-existing selected channels and writes the local manifest. [Get-WinEvent documentation](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)

~~~powershell
$FixtureSelectors = Join-Path $Inputs 'event-fixture-selectors.json'
$FixtureManifest = Join-Path $Inputs 'event-fixture-manifest.json'
$AppPlan = Join-Path $Inputs 'approved-application.json'
$Installers = @((Read-Host 'Approved initial installer path'), (Read-Host 'Approved upgrade installer path'))
pwsh -NoProfile -File (Join-Path $Lab 'New-EventFixtureManifest.ps1') -LabApproved -Selectors $FixtureSelectors -Manifest $FixtureManifest
Require-ExitZero 'Create read-only event fixture reference'
$FixtureHash = Get-VerifiedHash $FixtureManifest
$Ready = @{
    ExpectedComputerName=$ExpectedVm; ApprovalReference=$Approval; IsolatedVmConfirmed=$true
    ProtectedDirectories=@($Root,$AgentData,$Inputs,$Coverage,$Controlled,$Real,$Bench,$Exports,$Pack)
    AgentDataDir=$AgentData; FixtureManifest=$FixtureManifest; FixtureSha256=$FixtureHash
    ApplicationPlan=$AppPlan; Installers=$Installers
    OutputAclReviewed=$true; LabWritesApproved=$true
}
# Set the two approval switches only after the respective owner decisions.
$ReadyJson = & (Join-Path $Lab 'Test-LabReadiness.ps1') @Ready
$ReadyExit = $LASTEXITCODE
$ReadyJson | Set-Content -LiteralPath (Join-Path $Exports 'Lab-Readiness.json') -Encoding utf8NoBOM
if ($ReadyExit -ne 0 -or ($ReadyJson | ConvertFrom-Json).verdict -cne 'PASS') { throw 'Readiness gate did not pass' }
~~~

Record the fixture manifest digest and installer signature and hash results. Confirm that the host is isolated and that all written paths belong to its lab workspace. Production endpoints are outside the scope.

## 3. A — independent inventory coverage

First rerun the production Agent filename interoperability test on the approved lab. It records filename/body/Engine agreement separately from source completeness, and writes local artifacts like an ordinary inventory scan.

~~~powershell
pwsh -NoProfile -File (Join-Path $Lab 'Test-InventoryCliInterop.ps1') -LabApproved -WorkRoot $Coverage -AgentExe $Agent -AgentSha256 $AgentHash -AgentDataDir $AgentData -EngineCli $EngineCli
Require-ExitZero 'Live Agent filename and Engine interoperability'
~~~

Then run the independent comparison.

~~~powershell
pwsh -NoProfile -File (Join-Path $Lab 'Inventory-Coverage.ps1') -LabApproved -WorkRoot $Coverage -AgentExe $Agent -AgentSha256 $AgentHash -AgentDataDir $AgentData -EngineCli $EngineCli
$CoverageExit = $LASTEXITCODE
if ($CoverageExit -notin 0,1,2) { throw 'Unexpected coverage exit code' }
# Review coverage.json before recording PASS (0), FAIL (1) or HOLD (2).
~~~

Review coverage.json even when the strict verdict is HOLD. Record OS agreement and the exact scope of every compared view. Check identified_accuracy, stable_enumeration, enumeration_coverage, identity_resolution and unresolved_expected versus unresolved_matched. The report lists scoped locators and reason differences for unresolved registrations. SystemComponent is reported only as an independent visibility hint. Do not assume the Live-02 counts will remain identical. If the workload is unchanged, investigate any difference from 97 eligible software records, 27 unnamed registrations and three QFE identities observed in Live-02.

Review independent_qfe.expected, observed, missing and unexpected. A QFE PASS requires that both independent reads succeed and return the same nonempty set, that the candidate QFE source be complete, and that its exact KB IDs agree. A verified empty result is recorded separately from a failed or unstable source. A QFE absence cannot establish that a patch is missing. The existing full benchmark still requires positive Registry KB matching and full supported-source identity. Matching unresolved registrations or verified-empty Registry KB scopes hold the strict verdict. The scoped policy is a separately reviewed report and workload gate. See Scoped-Inventory-Acceptance.md. Approved lifecycle checks can be run independently on the same lab.

## 4. B — controlled Registry fixture

~~~powershell
$ControlledArgs = @{
    LabApproved=$true; WorkRoot=$Controlled; AgentExe=$Agent; ExpectedAgentSha256=$AgentHash
    AgentDataDir=$AgentData; EngineCli=$EngineCli; FixtureId=[guid]::NewGuid()
}
& (Join-Path $Lab 'Controlled-Registry-Lifecycle.ps1') @ControlledArgs -Stage Baseline
Require-ExitZero 'Controlled baseline'
# Approve writes to this exact user-scoped synthetic registration and its fixture files.
& (Join-Path $Lab 'Controlled-Registry-Lifecycle.ps1') @ControlledArgs -Stage Install -ApproveFixtureChange
Require-ExitZero 'Controlled install'
& (Join-Path $Lab 'Controlled-Registry-Lifecycle.ps1') @ControlledArgs -Stage Upgrade -ApproveFixtureChange
Require-ExitZero 'Controlled upgrade'
& (Join-Path $Lab 'Controlled-Registry-Lifecycle.ps1') @ControlledArgs -Stage Remove -ApproveFixtureChange
Require-ExitZero 'Controlled removal'
~~~

Use the same FixtureId across stages. Expect installed, version_changed with the same slot, and removed from a complete source. The setup file is a harmless date-printing fixture. The harness writes its exact HKCU registration and fixture file only after approval. Unknown disappearance holds the gate. Retain stage summaries, snapshots and SQLite history.

## 5. C — real benign application

~~~powershell
$RealArgs = @{
    LabApproved=$true; WorkRoot=$Real; AgentExe=$Agent; AgentSha256=$AgentHash
    AgentDataDir=$AgentData; EngineCli=$EngineCli; ApprovedApplicationPlan=$AppPlan
}
& (Join-Path $Lab 'Real-Software-Lifecycle.ps1') @RealArgs -Stage Baseline
Require-ExitZero 'Real application baseline'
# Pause. Operator uses the exact approved vendor install command for Installers[0].
& (Join-Path $Lab 'Real-Software-Lifecycle.ps1') @RealArgs -Stage Installed
Require-ExitZero 'Real application installed'
# Pause. Operator uses the exact approved vendor upgrade command for Installers[1].
& (Join-Path $Lab 'Real-Software-Lifecycle.ps1') @RealArgs -Stage Upgraded
Require-ExitZero 'Real application upgraded'
# Pause. Operator uses the exact approved vendor uninstall command for the installed product.
& (Join-Path $Lab 'Real-Software-Lifecycle.ps1') @RealArgs -Stage Removed
Require-ExitZero 'Real application removed'
~~~

At each pause, confirm the approved package digest, expected signer and reviewed operation. For an approved MSI the vendor may specify msiexec.exe /i for installation or upgrade and /x for removal; use the actual product's reviewed identifier and options. Record timestamps and operation exit codes. The application verifier itself reads the supported registration, scans, checks integrity, imports and replays. Expect stable product identity and a new package ID on upgrade. A new installation slot can produce a removal and an installation. Preserve all four historical snapshots.

## 6. D — actual Collector Runtime A/B/C

Take a fresh independent approved coverage reference after all authorized changes. Select strict or explicitly authorize scoped-inventory-v1 for the reviewed workload. Use the updated harness to generate the report because earlier reports lack scoped evidence. Use the same account and Agent ID for the reference and C trials. Freeze software, Registry, patch state and fixture channels through all runs. Review the new coverage report and explicitly approve its digest and the export's file digest before the benchmark. Both files must remain in the protected workspace.

~~~powershell
pwsh -NoProfile -File (Join-Path $Lab 'Inventory-Coverage.ps1') -LabApproved -WorkRoot $Coverage -AgentExe $Agent -AgentSha256 $AgentHash -AgentDataDir $AgentData -EngineCli $EngineCli
$CoverageExit = $LASTEXITCODE
if ($CoverageExit -notin 0,2) { throw 'Reference scan failed' }
$Policy = Read-Host 'Approved policy (strict or scoped-inventory-v1)'
if ($Policy -cnotin 'strict','scoped-inventory-v1') { throw 'Unknown policy' }
$CoverageReport = Read-Host 'Path to the independently reviewed coverage.json for this reference'
$ApprovedReference = Get-Content -LiteralPath $CoverageReport -Raw | ConvertFrom-Json -AsHashtable -DateKind String
if ($ApprovedReference.manifest_version -ne 3 -or $ApprovedReference.agent_id -cne 'phase2-fixed-fixture') { throw 'Invalid approved reference' }
if ($Policy -ceq 'strict' -and $ApprovedReference.verdict -cne 'PASS') { throw 'Strict coverage did not pass' }
if ($Policy -ceq 'scoped-inventory-v1' -and $ApprovedReference.scoped_policy -cne $Policy) { throw 'Fresh scoped evidence required' }
. (Join-Path $Lab 'Inventory-ExportName.ps1')
$ReferencePath = Resolve-InventoryExportPath (Split-Path -Parent $CoverageReport) $ApprovedReference.reference_file $ApprovedReference.snapshot_id
$ReferenceHash = Get-VerifiedHash $ReferencePath
$CoverageHash = Get-VerifiedHash $CoverageReport
# Record these hashes in the lab approval before proceeding.
$ReferenceHash
$CoverageHash

$BaselineProbe = Join-Path $Kit 'probes\baseline\phase2_runtime_probe.exe'
$CandidateProbe = Join-Path $Kit 'probes\candidate\phase2_runtime_probe.exe'
$InventoryProbe = Join-Path $Kit 'probes\candidate\phase2_inventory_probe.exe'
$Abc = @{
    LabApproved=$true; WorkRoot=$Bench; FixtureManifest=$FixtureManifest; FixtureSha256=$FixtureHash
    BaselineProbe=$BaselineProbe; BaselineSha256=(Get-VerifiedHash $BaselineProbe)
    CandidateProbe=$CandidateProbe; CandidateSha256=(Get-VerifiedHash $CandidateProbe)
    InventoryProbe=$InventoryProbe; InventorySha256=(Get-VerifiedHash $InventoryProbe)
    ReceiptAudit=$ReceiptAudit; ReceiptAuditSha256=$ReceiptHash
    InventoryContract=$Contract; InventoryContractSha256=$ContractHash
    InventoryReference=$ReferencePath; InventoryReferenceSha256=$ReferenceHash
    InventoryCoverageReport=$CoverageReport; InventoryCoverageSha256=$CoverageHash; InventoryPolicy=$Policy
}
& (Join-Path $Lab 'Runtime-ABC.ps1') @Abc
Require-ExitZero 'Actual Runtime A/B/C'
~~~

If you rebuild instead of using the included probes, extract baseline and candidate into separate throwaway source directories, use separate CARGO_TARGET_DIR locations, and place phase2_runtime_probe.rs in examples with metrics.rs in examples\phase2_lab in both. In candidate only, copy phase2_inventory_probe.rs into examples and build both examples. Use cargo build --locked --release --example phase2_runtime_probe -j 1 in each checkout and cargo build --locked --release --example phase2_inventory_probe -j 1 in candidate. Record source and new executable hashes and set the three probe paths explicitly.

Expect three trials each in A, B and C. Every C trial needs a v3 scan accepted by the packaged contract, sources eligible under the selected policy, zero resource-limit truncation, and the exact approved OS/source/package/unresolved/KB workload. Workload comparison excludes snapshot UUID and times. A separate freshness gate requires a new snapshot ID, positive collection duration and a start after the approved reference. Missing, extra and changed observations cannot qualify. Partial and failed sources list error codes, while unsupported and not-applicable sources have separate fields. Strict retains its existing decisions. Scoped v1 rejects any access gap and permits only the exact corroborated missing_display_name observations, keeping the snapshot partial. A failed supported source, valid complete but different workload, or resource-limited partial scan is FAIL for that sample. Measurement verification runs after fixture completion and cannot add to recorded collection wall time. The driver excludes non-PASS runs from the median and requires all three per configuration.

| Actual gate | PASS requirement |
|---|---|
| Workload and overlap | All C trials corroborated and within overlapping live runtime processing |
| Scan wall duration and CPU | Both scan duration measures <=15 s and aggregate Agent/probe plus QFE worker CPU <=5 s |
| Working set and export | Sum of peak Agent/probe and QFE worker working sets <=192 MiB, and export <=16 MiB |
| Runtime overhead | Median C completion <=120% of median B, with three qualifying samples each |
| Event loss and checkpoints | Exact fixture record IDs and terminal checkpoints per channel in each run and recovery reopen |
| Archive and recovery | Receipt audit confirms committed records with no duplicates, conflicts, unverified or pending results. No recovery errors. |

## 7. E — close the checks and prepare evidence after execution

~~~powershell
$AgentId = [IO.File]::ReadAllText($AgentIdPath).Trim()
function Get-InventoryJson([string[]]$Arguments) {
    $json = & node $EngineCli inventory @Arguments
    Require-ExitZero 'Inventory CLI'
    $json | ConvertFrom-Json -AsHashtable -DateKind String
}
$lifecycles = @(
    @{root=$Controlled; file='live-inventory.sqlite'; stages=@('Baseline','Install','Upgrade','Remove')},
    @{root=$Real; file='real-app.sqlite'; stages=@('Baseline','Installed','Upgraded','Removed')}
)
foreach ($record in $lifecycles) {
    $db = Join-Path $record.root $record.file
    $health = Get-InventoryJson @('health','--db',$db,'--agent',$AgentId)
    if (!$health.ok -or !$health.integrity -or !$health.foreign_keys) { throw 'Inventory integrity failure' }
    $beforeReplay = Get-InventoryJson @('history','--db',$db,'--agent',$AgentId,'--limit','5')
    if ($beforeReplay.items.Count -ne 4 -or $beforeReplay.next) { throw 'Expected exactly four historical snapshots' }
    foreach ($stage in $record.stages) {
        $exports = @(Get-ChildItem -LiteralPath (Join-Path $record.root $stage) -Filter '*.inventory' -File)
        if ($exports.Count -ne 1) { throw "Expected a single export at $stage" }
        $replay = Get-InventoryJson @('import','--db',$db,'--input',$exports[0].FullName)
        if ($replay.status -cne 'duplicate') { throw "Unexpected replay result at $stage" }
    }
    $afterReplay = Get-InventoryJson @('history','--db',$db,'--agent',$AgentId,'--limit','5')
    if (($beforeReplay.items.snapshot_id -join ',') -cne ($afterReplay.items.snapshot_id -join ',')) {
        throw 'Replay altered history'
    }
    Get-InventoryJson @('changes','--db',$db,'--agent',$AgentId)
    Get-InventoryJson @('unresolved','--db',$db,'--agent',$AgentId)
    Get-InventoryJson @('updates','--db',$db,'--agent',$AgentId)
}
$AbcRun = Read-Host 'Path to the completed abc-* trial directory'
foreach ($variant in 'A','B','C') {
    foreach ($repeat in 1..3) {
        node $ReceiptAudit (Join-Path $AbcRun "$variant-$repeat\state")
        Require-ExitZero 'Independent archive receipt audit'
    }
}
~~~

Cross-check runtime-abc.json and each per-run result for the fresh and recovery record lists, checkpoint equality, receipt counts and status. There must be four accepted historical snapshots per lifecycle DB, and replay must return duplicate. Do not overwrite a prior result folder when retrying. Reporting should retain FAIL and HOLD for failed gates or missing evidence.

Only after the authorized lab run, create Phase-2-Final-Acceptance-Report.md, a sanitized Phase-2-Final-Evidence.zip and SHA256SUMS.txt. Include recorded approved inputs and hashes, exact database and archive audit outcomes, coverage/lifecycle results and the nine actual-run measurements. Keep private exports, raw Registry metadata and host telemetry in the protected workspace. Verify the archive manifest against the archive payload. Issue PASS only when every live gate passes.


## Reproduce the automated harness regressions

Extract the verified candidate source archive and candidate Engine tarball into separate approved development directories. Set PHASE2_CANDIDATE_ENGINE to the extracted source's AegisPulse-Engine directory, and PHASE2_PACKAGED_CONTRACT to the extracted package's src\inventory-contract.mjs. Run node --test .\lab\inventory-benchmark-gate.test.mjs with Node.js 24. Expected result is 30/30 synthetic cases. This is an automated check of contract, workload, reference, completeness and rejection decisions. It uses temporary synthetic inputs only.

PowerShell 7.5+ runs lab/Test-QfeReference.ps1, lab/Test-RegistryCoverage.ps1 and lab/Test-InventoryMetrics.ps1 with six synthetic assertions each. To reproduce the separate 15 CLI interoperability assertions, run lab/Test-SyntheticInventoryInterop.ps1 with verification/synthetic-cli for FixtureDir and the extracted CLI for EngineCli. These tests use synthetic fixtures.

#Requires -Version 7.5
param(
    [Parameter(Mandatory)][string]$WorkRoot,
    [Parameter(Mandatory)][string]$AgentExe,
    [Parameter(Mandatory)][string]$AgentSha256,
    [Parameter(Mandatory)][string]$AgentDataDir,
    [Parameter(Mandatory)][string]$EngineCli,
    [Parameter(Mandatory)][string]$ApprovedApplicationPlan,
    [Parameter(Mandatory)][ValidateSet('Baseline','Installed','Upgraded','Removed')][string]$Stage,
    [switch]$LabApproved
)
. (Join-Path $PSScriptRoot 'Lab-Common.ps1')
if (!$LabApproved) { Write-Output '{"verdict":"HOLD","reason":"lab_approval_required"}'; exit 2 }
$agent = Assert-LocalArtifact $AgentExe $AgentSha256
$env:PBRA_DATA_DIR = (Resolve-Path -LiteralPath $AgentDataDir).ProviderPath
$agentId = [IO.File]::ReadAllText((Join-Path $env:PBRA_DATA_DIR 'agent-id')).Trim()
$planBytes = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $ApprovedApplicationPlan).ProviderPath)
$planHash = Get-Sha256 $planBytes
$plan = [Text.Encoding]::UTF8.GetString($planBytes) | ConvertFrom-Json -AsHashtable
$root = (Resolve-Path -LiteralPath $WorkRoot).ProviderPath
$regRoot = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
$stages = @('Baseline','Installed','Upgraded','Removed')
$stageIndex = [Array]::IndexOf($stages, $Stage)
$priorStage = $null
if ($stageIndex -gt 0) {
    $priorStage = Get-Content -LiteralPath (Join-Path $root ($stages[$stageIndex-1] + '/result.json')) -Raw | ConvertFrom-Json -AsHashtable
    if ($priorStage.verdict -ne 'PASS' -or $priorStage.plan_sha256 -cne $planHash) { throw 'prior_stage_or_plan_mismatch' }
}
$dir = New-LabDirectory $root $Stage
if ([string]::IsNullOrWhiteSpace($plan.approval_reference) -or $plan.before.version -ceq $plan.after.version -or
    @($plan.approved_artifact_sha256).Count -lt 2 -or @($plan.approved_artifact_sha256 | Where-Object { $_ -notmatch '^[a-f0-9]{64}$' }).Count) {
    throw 'approved_application_plan_incomplete'
}
$specifications = @($plan.before, $plan.after)
foreach ($spec in $specifications) {
    if ($spec.source -cnotin 'registry_machine_32','registry_machine_64','registry_user' -or
        $spec.key -notmatch '^[^\\\x00-\x1F]{1,255}$' -or
        !$spec.name -or !$spec.publisher -or !$spec.version) { throw 'invalid_application_registration_plan' }
}
$sameSlot = $plan.before.source -ceq $plan.after.source -and $plan.before.key -ieq $plan.after.key

function Read-Registration($Spec) {
    $hive = if ($Spec.source -eq 'registry_user') { 'CurrentUser' } else { 'LocalMachine' }
    $view = switch ($Spec.source) { 'registry_machine_32' {'Registry32'} 'registry_machine_64' {'Registry64'} default {'Default'} }
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, $view)
    try {
        $folder = $base.OpenSubKey($regRoot, $false)
        if (!$folder) { return @{ status='unavailable' } }
        try {
            $key = $folder.OpenSubKey($Spec.key, $false)
            if (!$key) { return @{ status='absent' } }
            try {
                return @{
                    status='present'; name=$key.GetValue('DisplayName',$null,'DoNotExpandEnvironmentNames')
                    publisher=$key.GetValue('Publisher',$null,'DoNotExpandEnvironmentNames')
                    version=$key.GetValue('DisplayVersion',$null,'DoNotExpandEnvironmentNames')
                }
            } finally { $key.Dispose() }
        } finally { $folder.Dispose() }
    } catch { return @{status='unavailable'} } finally { $base.Dispose() }
}

function Get-Observation($Spec, $Snapshot) {
    $source = $Snapshot.sources | Where-Object id -CEQ $Spec.source
    $folded = [regex]::Replace($Spec.key, '[A-Z]', { param($match) $match.Value.ToLowerInvariant() })
    $parts = @('crystal-registry-locator-v1',$agentId,$Spec.source,$source.user_context,$folded)
    $locator = Get-Sha256 ([Text.Encoding]::UTF8.GetBytes(($parts -join [char]0)))
    return @{ source_status=$source.status; rows=@($Snapshot.software | Where-Object { $_.source -ceq $Spec.source -and $_.locator_id -ceq $locator }) }
}

function Get-AllChanges($SnapshotId) {
    $next = $null
    do {
        $argsPage = @('changes','--db',$db,'--agent',$agentId,'--snapshot',$SnapshotId,'--limit','500')
        if ($next) { $argsPage += @('--after',$next) }
        $page = Invoke-InventoryEngine $EngineCli $argsPage
        foreach ($row in $page.items) { $row }
        $next = $page.next
    } while ($next)
}

$scan = Start-InventoryScan $agent $dir
do { Start-Sleep -Milliseconds 25; $run = Complete-InventoryScan $scan } until ($null -ne $run)
$reasons = [Collections.Generic.List[string]]::new()
$gates = [Collections.Generic.List[string]]::new()
function Require-Gate([bool]$Condition, [string]$Reason, [string]$Failure = 'FAIL') {
    if (!$Condition) { $gates.Add($Failure); $reasons.Add($Reason) }
}
if (!$run.ContainsKey('snapshot')) {
    Write-LabResult (Join-Path $dir 'result.json') @{ verdict='FAIL'; reason=$run.reason; plan_sha256=$planHash }
    exit 1
}
$snap = $run.snapshot
Require-Gate ($snap.agent_id -ceq $agentId) 'agent_mismatch'
Require-Gate ($snap.software.Count -gt 0) 'empty_software_export'
$db = Join-Path $root 'real-app.sqlite'
if ($Stage -eq 'Baseline') { $null = Invoke-InventoryEngine $EngineCli @('init','--db',$db) }
$verification = Invoke-InventoryEngine $EngineCli @('verify','--input',$run.export)
$first = Invoke-InventoryEngine $EngineCli @('import','--db',$db,'--input',$run.export)
$replay = Invoke-InventoryEngine $EngineCli @('import','--db',$db,'--input',$run.export)
Require-Gate ($first.status -ceq 'accepted' -and $replay.status -ceq 'duplicate' -and $verification.digest -ceq $first.digest) 'import_replay_integrity'
$changes = @(Get-AllChanges $snap.snapshot_id)
$history = Invoke-InventoryEngine $EngineCli @('history','--db',$db,'--agent',$agentId,'--limit','5')
Require-Gate ($history.items.Count -eq ($stageIndex + 1) -and $history.items[0].snapshot_id -ceq $snap.snapshot_id) 'history_order'
$health = Invoke-InventoryEngine $EngineCli @('health','--db',$db,'--agent',$agentId)
Require-Gate ($health.ok -and $health.integrity -and $health.foreign_keys) 'database_integrity'

$activeSpec = switch ($Stage) { 'Installed' {$plan.before}; 'Upgraded' {$plan.after} }
$snapshotRow = $null
foreach ($spec in $specifications) {
    $ref = Read-Registration $spec
    $actual = Get-Observation $spec $snap
    $active = $null -ne $activeSpec -and ($sameSlot -or [object]::ReferenceEquals($spec, $activeSpec))
    if ($ref.status -eq 'unavailable') {
        Require-Gate $false 'independent_reference_unavailable' 'HOLD'
        continue
    }
    if ($active) {
        Require-Gate ($ref.status -eq 'present' -and $ref.name -ceq $activeSpec.name -and
            $ref.publisher -ceq $activeSpec.publisher -and $ref.version -ceq $activeSpec.version) 'independent_registration_mismatch'
        Require-Gate ($actual.rows.Count -eq 1) 'missing_or_duplicate_package'
        if ($actual.rows.Count -eq 1) {
            $snapshotRow = $actual.rows[0]
            Require-Gate ($snapshotRow.name -ceq $activeSpec.name -and $snapshotRow.publisher -ceq $activeSpec.publisher -and
                $snapshotRow.raw_version -ceq $activeSpec.version -and $snapshotRow.product_id -match '^[a-f0-9]{64}$') 'collected_metadata_mismatch'
        }
    } else {
        Require-Gate ($ref.status -eq 'absent' -and $actual.rows.Count -eq 0) 'unexpected_registration'
        Require-Gate ($actual.source_status -eq 'complete') 'absence_source_incomplete' 'HOLD'
    }
}
if ($snapshotRow) {
    $new = @($changes | Where-Object slot_id -CEQ $snapshotRow.slot_id)
    $expectedChange = if ($Stage -eq 'Upgraded' -and $sameSlot) { 'version_changed' } else { 'installed' }
    Require-Gate ($new.Count -eq 1 -and $new[0].status -ceq $expectedChange) 'positive_transition_mismatch'
    if ($Stage -eq 'Upgraded') {
        Require-Gate ($priorStage.package_id -cne $snapshotRow.package_id -and
            $priorStage.product_id -ceq $snapshotRow.product_id -and (($priorStage.slot_id -ceq $snapshotRow.slot_id) -eq $sameSlot)) 'upgrade_identity_mismatch'
        if (!$sameSlot) {
            $old = @($changes | Where-Object slot_id -CEQ $priorStage.slot_id)
            Require-Gate ($old.Count -eq 1 -and $old[0].status -ceq 'removed') 'replacement_slot_removal'
        }
    }
} elseif ($Stage -eq 'Removed') {
    $old = @($changes | Where-Object slot_id -CEQ $priorStage.slot_id)
    $coverage = Get-Observation $plan.after $snap
    if ($coverage.source_status -eq 'complete') {
        Require-Gate ($old.Count -eq 1 -and $old[0].status -ceq 'removed' -and
            $old[0].previous.package_id -ceq $priorStage.package_id) 'removal_transition_mismatch'
    }
}
$result = @{
    stage=$Stage; verdict=(Get-Gate (@('PASS') + $gates.ToArray())); issues=$reasons.ToArray()
    plan_sha256=$planHash; snapshot_sha256=$verification.digest; snapshot_id=$snap.snapshot_id
    history_count=$history.items.Count; replay=$replay.status; integrity=$health.ok
    slot_id=$null; product_id=$null; package_id=$null
}
if ($snapshotRow) {
    $result.slot_id = $snapshotRow.slot_id
    $result.product_id = $snapshotRow.product_id
    $result.package_id = $snapshotRow.package_id
}
Write-LabResult (Join-Path $dir 'result.json') $result
$result | ConvertTo-Json -Depth 8
switch ($result.verdict) { 'FAIL' {exit 1}; 'HOLD' {exit 2}; default {exit 0} }

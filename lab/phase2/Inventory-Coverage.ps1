#Requires -Version 7.5
param(
    [Parameter(Mandatory)][string]$WorkRoot,
    [Parameter(Mandatory)][string]$AgentExe,
    [Parameter(Mandatory)][string]$AgentSha256,
    [Parameter(Mandatory)][string]$AgentDataDir,
    [Parameter(Mandatory)][string]$EngineCli,
    [switch]$LabApproved
)
. (Join-Path $PSScriptRoot 'Lab-Common.ps1')
. (Join-Path $PSScriptRoot 'Inventory-RegistryDiagnostics.ps1')
. (Join-Path $PSScriptRoot 'Inventory-QfeReference.ps1')
if (!$LabApproved) { Write-Output '{"verdict":"HOLD","reason":"lab_approval_required"}'; exit 2 }
$agent = Assert-LocalArtifact $AgentExe $AgentSha256
$env:PBRA_DATA_DIR = (Resolve-Path -LiteralPath $AgentDataDir).ProviderPath
$agentId = [IO.File]::ReadAllText((Join-Path $env:PBRA_DATA_DIR 'agent-id')).Trim()
$uninstall = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
$windows = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$directory = New-LabDirectory $WorkRoot ('coverage-' + [guid]::NewGuid().ToString('N'))
$separator = [char]0
$utf8 = [Text.UTF8Encoding]::new($false, $true)

function Get-ContextId {
    $token = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $sid = [byte[]]::new($token.User.BinaryLength)
        $token.User.GetBinaryForm($sid, 0)
        $prefix = $utf8.GetBytes((@('crystal-user-v1', $agentId, '') -join $separator))
        return Get-Sha256 ([byte[]]($prefix + $sid))
    } finally { $token.Dispose() }
}

function Read-RegistryText($Key, [string]$Name) {
    if ($Name -notin $Key.GetValueNames()) { return $null }
    if ($Key.GetValueKind($Name) -ne 'String') { throw 'reference_value_type' }
    $value = $Key.GetValue($Name, $null, 'DoNotExpandEnvironmentNames')
    if ($value -isnot [string]) { throw 'reference_value_disappeared_or_wrong_type' }
    if ([string]::IsNullOrWhiteSpace($value)) { return $null }
    if ($utf8.GetByteCount($value) -gt 256 -or $value -match '[\p{Cc}\p{Cf}]|(?:password|passwd|pwd|token|secret|api[_-]?key|authorization|credential|license(?:[ _-]?key)?|product[ _-]?key)\s*[=:]|\bbearer\s+|[a-z]:\\|[/\\]{2}|[^\s@]+@[^\s@]+\.[^\s@]+|\bS-\d-\d+(?:-\d+){2,}\b|\b(?:[A-Z0-9]{5}-){4}[A-Z0-9]{5}\b') {
        throw 'reference_value_out_of_scope'
    }
    return $value
}

function Read-ReferenceSource($Ref) {
    $rows = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $updates = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $kbSignals = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $locators = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $unresolved = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $diagnostics = @{
        eligible_software = 0; supported_kb_excluded_from_software = 0
        missing_display_name = [Collections.Generic.List[object]]::new()
        incomplete_or_unreadable = [Collections.Generic.List[object]]::new()
        enumeration_issue = $null
    }
    $result = @{ status = 'complete'; issue_count = 0; rows = $rows; updates = $updates
        kb_applicable = $Ref.scope -eq 'machine'; kb_read_complete = $true; kb_signals = $kbSignals
        registration_diagnostics = $diagnostics; locators = $locators; unresolved = $unresolved }
    $base = $null
    $root = $null
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($Ref.hive, $Ref.view)
        $root = $base.OpenSubKey($uninstall, $false)
        if (!$root) { throw 'reference_root_missing' }
        if ($root.SubKeyCount -gt 2048) {
            $result.status = 'partial'
            $result.issue_count++
            $result.kb_read_complete = $false
            $diagnostics.enumeration_issue = 'record_limit'
            return $result
        }
        $keys = @($root.GetSubKeyNames())
        if ($keys.Count -gt 2048) {
            $result.status = 'partial'
            $result.issue_count++
            $result.kb_read_complete = $false
            $diagnostics.enumeration_issue = 'record_limit'
            return $result
        }
        foreach ($child in $keys) {
            # Report only a scoped locator fingerprint, never the registry locator or raw metadata.
            $lower = [regex]::Replace($child, '[A-Z]', { param($match) $match.Value.ToLowerInvariant() })
            $locator = Get-Sha256 ($utf8.GetBytes((@('crystal-registry-locator-v1', $agentId, $Ref.id, $Ref.context, $lower) -join $separator)))
            if (!$locators.Add($locator)) { throw 'reference_duplicate_locator' }
            $entry = $null
            try {
                $entry = $root.OpenSubKey($child, $false)
                if (!$entry) { throw 'reference_missing_subkey' }
                $labels = @{}
                $unreadable = $false
                $names = @('DisplayName','Publisher','DisplayVersion')
                if ($result.kb_applicable) { $names += 'ReleaseType' }
                foreach ($field in $names) {
                    try { $labels[$field] = Read-RegistryText $entry $field }
                    catch {
                        $unreadable = $true
                        $result.issue_count++
                        if ($field -ne 'DisplayVersion') { $result.kb_read_complete = $false }
                        $diagnostics.incomplete_or_unreadable.Add(@{locator_id=$locator; reason='value_unreadable'; field=$field})
                    }
                }
                $name = $labels['DisplayName']
                $publisher = $labels['Publisher']
                $version = $labels['DisplayVersion']
                $kb = Read-Update $Ref $child $name $publisher $labels['ReleaseType']
                if ($result.kb_applicable) { $null = $kbSignals.Add(('{0}:{1}' -f $locator, $kb)) }
                if ($kb) {
                    $null = $updates.Add($kb)
                    $diagnostics.supported_kb_excluded_from_software++
                    continue
                }
                if ($unreadable) {
                    $unresolved[$locator] = @{ reason = 'metadata_unreadable' }
                    continue
                }
                if ($null -eq $name) {
                    # ARP hiding is a display hint, not proof that the registration is out of scope.
                    $hiddenHint = try {
                        if ($entry.GetValueKind('SystemComponent') -eq 'DWord') {
                            $entry.GetValue('SystemComponent') -eq 1
                        }
                    } catch { $null }
                    $unresolved[$locator] = @{ reason = 'missing_display_name' }
                    $diagnostics.missing_display_name.Add(@{locator_id=$locator; system_component_hint=$hiddenHint})
                    $result.issue_count++
                    continue
                }
                $rows.Add($locator, @{ name=$name; publisher=$publisher; raw_version=$version
                    registry_view=$Ref.registry_view; scope=$Ref.scope; user_context=$Ref.context })
                $diagnostics.eligible_software++
            } catch {
                $result.issue_count++
                $result.kb_read_complete = $false
                $diagnostics.incomplete_or_unreadable.Add(@{locator_id=$locator; reason='subkey_unreadable_or_conflicting'})
                $unresolved[$locator] = @{ reason = 'metadata_unreadable' }
            } finally { if ($entry) { $entry.Dispose() } }
        }
        $keySet = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($key in $keys) { $null = $keySet.Add($key) }
        if ($root.SubKeyCount -gt 2048 -or !$keySet.SetEquals([string[]]$root.GetSubKeyNames())) {
            $result.issue_count++
            $result.kb_read_complete = $false
            $diagnostics.enumeration_issue = 'source_changed_or_limit'
        }
    } catch {
        $result.status = 'failed'
        $result.issue_count++
        $result.kb_read_complete = $false
        $diagnostics.enumeration_issue = 'source_unavailable_or_enumeration_failed'
    } finally {
        if ($root) { $root.Dispose() }
        if ($base) { $base.Dispose() }
    }
    if ($result.status -eq 'complete' -and $result.issue_count) { $result.status = 'partial' }
    return $result
}


function Read-ReferenceOs {
    $native = if ([Environment]::Is64BitOperatingSystem) { 'Registry64' } else { 'Registry32' }
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $native)
    try {
        $os = $base.OpenSubKey($windows, $false)
        try {
            $cim = Get-CimInstance -OperationTimeoutSec 10 -Query 'SELECT BuildNumber, Version FROM Win32_OperatingSystem'
            $version = $cim.Version -split '\.'
            $display = Read-RegistryText $os 'DisplayVersion'
            if ($null -eq $display) { $display = Read-RegistryText $os 'ReleaseId' }
            return @{
                edition = (Read-RegistryText $os 'EditionID'); display_version = $display
                major = [int]$version[0]; minor = [int]$version[1]; build = [int]$cim.BuildNumber
                ubr = $os.GetValue('UBR')
                architecture = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
            }
        } finally { if ($os) { $os.Dispose() } }
    } finally { $base.Dispose() }
}

$context = Get-ContextId
$refs = @(
    @{ id = 'registry_machine_32'; hive = 'LocalMachine'; view = 'Registry32'; context = $null; scope = 'machine'; registry_view = '32' },
    @{ id = 'registry_user'; hive = 'CurrentUser'; view = 'Default'; context = $context; scope = 'current_user'; registry_view = 'shared' }
)
if ([Environment]::Is64BitOperatingSystem) {
    $refs += @{ id = 'registry_machine_64'; hive = 'LocalMachine'; view = 'Registry64'; context = $null; scope = 'machine'; registry_view = '64' }
}
$before = @{}
foreach ($ref in $refs) { $before[$ref.id] = Read-ReferenceSource $ref }
$osBefore = try { Read-ReferenceOs } catch { $null }
$qfeBefore = Read-QfeReference
$scan = Start-InventoryScan $agent $directory
do { Start-Sleep -Milliseconds 25; $run = Complete-InventoryScan $scan } until ($null -ne $run)
if (!$run.ContainsKey('snapshot')) {
    Write-LabResult (Join-Path $directory 'coverage.json') @{ verdict = $run.status; reason = $run.reason }
    exit 1
}
$verified = Invoke-InventoryEngine $EngineCli @('verify','--input',$run.export)
$snap = $run.snapshot
if ($snap.schema_version -ne 3) { throw 'r3_inventory_contract_required' }
if ($snap.agent_id -cne $agentId -or $snap.snapshot_id -cne $verified.snapshot_id) { throw 'source_identity_mismatch' }
$statuses = @($snap.sources | ForEach-Object { @{id=$_.id; status=$_.status; enumeration=$_.enumeration; errors=$_.errors} })
$rows = @()
$kbExpected = 0
$kbObserved = 0
$kbGate = 'PASS'
foreach ($ref in $refs) {
    $id = $ref.id
    $reference = Read-ReferenceSource $ref
    $old = $before[$id]
    $source = $snap.sources | Where-Object id -CEQ $id
    $actual = @($snap.software | Where-Object source -CEQ $id)
    $observedKb = @($snap.updates | Where-Object source -CEQ $id | ForEach-Object { $_.kb + '/' + $_.classification })
    $expectedKb = @($reference.updates | Sort-Object)
    $removedKb = @($expectedKb | Where-Object { $_ -cnotin $observedKb })
    $extraKb = @($observedKb | Where-Object { $_ -cnotin $expectedKb })
    $measurement = Measure-RegistryView $old $reference $source $actual @($snap.unresolved | Where-Object source -CEQ $id) ([bool]($removedKb.Count -or $extraKb.Count))
    $diff = $measurement.identified
    $unresolvedDiff = $measurement.unresolved
    $decision = Get-Gate @($measurement.identified_accuracy,$measurement.enumeration_coverage,$measurement.identity_resolution)
    if ($ref.scope -eq 'machine') {
        $kbExpected += $expectedKb.Count
        $kbObserved += $observedKb.Count
        $oneKb = if (!$measurement.comparable -or !( (Get-KbReferenceAssessment $old $reference) -in 'verified_empty','verified_records')) { 'HOLD' }
            elseif ($removedKb.Count -or $extraKb.Count) { 'FAIL' }
            elseif ($source.status -ne 'complete') { 'HOLD' } else { 'PASS' }
        $kbGate = Get-Gate @($kbGate, $oneKb)
    }
    $rows += @{
        id = $id; verdict = $decision; source_status = $source.status; reference_status = $reference.status
        identified_accuracy = $measurement.identified_accuracy; enumeration_coverage = $measurement.enumeration_coverage; identity_resolution = $measurement.identity_resolution
        stable_enumeration = $measurement.stable_enumeration; source_enumeration = $source.enumeration
        unresolved_expected = $reference.unresolved.Count; unresolved_matched = $unresolvedDiff.matched
        unresolved_missing = $unresolvedDiff.missing; unresolved_unexpected = $unresolvedDiff.unexpected
        unresolved_mismatched = $unresolvedDiff.mismatched
        reference_issues = $reference.issue_count; stable_reference = $measurement.stable_reference; expected = $reference.rows.Count
        observed = $actual.Count; matched = $diff.matched; missing_records = $diff.missing
        mismatched_fields = $diff.mismatched; unexpected_records = $diff.unexpected
        kb_matched = $expectedKb.Count - $removedKb.Count; kb_missing = $removedKb; kb_unexpected = $extraKb
        supported_kb_reference_state = (Get-KbReferenceAssessment $old $reference)
        registration_diagnostics = $reference.registration_diagnostics
        scoped_evidence = @{
            registration_count = $reference.locators.Count
            kb_registrations = $reference.registration_diagnostics.supported_kb_excluded_from_software
            registry_kb = $expectedKb
            unresolved = @($reference.unresolved.Keys | Sort-Object | ForEach-Object {
                $_ + '/' + $reference.unresolved[$_].reason
            })
        }
    }
}
if (!$kbExpected -or !$kbObserved) { $kbGate = Get-Gate @($kbGate,'HOLD') }
$osAfter = try { Read-ReferenceOs } catch { $null }
$osGate = 'HOLD'
$osMismatch = @()
if ($osBefore -and $osAfter -and !(@($osBefore.Keys | Where-Object { $null -eq $osBefore[$_] -or $osBefore[$_] -cne $osAfter[$_] }).Count)) {
    $osMismatch = @($osAfter.Keys | Where-Object { $osAfter[$_] -cne $snap.os[$_] } | Sort-Object)
    $osGate = if ($osMismatch.Count) { 'FAIL' } elseif (($statuses | Where-Object id -EQ 'windows_os').status -eq 'complete') { 'PASS' } else { 'HOLD' }
}
$qfeAfter = Read-QfeReference
$qfe = Compare-QfeReference $qfeBefore $qfeAfter ($snap.sources | Where-Object id -CEQ 'windows_qfe') @($snap.updates | Where-Object source -CEQ 'windows_qfe' | ForEach-Object kb)
$result = @{
    verdict = (Get-Gate @($rows.verdict + @($osGate,$kbGate,$qfe.verdict)))
    manifest_version = 3; coverage = 'supported_sources_only'; snapshot_sha256 = $verified.digest
    scoped_policy = 'scoped-inventory-v1'
    snapshot_id = $snap.snapshot_id; agent_id = $snap.agent_id; reference_file = [IO.Path]::GetFileName($run.export)
    os_verdict = $osGate; os_mismatched_fields = $osMismatch
    kb_verdict = $kbGate; kb_reference = $kbExpected; kb_observed = $kbObserved; independent_qfe = $qfe; qfe_verdict = $qfe.verdict
    source_status = $statuses; software_views = $rows
}
Write-LabResult (Join-Path $directory 'coverage.json') $result
$result | ConvertTo-Json -Depth 16
switch ($result.verdict) { 'FAIL' { exit 1 }; 'HOLD' { exit 2 }; default { exit 0 } }

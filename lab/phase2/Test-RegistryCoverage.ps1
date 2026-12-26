#Requires -Version 7.5
. (Join-Path $PSScriptRoot 'Lab-Common.ps1')
. (Join-Path $PSScriptRoot 'Inventory-RegistryDiagnostics.ps1')
function Reference([string]$UnknownLocator, [string]$Reason) {
    $locators = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $updates = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $null = $locators.Add('software')
    $null = $locators.Add($UnknownLocator)
    return @{ rows = @{ software = @{ name = 'Approved fixture' } }; unresolved = @{ $UnknownLocator = @{ reason = $Reason } }
        status = 'partial'; locators = $locators; updates = $updates; registration_diagnostics = @{ enumeration_issue = $null } }
}
$reason = 'missing_display_name'
$before = Reference 'unknown' $reason
$after = Reference 'unknown' $reason
$agent = @{ status = 'partial'; enumeration = 'complete'; errors = @{ missing_display_name = 1 } }
$software = @(@{ locator_id = 'software'; name = 'Approved fixture' })
$unresolved = @(@{ locator_id = 'unknown'; reason = $reason })
$same = Measure-RegistryView $before $after $agent $software $unresolved $false
if (!$same.stable_enumeration -or !$same.stable_reference -or $same.identified_accuracy -ne 'PASS' -or
    $same.enumeration_coverage -ne 'PASS' -or $same.identity_resolution -ne 'HOLD' -or $same.unresolved.matched -ne 1) { throw 'separate_coverage' }
$missing = Measure-RegistryView $before $after $agent $software @() $false
if ($missing.enumeration_coverage -ne 'FAIL' -or $missing.unresolved.missing[0] -ne 'unknown') { throw 'unresolved_loss' }
$newReason = Measure-RegistryView $before (Reference 'unknown' 'metadata_unreadable') $agent $software $unresolved $false
if (!$newReason.stable_enumeration -or $newReason.stable_reference -or $newReason.identified_accuracy -ne 'HOLD') { throw 'unstable_metadata' }
$newLocator = Measure-RegistryView $before (Reference 'other' $reason) $agent $software $unresolved $false
if ($newLocator.stable_enumeration -or $newLocator.stable_reference) { throw 'unstable_enumeration' }
$interrupted = Measure-RegistryView $before $after @{ status = 'partial'; enumeration = 'resource_limited'; errors = @{ time_limit = 1 } } @() @() $false
if ($interrupted.enumeration_coverage -ne 'HOLD' -or $interrupted.identified_accuracy -ne 'HOLD') { throw 'resource_limit' }
$agent.errors.source_changed = 1
$changed = Measure-RegistryView $before $after $agent $software $unresolved $false
if ($changed.enumeration_coverage -ne 'HOLD' -or !$changed.stable_reference) { throw 'collector_change' }
Write-Output '6 Registry reference assertions passed (synthetic inputs)'

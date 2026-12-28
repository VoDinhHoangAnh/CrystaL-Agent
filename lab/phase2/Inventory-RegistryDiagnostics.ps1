function Read-Update($Ref, [string]$Key, $Name, $Publisher, $Release) {
    if ($Ref.scope -eq 'current_user') { return $null }
    $direct = $Key -cmatch '^(?:KB|kb)([0-9]{4,10})$'
    $article = if ($direct) { 'KB' + $Matches[1] }
    $microsoft = $null -ne $Publisher -and $Publisher.Trim() -ieq 'Microsoft Corporation'
    if (!$article -and $microsoft -and $null -ne $Name -and $Name.TrimEnd() -cmatch ' \((?:KB|kb)([0-9]{4,10})\)$') { $article = 'KB' + $Matches[1] }
    if (!$article) { return $null }
    $classification = switch (([string]$Release).Trim()) {
        'Security Update' { 'security' }
        { $_ -in 'Update','Hotfix','Update Rollup','Critical Update' } { 'other' }
        default { if ($direct -and $microsoft) { 'unknown' } }
    }
    if ($classification) { return $article + '/' + $classification }
}

function Get-KbReferenceAssessment($Before, $After) {
    if (!$After.kb_applicable) { return 'not_supported_in_view' }
    if ($Before.status -eq 'failed' -or $After.status -eq 'failed') { return 'unavailable' }
    if (!$Before.kb_read_complete -or !$After.kb_read_complete -or
        !$Before.kb_signals.SetEquals($After.kb_signals) -or !$Before.updates.SetEquals($After.updates)) {
        return 'incomplete_or_unstable'
    }
    if ($After.updates.Count -eq 0) { return 'verified_empty' }
    return 'verified_records'
}


function Compare-ReferenceRows($Expected, $Actual) {
    $byLocator = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach ($row in $Actual) { $byLocator.Add($row.locator_id, $row) }
    $missing = [Collections.Generic.List[string]]::new()
    $mismatched = [ordered]@{}
    $matched = 0
    foreach ($locator in @($Expected.Keys | Sort-Object)) {
        if (!$byLocator.ContainsKey($locator)) { $missing.Add($locator); continue }
        $fields = @($Expected[$locator].Keys | Where-Object { $Expected[$locator][$_] -cne $byLocator[$locator][$_] } | Sort-Object)
        if ($fields.Count) { $mismatched[$locator] = $fields } else { $matched++ }
    }
    return @{
        matched = $matched; missing = @($missing.ToArray()); mismatched = $mismatched
        unexpected = @($byLocator.Keys | Where-Object { !$Expected.ContainsKey($_) } | Sort-Object)
    }
}

function Measure-RegistryView($Before, $After, $Source, $Identified, $Unresolved, [bool]$KbMismatch) {
    $referenceEnumerable = !$Before.registration_diagnostics.enumeration_issue -and !$After.registration_diagnostics.enumeration_issue
    $stableEnumeration = $referenceEnumerable -and $Before.locators.SetEquals($After.locators)
    $changedRows = Compare-ReferenceRows $Before.rows @($After.rows.GetEnumerator() | ForEach-Object {
        $row = $_.Value.Clone(); $row['locator_id'] = $_.Key; $row
    })
    $changedUnresolved = Compare-ReferenceRows $Before.unresolved @($After.unresolved.GetEnumerator() | ForEach-Object {
        @{ locator_id = $_.Key; reason = $_.Value.reason }
    })
    $hasDiff = { param($Diff) $Diff.missing.Count -or $Diff.unexpected.Count -or $Diff.mismatched.Count }
    $stable = $stableEnumeration -and !(& $hasDiff $changedRows) -and !(& $hasDiff $changedUnresolved) -and $Before.updates.SetEquals($After.updates)
    $comparable = $stable -and $Source.enumeration -eq 'complete' -and !$Source.errors['source_changed']
    $diff = Compare-ReferenceRows $After.rows $Identified
    $unresolvedDiff = Compare-ReferenceRows $After.unresolved $Unresolved
    $softwareMismatch = & $hasDiff $diff
    $unresolvedMismatch = & $hasDiff $unresolvedDiff
    $identifiedGate = if (!$comparable) { 'HOLD' } elseif ($softwareMismatch) { 'FAIL' }
        elseif (!$After.rows.Count -or !$Identified.Count) { 'HOLD' } else { 'PASS' }
    $enumerationGate = if (!$comparable) { 'HOLD' }
        elseif ($softwareMismatch -or $unresolvedMismatch -or $KbMismatch) { 'FAIL' } else { 'PASS' }
    $identityGate = if (!$comparable) { 'HOLD' } elseif ($unresolvedMismatch) { 'FAIL' }
        elseif ($Source.status -ne 'complete' -or $After.status -ne 'complete' -or $After.unresolved.Count) { 'HOLD' } else { 'PASS' }
    return @{ stable_enumeration = $stableEnumeration; stable_reference = $stable; comparable = $comparable
        identified_accuracy = $identifiedGate; enumeration_coverage = $enumerationGate; identity_resolution = $identityGate
        identified = $diff; unresolved = $unresolvedDiff }
}

function Read-QfeReference {
    $ids = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    try {
        $rows = @(Get-CimInstance -ErrorAction Stop -OperationTimeoutSec 10 -Query 'SELECT HotFixID FROM Win32_QuickFixEngineering' | Select-Object -First 2049)
        if ($rows.Count -gt 2048) { return @{ status = 'resource_limited'; ids = @() } }
        $invalid = 0
        foreach ($row in $rows) {
            $id = ([string]$row.HotFixID).Trim([char[]]@(' ', [char]9, [char]10, [char]12, [char]13))
            if ($id -notmatch '^KB[0-9]{4,10}$') { $invalid++; continue }
            $null = $ids.Add($id.ToUpperInvariant())
        }
        return @{ status = if ($invalid) { 'partial' } else { 'complete' }; ids = @($ids | Sort-Object); invalid = $invalid }
    } catch { return @{ status = 'failed'; ids = @() } }
}

function Compare-QfeReference($Before, $After, $Source, [string[]]$Observed) {
    $expected = @($After.ids)
    $missing = @($expected | Where-Object { $_ -cnotin $Observed })
    $unexpected = @($Observed | Where-Object { $_ -cnotin $expected })
    $stable = $Before.status -eq 'complete' -and $After.status -eq 'complete' -and
        @($Before.ids).Count -eq $expected.Count -and !@($Before.ids | Where-Object { $_ -cnotin $expected }).Count
    $state = if (!$stable) { 'incomplete_or_unstable' } elseif ($expected.Count) { 'verified_records' } else { 'verified_empty' }
    $verdict = if (!$stable -or $Source.status -ne 'complete') { 'HOLD' }
        elseif ($missing.Count -or $unexpected.Count) { 'FAIL' } elseif (!$expected.Count) { 'HOLD' } else { 'PASS' }
    return @{ verdict = $verdict; reference_state = $state; source_status = $Source.status
        stable_reference = $stable; expected = $expected; observed = @($Observed); missing = $missing; unexpected = $unexpected }
}

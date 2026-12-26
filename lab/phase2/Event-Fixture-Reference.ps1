function Read-FixtureChannel([string]$Channel, [int[]]$EventIds) {
    if ($Channel -notmatch '^[a-zA-Z0-9][a-zA-Z0-9./_-]{0,159}$' -or
        !$EventIds.Count -or $EventIds.Count -gt 16 -or @($EventIds | Where-Object { $_ -lt 1 -or $_ -gt 65535 }).Count) {
        throw 'invalid_fixture_selector'
    }
    $xmlBytes = 0L
    $identities = [Collections.Generic.List[object]]::new()
    $query = @{ LogName=$Channel; Id=$EventIds }
    Get-WinEvent -FilterHashtable $query -Oldest -MaxEvents 10001 -ErrorAction Stop | ForEach-Object {
        try {
            $xml = [Text.Encoding]::UTF8.GetBytes($_.ToXml())
            $xmlBytes += $xml.Length
            if ($xml.Length -gt 262144 -or $xmlBytes -gt 32MB) { throw 'fixture_xml_limit' }
            $identities.Add(@{ id=[long]$_.RecordId; sha256=(Get-Sha256 $xml) })
        } finally { $_.Dispose() }
    }
    if (!$identities.Count -or $identities.Count -gt 10000) { throw 'fixture_record_count' }
    $ordered = @($identities | Sort-Object id)
    if (@($ordered.id | Sort-Object -Unique).Count -ne $ordered.Count) { throw 'fixture_record_id_duplicate' }
    $lines = @($ordered | ForEach-Object { "$($_.id) $($_.sha256)" })
    return @{
        channel=$Channel; event_ids=@($EventIds | Sort-Object -Unique); record_ids=@($ordered.id)
        xml_sha256=(Get-Sha256 ([Text.Encoding]::UTF8.GetBytes(($lines -join [char]10))))
    }
}

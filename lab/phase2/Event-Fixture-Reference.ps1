function Read-FixtureChannel([string]$Channel, [int[]]$EventIds, [switch]$CheckBenchmarkContract, [switch]$AllowEmpty, [switch]$IncludeXml) {
    if ($Channel -notmatch '^[a-zA-Z0-9][a-zA-Z0-9./_-]{0,159}$' -or
        !$EventIds.Count -or $EventIds.Count -gt 16 -or @($EventIds | Where-Object { $_ -lt 1 -or $_ -gt 65535 }).Count) {
        throw 'invalid_fixture_selector'
    }
    $xmlBytes = 0L
    $oldest = [DateTimeOffset]::MaxValue
    if ($CheckBenchmarkContract) {
        foreach ($id in $EventIds) { if (!(Get-BenchmarkProvider $Channel $id)) { throw 'fixture_unsupported_event' } }
    }
    $identities = [Collections.Generic.List[object]]::new()
    $query = @{ LogName=$Channel; Id=$EventIds }
    Get-WinEvent -FilterHashtable $query -Oldest -MaxEvents 10001 -ErrorAction Stop | ForEach-Object {
        try {
            if ($CheckBenchmarkContract) {
                if ($_.LogName -cne $Channel -or $_.ProviderName -cne (Get-BenchmarkProvider $Channel $_.Id)) {
                    throw 'fixture_provider_mismatch'
                }
                if (!$_.TimeCreated) { throw 'fixture_event_time_invalid' }
                $eventTime = [DateTimeOffset]$_.TimeCreated
                if ($eventTime -lt $oldest) { $oldest = $eventTime }
            }
            $xmlText = $_.ToXml()
            $xml = [Text.Encoding]::UTF8.GetBytes($xmlText)
            $xmlBytes += $xml.Length
            if ($xml.Length -gt 262144 -or $xmlBytes -gt 32MB) { throw 'fixture_xml_limit' }
            $identity = @{ id=[long]$_.RecordId; sha256=(Get-Sha256 $xml); event_id=[int]$_.Id
                provider=[string]$_.ProviderName; channel=[string]$_.LogName }
            if ($IncludeXml) { $identity.xml = $xmlText }
            $identities.Add($identity)
        } finally { $_.Dispose() }
    }
    if ((!$identities.Count -and !$AllowEmpty) -or $identities.Count -gt 10000) { throw 'fixture_record_count' }
    $ordered = @($identities | Sort-Object id)
    if ($ordered.Count -gt 0 -and @($ordered.id | Sort-Object -Unique).Count -ne $ordered.Count) { throw 'fixture_record_id_duplicate' }
    $recordIds = if ($ordered.Count -gt 0) { @($ordered | ForEach-Object { [long]$_.id }) } else { @() }
    $lines = @($ordered | ForEach-Object { "$($_.id) $($_.sha256)" })
    $reference = @{
        channel=$Channel; event_ids=@($EventIds | Sort-Object -Unique); record_ids=$recordIds
        xml_sha256=(Get-Sha256 ([Text.Encoding]::UTF8.GetBytes(($lines -join [char]10))))
        # Per-record digests are returned for comparison only. They contain no
        # event payload and let a pinned subset be checked after channel growth.
        records=@($ordered | ForEach-Object {
            $record = @{ record_id=[long]$_.id; event_id=[int]$_.event_id; provider=[string]$_.provider
                channel=[string]$_.channel; xml_sha256=$_.sha256 }
            if ($IncludeXml) { $record.xml = $_.xml }
            $record
        })
    }
    if ($CheckBenchmarkContract) { $reference.oldest_event_time = $oldest }
    return $reference
}

function Get-FixtureWorkloadFingerprint($Channels) {
    $rows = foreach ($channel in @($Channels | Sort-Object channel)) {
        $ids = @($channel.record_ids | ForEach-Object { [long]$_ } | Sort-Object -Unique)
        $eventIds = @($channel.event_ids | ForEach-Object { [int]$_ } | Sort-Object -Unique)
        "$($channel.channel)|$($eventIds -join ',')|$($ids -join ',')|$($channel.xml_sha256.ToLowerInvariant())"
    }
    Get-Sha256 ([Text.Encoding]::UTF8.GetBytes(($rows -join [char]10)))
}

function Test-FixtureCheckpoint([long]$Current, [long]$Terminal) {
    return $Current -eq $Terminal
}

function Test-FixtureArtifactHash([byte[]]$Bytes, [string]$ExpectedHash) {
    if ($ExpectedHash -notmatch '^[a-fA-F0-9]{64}$') { return $false }
    return (Get-Sha256 $Bytes) -ceq $ExpectedHash.ToLowerInvariant()
}

function Compare-FixtureChannel($Approved, $Actual) {
    $approvedIds = @($Approved.record_ids | ForEach-Object { [long]$_ } | Sort-Object -Unique)
    $actualRecords = @($Actual.records)
    $actualIds = @($actualRecords | ForEach-Object { [long]$_.record_id })
    $duplicate = @($actualIds | Group-Object | Where-Object Count -gt 1).Count -gt 0
    $approvedSet = [Collections.Generic.HashSet[long]]::new()
    foreach ($id in $approvedIds) { $null = $approvedSet.Add($id) }
    $subset = @($actualRecords | Where-Object { $approvedSet.Contains([long]$_.record_id) } | Sort-Object record_id)
    $presentIds = @($subset | ForEach-Object { [long]$_.record_id })
    $missing = @($approvedIds | Where-Object { $_ -notin $presentIds })
    $extra = @($actualRecords | Where-Object { !$approvedSet.Contains([long]$_.record_id) } | Sort-Object record_id)
    $lines = @($subset | ForEach-Object { "$($_.record_id) $($_.xml_sha256.ToLowerInvariant())" })
    $subsetHash = Get-Sha256 ([Text.Encoding]::UTF8.GetBytes(($lines -join [char]10)))
    $subsetMatches = !$duplicate -and !$missing.Count -and
        ($subsetHash -ceq ([string]$Approved.xml_sha256).ToLowerInvariant())
    return @{
        channel=$Approved.channel
        approved_count=$approvedIds.Count
        current_count=$actualRecords.Count
        pinned_subset_count=$subset.Count
        additional_matching_records=$extra.Count
        missing_approved_records=$missing.Count
        duplicate_record_ids=$duplicate
        pinned_subset_hash=$subsetHash
        approved_subset_hash=[string]$Approved.xml_sha256
        pinned_subset_matches=[bool]$subsetMatches
        full_source_matches=([bool]$subsetMatches -and !$extra.Count)
        # IDs are useful for the operator's protected local investigation. No
        # raw XML, event data, account names, paths, or command lines are emitted.
        missing_record_ids=@($missing)
        additional_record_ids=@($extra | ForEach-Object { [long]$_.record_id })
    }
}

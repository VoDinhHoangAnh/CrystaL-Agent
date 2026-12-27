#Requires -Version 7.5
param(
    [Parameter(Mandatory)][string]$FixtureManifest,
    [Parameter(Mandatory)][string]$FixtureSha256,
    [Parameter(Mandatory)][string]$OutputPath,
    [switch]$LabApproved
)
. (Join-Path $PSScriptRoot 'Lab-Common.ps1')
. (Join-Path $PSScriptRoot 'Runtime-Diagnostics.ps1')
. (Join-Path $PSScriptRoot 'Event-Fixture-Reference.ps1')

if (!$LabApproved) { '{"verdict":"HOLD","reason":"lab_approval_required","live_acceptance":false}'; exit 2 }
$temporary = $null
try {
    $approvedManifestSha256 = '28583eb1c843c6f281230f29c6ecf2a62a021f212ff27c64797f45b1d2c38eca'
    if ($FixtureSha256 -cne $approvedManifestSha256) { throw 'unapproved_source_manifest_hash' }
    $manifestPath = Assert-LocalArtifact $FixtureManifest $FixtureSha256
    $target = [IO.Path]::GetFullPath($OutputPath)
    if (Test-Path -LiteralPath $target) { throw 'replay_fixture_already_exists' }
    $parent = [IO.Path]::GetDirectoryName($target)
    if (!(Test-Path -LiteralPath $parent -PathType Container)) { throw 'replay_fixture_parent_missing' }
    $manifest = [IO.File]::ReadAllText($manifestPath) | ConvertFrom-Json -AsHashtable
    if (!$manifest.approval_reference -or !$manifest.channels.Count -or $manifest.channels.Count -gt 4) {
        throw 'invalid_fixture_manifest'
    }
    if (@($manifest.channels.channel | Sort-Object -Unique).Count -ne $manifest.channels.Count) {
        throw 'duplicate_fixture_channel'
    }

    $channels = [Collections.Generic.List[object]]::new()
    $observations = [Collections.Generic.List[object]]::new()
    $xmlBytes = 0L
    foreach ($approved in $manifest.channels) {
        if (!$approved.event_ids.Count -or $approved.event_ids.Count -gt 16 -or
            !$approved.record_ids.Count -or $approved.record_ids.Count -gt 10000 -or
            @($approved.event_ids | Sort-Object -Unique).Count -ne $approved.event_ids.Count -or
            @($approved.record_ids | Sort-Object -Unique).Count -ne $approved.record_ids.Count -or
            $approved.xml_sha256 -notmatch '^[a-f0-9]{64}$') { throw 'approved_manifest_channel_invalid' }
        foreach ($eventId in $approved.event_ids) {
            if (!(Get-BenchmarkProvider $approved.channel ([int]$eventId))) { throw 'approved_manifest_selector_invalid' }
        }
        for ($index = 0; $index -lt $approved.record_ids.Count; $index++) {
            if ([long]$approved.record_ids[$index] -le 0 -or
                ($index -gt 0 -and [long]$approved.record_ids[$index] -le [long]$approved.record_ids[$index - 1])) {
                throw 'approved_manifest_record_order_invalid'
            }
        }
        $actual = Read-FixtureChannel $approved.channel $approved.event_ids -CheckBenchmarkContract -AllowEmpty -IncludeXml
        $comparison = Compare-FixtureChannel $approved $actual
        if (!$comparison.pinned_subset_matches) { throw 'approved_subset_changed' }
        $approvedIds = [Collections.Generic.HashSet[long]]::new()
        foreach ($id in $approved.record_ids) { $null = $approvedIds.Add([long]$id) }
        $records = @($actual.records | Where-Object { $approvedIds.Contains([long]$_.record_id) } | Sort-Object record_id)
        if ($records.Count -ne $approved.record_ids.Count) { throw 'approved_subset_changed' }
        foreach ($record in $records) {
            if ($record.channel -cne $approved.channel -or
                $record.event_id -notin $approved.event_ids -or
                $record.provider -cne (Get-BenchmarkProvider $approved.channel $record.event_id) -or
                !$record.xml -or
                (Get-Sha256 ([Text.Encoding]::UTF8.GetBytes($record.xml))) -cne $record.xml_sha256) {
                throw 'replay_record_validation_failed'
            }
            $xmlBytes += [Text.Encoding]::UTF8.GetByteCount($record.xml)
            if ($xmlBytes -gt 32MB) { throw 'replay_fixture_size_limit' }
        }
        $channels.Add(@{
            channel=$approved.channel
            event_ids=@($approved.event_ids | Sort-Object -Unique)
            record_ids=@($records | ForEach-Object { [long]$_.record_id })
            xml_sha256=$approved.xml_sha256
            oldest_event_time=$actual.oldest_event_time.ToUniversalTime().ToString('o')
            records=@($records | ForEach-Object {
                @{ record_id=[long]$_.record_id; event_id=[int]$_.event_id; provider=[string]$_.provider
                    xml_sha256=[string]$_.xml_sha256; xml=[string]$_.xml }
            })
        })
        $observations.Add(@{
            channel=$approved.channel
            approved_count=$comparison.approved_count
            present_approved_count=$comparison.pinned_subset_count
            additional_current_records=$comparison.additional_matching_records
            missing_approved_records=$comparison.missing_approved_records
            duplicate_record_ids=$comparison.duplicate_record_ids
            approved_subset_matches=$comparison.pinned_subset_matches
        })
    }

    $workload = Get-FixtureWorkloadFingerprint $channels.ToArray()
    $replay = @{
        schema_version=1
        approval_reference=[string]$manifest.approval_reference
        source_manifest_sha256=$FixtureSha256.ToLowerInvariant()
        workload_sha256=$workload
        channels=$channels.ToArray()
        source_observations=$observations.ToArray()
        live_acceptance=$false
    }
    $json = $replay | ConvertTo-Json -Depth 12 -Compress
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($json + "`n")
    if ($bytes.Length -gt 32MB) { throw 'replay_fixture_size_limit' }
    $temporary = $target + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    $stream = [IO.FileStream]::new($temporary,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
    [IO.File]::Move($temporary,$target)
    $temporary = $null
    $sourceGrowth = if (@($observations | Where-Object additional_current_records -gt 0).Count) { 'HOLD' } else { 'PASS' }
    @{
        verdict='PASS'; replay_fixture_sha256=(Get-Sha256 $bytes); workload_sha256=$workload
        replay_fixture_bytes=$bytes.Length; replay_xml_bytes=$xmlBytes
        source_subset_integrity='PASS'; current_full_source_stability=$sourceGrowth
        source_observations=$observations.ToArray(); live_acceptance=$false
    } | ConvertTo-Json -Depth 8 -Compress
    exit 0
} catch {
    '{"verdict":"HOLD","phase":"replay_fixture_export","reason":"replay_fixture_export_failed","live_acceptance":false}'
    exit 2
} finally {
    if ($temporary -and (Test-Path -LiteralPath $temporary)) { [IO.File]::Delete($temporary) }
}

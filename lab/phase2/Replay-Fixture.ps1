function Get-ReplayEventMetadata([string]$XmlText) {
    $document = [Xml.XmlDocument]::new()
    $document.XmlResolver = $null
    $document.LoadXml($XmlText)
    $system = $document.SelectSingleNode("/*[local-name()='Event']/*[local-name()='System']")
    if (!$system) { throw 'replay_invalid_event_xml' }
    $providerNode = $system.SelectSingleNode("*[local-name()='Provider']")
    $eventNode = $system.SelectSingleNode("*[local-name()='EventID']")
    $recordNode = $system.SelectSingleNode("*[local-name()='EventRecordID']")
    $channelNode = $system.SelectSingleNode("*[local-name()='Channel']")
    if (!$providerNode -or !$providerNode.Attributes['Name'] -or !$eventNode -or !$recordNode -or !$channelNode) {
        throw 'replay_invalid_event_identity'
    }
    try {
        return @{ provider=[string]$providerNode.Attributes['Name'].Value; event_id=[uint32]$eventNode.InnerText
            record_id=[long]$recordNode.InnerText; channel=[string]$channelNode.InnerText }
    } catch { throw 'replay_invalid_event_identity' }
}

function Read-ReplayFixture([string]$Path, [string]$ExpectedSha256) {
    $approvedSourceManifestSha256 = '28583eb1c843c6f281230f29c6ecf2a62a021f212ff27c64797f45b1d2c38eca'
    $resolved = Assert-LocalArtifact $Path $ExpectedSha256
    $item = Get-Item -LiteralPath $resolved
    if ($item.Length -eq 0 -or $item.Length -gt 32MB) { throw 'replay_fixture_size_limit' }
    $fixture = [IO.File]::ReadAllText($resolved) | ConvertFrom-Json -AsHashtable -Depth 32
    if ($fixture.schema_version -ne 1 -or !$fixture.approval_reference -or
        $fixture.source_manifest_sha256 -cne $approvedSourceManifestSha256 -or
        $fixture.workload_sha256 -notmatch '^[a-f0-9]{64}$' -or !$fixture.channels.Count -or
        $fixture.channels.Count -gt 4 -or $fixture.live_acceptance -cne $false -or
        $fixture.source_observations.Count -ne $fixture.channels.Count) {
        throw 'replay_fixture_contract_invalid'
    }
    if ((Get-FixtureWorkloadFingerprint $fixture.channels) -cne $fixture.workload_sha256) {
        throw 'replay_workload_hash_mismatch'
    }
    if (@($fixture.channels.channel | Sort-Object -Unique).Count -ne $fixture.channels.Count) {
        throw 'replay_channel_duplicate'
    }
    $total = 0
    foreach ($channel in $fixture.channels) {
        if (!$channel.event_ids.Count -or $channel.event_ids.Count -gt 16 -or !$channel.records.Count -or
            $channel.records.Count -gt 10000 -or $channel.record_ids.Count -ne $channel.records.Count) {
            throw 'replay_channel_contract_invalid'
        }
        if (@($channel.event_ids | Sort-Object -Unique).Count -ne $channel.event_ids.Count) {
            throw 'replay_event_selector_duplicate'
        }
        if (@($channel.record_ids | Sort-Object -Unique).Count -ne $channel.record_ids.Count -or
            @($channel.records.record_id | Sort-Object -Unique).Count -ne $channel.records.Count) {
            throw 'replay_record_id_duplicate'
        }
        foreach ($eventId in $channel.event_ids) {
            if (!(Get-BenchmarkProvider $channel.channel ([int]$eventId))) { throw 'replay_event_selector_unsupported' }
        }
        $lines = [Collections.Generic.List[string]]::new()
        $previous = 0L
        for ($index=0; $index -lt $channel.records.Count; $index++) {
            $record = $channel.records[$index]
            if ([long]$record.record_id -le $previous -or
                [long]$record.record_id -ne [long]$channel.record_ids[$index] -or
                [int]$record.event_id -notin $channel.event_ids -or
                !(Get-BenchmarkProvider $channel.channel ([int]$record.event_id)) -or
                [string]$record.provider -cne (Get-BenchmarkProvider $channel.channel ([int]$record.event_id)) -or
                $record.xml_sha256 -notmatch '^[a-f0-9]{64}$' -or !$record.xml) {
                throw 'replay_record_identity_invalid'
            }
            $xmlBytes = [Text.Encoding]::UTF8.GetBytes([string]$record.xml)
            if ($xmlBytes.Length -gt 262144 -or (Get-Sha256 $xmlBytes) -cne $record.xml_sha256) {
                throw 'replay_record_hash_mismatch'
            }
            $metadata = Get-ReplayEventMetadata ([string]$record.xml)
            if ($metadata.channel -cne $channel.channel -or $metadata.record_id -ne [long]$record.record_id -or
                $metadata.event_id -ne [uint32]$record.event_id -or $metadata.provider -cne $record.provider) {
                throw 'replay_record_xml_identity_mismatch'
            }
            $previous = [long]$record.record_id
            $lines.Add("$($record.record_id) $($record.xml_sha256)")
            $total++
            if ($total -gt 10000) { throw 'replay_fixture_record_limit' }
        }
        if ((Get-Sha256 ([Text.Encoding]::UTF8.GetBytes(($lines -join [char]10)))) -cne $channel.xml_sha256) {
            throw 'replay_channel_aggregate_mismatch'
        }
        $observation = @($fixture.source_observations | Where-Object channel -CEQ $channel.channel)
        if ($observation.Count -ne 1 -or !$observation[0].approved_subset_matches -or
            $observation[0].duplicate_record_ids -or $observation[0].missing_approved_records -ne 0 -or
            $observation[0].present_approved_count -ne $channel.records.Count -or
            $observation[0].approved_count -ne $channel.records.Count -or
            $observation[0].additional_current_records -lt 0) {
            throw 'replay_source_observation_mismatch'
        }
    }
    return @{ path=$resolved; sha256=$ExpectedSha256.ToLowerInvariant(); bytes=$item.Length
        workload_sha256=$fixture.workload_sha256; channels=$fixture.channels; record_count=$total
        current_source_stable=(@($fixture.source_observations | Where-Object additional_current_records -gt 0).Count -eq 0) }
}

function New-ReplayRecoveryFixture($BaseFixture, [string]$Path) {
    $channels = [Collections.Generic.List[object]]::new()
    foreach ($baseChannel in $BaseFixture.channels) {
        $base = $baseChannel | ConvertTo-Json -Depth 16 | ConvertFrom-Json -AsHashtable -Depth 16
        $initial = [long]$base.record_ids[-1]
        $sentinelId = $initial + 1
        $sourceRecord = $base.records[-1]
        $xml = [string]$sourceRecord.xml
        $xml = [regex]::Replace($xml, '<EventRecordID>\d+</EventRecordID>', "<EventRecordID>$sentinelId</EventRecordID>", 1)
        if ($xml -ceq $sourceRecord.xml) { throw 'recovery_sentinel_record_id_not_replaced' }
        $digest = Get-Sha256 ([Text.Encoding]::UTF8.GetBytes($xml))
        $record = @{ record_id=$sentinelId; event_id=[int]$sourceRecord.event_id
            provider=[string]$sourceRecord.provider; xml=$xml; xml_sha256=$digest }
        $base.record_ids = @(@($base.record_ids | ForEach-Object { [long]$_ }) + $sentinelId)
        $base.records = @(@($base.records) + $record)
        $lines = @($base.records | ForEach-Object { "$($_.record_id) $($_.xml_sha256.ToLowerInvariant())" })
        $base.xml_sha256 = Get-Sha256 ([Text.Encoding]::UTF8.GetBytes(($lines -join [char]10)))
        $base.initial_checkpoint = $initial
        $base.recovery_record_ids = @($sentinelId)
        $channels.Add($base)
    }
    $recovery = @{ schema_version=1; approval_reference='deterministic-offline-recovery-extension'
        source_manifest_sha256=$BaseFixture.source_manifest_sha256
        workload_sha256=(Get-FixtureWorkloadFingerprint $channels.ToArray())
        channels=$channels.ToArray(); live_acceptance=$false; synthetic_recovery=$true }
    $bytes = [Text.Encoding]::UTF8.GetBytes(($recovery | ConvertTo-Json -Depth 24 -Compress))
    if ($bytes.Length -gt 32MB) { throw 'recovery_fixture_size_limit' }
    $stream = [IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
    return @{ path=$Path; sha256=(Get-Sha256 $bytes); fixture=$recovery }
}

function Read-ReplayRecoveryFixture([string]$Path, [string]$ExpectedSha256, $BaseFixture) {
    $resolved = Assert-LocalArtifact $Path $ExpectedSha256
    $item = Get-Item -LiteralPath $resolved
    if ($item.Length -eq 0 -or $item.Length -gt 32MB) { throw 'recovery_fixture_size_limit' }
    $fixture = [IO.File]::ReadAllText($resolved) | ConvertFrom-Json -AsHashtable -Depth 32
    if ($fixture.schema_version -ne 1 -or $fixture.synthetic_recovery -cne $true -or
        $fixture.live_acceptance -cne $false -or $fixture.source_manifest_sha256 -cne $BaseFixture.source_manifest_sha256 -or
        $fixture.channels.Count -ne $BaseFixture.channels.Count -or
        (Get-FixtureWorkloadFingerprint $fixture.channels) -cne $fixture.workload_sha256) {
        throw 'recovery_fixture_contract_invalid'
    }
    for ($i=0; $i -lt $fixture.channels.Count; $i++) {
        $actual = $fixture.channels[$i]
        $base = $BaseFixture.channels[$i]
        $actualEventIds = @($actual.event_ids | ForEach-Object { [int]$_ }) -join ','
        $baseEventIds = @($base.event_ids | ForEach-Object { [int]$_ }) -join ','
        $expectedSentinelId = [long]$base.record_ids[-1] + 1
        $expectedRecordCount = $base.records.Count + 1
        $actualBaseIds = @($actual.record_ids[0..($base.record_ids.Count-1)] | ForEach-Object { [long]$_ }) -join ','
        $expectedBaseIds = @($base.record_ids | ForEach-Object { [long]$_ }) -join ','
        if ($actual.channel -cne $base.channel -or $actualEventIds -cne $baseEventIds -or
            $actual.initial_checkpoint -ne [long]$base.record_ids[-1] -or
            @($actual.recovery_record_ids).Count -ne 1 -or
            [long]$actual.recovery_record_ids[0] -ne $expectedSentinelId -or
            $actual.records.Count -ne $expectedRecordCount -or $actualBaseIds -cne $expectedBaseIds) {
            throw 'recovery_fixture_base_or_identity_mismatch'
        }
        for ($j=0; $j -lt $base.records.Count; $j++) {
            if ($actual.records[$j].xml_sha256 -cne $base.records[$j].xml_sha256 -or
                $actual.records[$j].xml -cne $base.records[$j].xml) { throw 'recovery_fixture_base_record_changed' }
        }
        $sentinel = $actual.records[-1]
        $sentinelBytes = [Text.Encoding]::UTF8.GetBytes([string]$sentinel.xml)
        $metadata = Get-ReplayEventMetadata ([string]$sentinel.xml)
        if ($metadata.channel -cne $actual.channel -or $metadata.record_id -ne [long]$sentinel.record_id -or
            $metadata.event_id -ne [uint32]$sentinel.event_id -or $metadata.provider -cne $sentinel.provider -or
            (Get-Sha256 $sentinelBytes) -cne $sentinel.xml_sha256) { throw 'recovery_sentinel_integrity_mismatch' }
        $lines = @($actual.records | ForEach-Object { "$($_.record_id) $($_.xml_sha256.ToLowerInvariant())" })
        if ((Get-Sha256 ([Text.Encoding]::UTF8.GetBytes(($lines -join [char]10)))) -cne $actual.xml_sha256) {
            throw 'recovery_channel_aggregate_mismatch'
        }
    }
    return @{ path=$resolved; sha256=$ExpectedSha256.ToLowerInvariant(); workload_sha256=$fixture.workload_sha256
        channels=$fixture.channels; synthetic_recovery=$true }
}

function Test-ReplayQueryAudit([string]$Path, $Fixture, [ValidateSet('fresh','recovery')][string]$Phase,
    [string]$ExpectedShimPath, [string]$ExpectedShimSha256) {
    if (!(Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'replay_adapter_not_observed' }
    if ((Get-FileHash -LiteralPath $ExpectedShimPath -Algorithm SHA256).Hash -ine $ExpectedShimSha256) {
        throw 'replay_adapter_hash_changed'
    }
    $file = Get-Item -LiteralPath $Path
    if ($file.Length -eq 0 -or $file.Length -gt 4MB) { throw 'replay_audit_size_invalid' }
    $rows = @(Get-Content -LiteralPath $Path | ForEach-Object { $_ | ConvertFrom-Json -AsHashtable })
    $allowedChannels = @($Fixture.channels | ForEach-Object { [string]$_.channel })
    if (@($rows | Where-Object { $_.channel -cnotin $allowedChannels }).Count) {
        throw 'replay_audit_unexpected_channel'
    }
    foreach ($row in $rows) {
        if ([string]$row.adapter_executable -ine [string]$ExpectedShimPath -or
            !$row.adapter_pid -or $null -eq $row.adapter_cpu_ms -or $row.adapter_cpu_ms -lt 0 -or
            !$row.adapter_peak_bytes -or
            [string]$row.fixture_workload_sha256 -cne [string]$Fixture.workload_sha256) {
            throw 'replay_adapter_identity_or_metrics_invalid'
        }
    }
    $checks = foreach ($channel in $Fixture.channels) {
        $sourceRows = @($rows | Where-Object { $_.channel -ceq $channel.channel })
        if (@($sourceRows | Where-Object fixture_workload_sha256 -CNE $Fixture.workload_sha256).Count) {
            throw 'replay_audit_workload_mismatch'
        }
        if ($Phase -eq 'fresh') {
            $expected = @($channel.record_ids | ForEach-Object { [long]$_ })
            $cursor = 0L
            $delivered = [Collections.Generic.List[long]]::new()
            foreach ($row in $sourceRows) {
                $checkpoint = [long]$row.checkpoint
                $ids = @($row.record_ids | ForEach-Object { [long]$_ })
                if ($row.kind -ceq 'anchor') {
                    if (!$cursor -or $checkpoint -ne $cursor -or $ids.Count -ne 1 -or $ids[0] -ne $cursor) {
                        throw 'replay_fresh_anchor_shape'
                    }
                    continue
                }
                if ($row.kind -cne 'batch' -or $checkpoint -ne $cursor) { throw 'replay_fresh_query_shape' }
                for ($index=0; $index -lt $ids.Count; $index++) {
                    if ($ids[$index] -le $cursor -or $ids[$index] -notin $expected) {
                        throw 'replay_fresh_event_set_mismatch'
                    }
                    if ($index -gt 0 -and $ids[$index] -le $ids[$index - 1]) { throw 'replay_fresh_event_duplicate' }
                }
                if (!$ids.Count -and $cursor -ne $expected[-1]) { throw 'replay_fresh_empty_before_terminal' }
                foreach ($id in $ids) { $delivered.Add($id); $cursor = $id }
            }
            if (($delivered.ToArray() -join ',') -cne ($expected -join ',') -or $cursor -ne $expected[-1]) {
                throw 'replay_fresh_event_set_mismatch'
            }
            @{ channel=$channel.channel; query_count=$sourceRows.Count; records=$delivered.Count; gate='PASS' }
        } else {
            $initial = [long]$channel.initial_checkpoint
            $terminal = [long]$channel.record_ids[-1]
            $expectedRecovery = @($channel.recovery_record_ids | ForEach-Object { [long]$_ })
            if (!$sourceRows.Count -or !$expectedRecovery.Count) { throw 'replay_recovery_query_shape' }
            $cursor = $initial
            $delivered = [Collections.Generic.List[long]]::new()
            foreach ($row in $sourceRows) {
                $checkpoint = [long]$row.checkpoint
                $ids = @($row.record_ids | ForEach-Object { [long]$_ })
                if ($row.kind -ceq 'anchor') {
                    if ($checkpoint -ne $cursor -or $ids.Count -ne 1 -or $ids[0] -ne $cursor) {
                        throw 'replay_recovery_anchor_shape'
                    }
                    continue
                }
                if ($row.kind -cne 'batch' -or $checkpoint -ne $cursor) { throw 'replay_recovery_query_shape' }
                for ($index=0; $index -lt $ids.Count; $index++) {
                    if ($ids[$index] -le $cursor -or $ids[$index] -notin $expectedRecovery -or
                        ($index -gt 0 -and $ids[$index] -le $ids[$index - 1])) { throw 'replay_recovery_event_set_mismatch' }
                }
                if (!$ids.Count -and $cursor -ne $terminal) { throw 'replay_recovery_empty_before_terminal' }
                foreach ($id in $ids) { $delivered.Add($id); $cursor = $id }
            }
            if (($delivered.ToArray() -join ',') -cne ($expectedRecovery -join ',') -or $cursor -ne $terminal) {
                throw 'replay_recovery_event_set_mismatch'
            }
            @{ channel=$channel.channel; anchor_queries=@($sourceRows | Where-Object kind -ceq 'anchor').Count
                empty_queries=@($sourceRows | Where-Object { $_.kind -ceq 'batch' -and !$_.record_ids.Count }).Count
                records=$delivered.Count; gate='PASS' }
        }
    }
    $shimCpu = [double](($rows | Measure-Object -Property adapter_cpu_ms -Sum).Sum)
    $shimPeak = [long](($rows | Measure-Object -Property adapter_peak_bytes -Maximum).Maximum)
    if (!(Test-Path -LiteralPath $ExpectedShimPath -PathType Leaf) -or
        (Get-FileHash -LiteralPath $ExpectedShimPath -Algorithm SHA256).Hash -ine $ExpectedShimSha256) {
        throw 'replay_adapter_hash_changed'
    }
    return @{ verdict='PASS'; phase=$Phase; channels=@($checks); query_count=$rows.Count
        adapter_executable=[IO.Path]::GetFileName($ExpectedShimPath); adapter_sha256=$ExpectedShimSha256.ToLowerInvariant()
        adapter_cpu_ms=$shimCpu; adapter_peak_bytes=$shimPeak; adapter_resource_scope='shim child process only' }
}

#Requires -Version 7.5
. (Join-Path $PSScriptRoot 'Lab-Common.ps1')
. (Join-Path $PSScriptRoot 'Runtime-Diagnostics.ps1')
. (Join-Path $PSScriptRoot 'Event-Fixture-Reference.ps1')
. (Join-Path $PSScriptRoot 'Replay-Fixture.ps1')

$root = Join-Path $env:TEMP ('phase2-replay-test-' + [guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($root) | Out-Null
try {
    $xml100 = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4624</EventID><EventRecordID>100</EventRecordID><Channel>Security</Channel></System></Event>'
    $xml104 = $xml100.Replace('<EventRecordID>100</EventRecordID>','<EventRecordID>104</EventRecordID>')
    $r100 = @{ record_id=100; event_id=4624; provider='Microsoft-Windows-Security-Auditing'; xml=$xml100
        xml_sha256=(Get-Sha256 ([Text.Encoding]::UTF8.GetBytes($xml100))) }
    $r104 = @{ record_id=104; event_id=4624; provider='Microsoft-Windows-Security-Auditing'; xml=$xml104
        xml_sha256=(Get-Sha256 ([Text.Encoding]::UTF8.GetBytes($xml104))) }
    $lines = @("100 $($r100.xml_sha256)","104 $($r104.xml_sha256)")
    $channel = @{ channel='Security'; event_ids=@(4624); record_ids=@(100,104)
        xml_sha256=(Get-Sha256 ([Text.Encoding]::UTF8.GetBytes(($lines -join [char]10))))
        oldest_event_time='2026-12-01T00:00:00.0000000Z'; records=@($r100,$r104) }
    $channelList = @($channel)
    $fixture = @{ schema_version=1; approval_reference='synthetic-replay-test'; source_manifest_sha256='28583eb1c843c6f281230f29c6ecf2a62a021f212ff27c64797f45b1d2c38eca'
        workload_sha256=(Get-FixtureWorkloadFingerprint $channelList); channels=$channelList
        source_observations=@(@{channel='Security';approved_count=2;present_approved_count=2;additional_current_records=4
            missing_approved_records=0;duplicate_record_ids=$false;approved_subset_matches=$true}); live_acceptance=$false }
    $path = Join-Path $root 'fixture.json'
    $json = $fixture | ConvertTo-Json -Depth 12 -Compress
    [IO.File]::WriteAllText($path,$json,[Text.UTF8Encoding]::new($false))
    $hash = (Get-FileHash $path -Algorithm SHA256).Hash.ToLowerInvariant()
    $validated = Read-ReplayFixture $path $hash
    if ($validated.record_count -ne 2 -or $validated.current_source_stable -or
        $validated.workload_sha256 -cne $fixture.workload_sha256) { throw 'replay_fixture_valid_case' }
    try { Read-ReplayFixture $path ('0' * 64); throw 'replay_hash_mismatch_accepted' }
    catch { if ($_.Exception.Message -cne 'artifact_hash_mismatch') { throw } }

    $modified = $fixture | ConvertTo-Json -Depth 12 -Compress
    $modifiedFixture = $modified.Replace('<EventRecordID>100</EventRecordID>','<EventRecordID>101</EventRecordID>')
    [IO.File]::WriteAllText($path,$modifiedFixture,[Text.UTF8Encoding]::new($false))
    $modifiedHash = (Get-FileHash $path -Algorithm SHA256).Hash.ToLowerInvariant()
    try { Read-ReplayFixture $path $modifiedHash; throw 'same_record_id_content_change_accepted' }
    catch { if ($_.Exception.Message -cne 'replay_record_hash_mismatch') { throw } }
    [IO.File]::WriteAllText($path,$json,[Text.UTF8Encoding]::new($false))

    $recoveryPath = Join-Path $root 'recovery-fixture.json'
    $recoveryCreated = New-ReplayRecoveryFixture $fixture $recoveryPath
    $recovery = Read-ReplayRecoveryFixture $recoveryPath $recoveryCreated.sha256 $fixture
    if (!$recovery.synthetic_recovery -or $recovery.channels[0].initial_checkpoint -ne 104 -or
        $recovery.channels[0].recovery_record_ids -join ',' -cne '105' -or
        $recovery.channels[0].records.Count -ne 3) { throw 'replay_recovery_fixture_valid_case' }
    $recoveryText = [IO.File]::ReadAllText($recoveryPath)
    $tamperedRecovery = $recoveryText.Replace('<EventRecordID>105</EventRecordID>','<EventRecordID>106</EventRecordID>')
    [IO.File]::WriteAllText($recoveryPath,$tamperedRecovery,[Text.UTF8Encoding]::new($false))
    try { Read-ReplayRecoveryFixture $recoveryPath $recoveryCreated.sha256 $fixture; throw 'replay_recovery_tamper_accepted' }
    catch { if ($_.Exception.Message -cne 'artifact_hash_mismatch') { throw } }
    [IO.File]::WriteAllText($recoveryPath,$recoveryText,[Text.UTF8Encoding]::new($false))

    $freshAudit = Join-Path $root 'fresh.jsonl'
    $shimPath = Join-Path $root 'wevtutil.exe'
    [IO.File]::WriteAllText($shimPath,'synthetic-shim')
    $shimHash = (Get-FileHash $shimPath -Algorithm SHA256).Hash
    $auditRow = @{kind='batch';channel='Security';checkpoint=0;record_ids=@(100,104)
        fixture_workload_sha256=$fixture.workload_sha256;adapter_executable=$shimPath;adapter_pid=15
        adapter_cpu_ms=0.1;adapter_peak_bytes=1024}
    [IO.File]::WriteAllLines($freshAudit,@(($auditRow | ConvertTo-Json -Compress)))
    if ((Test-ReplayQueryAudit $freshAudit $fixture fresh $shimPath $shimHash).verdict -cne 'PASS') { throw 'replay_fresh_audit' }
    $auditRow.record_ids=@(100,104,104)
    [IO.File]::WriteAllLines($freshAudit,@(($auditRow | ConvertTo-Json -Compress)))
    try { Test-ReplayQueryAudit $freshAudit $fixture fresh $shimPath $shimHash; throw 'replay_duplicate_audit_accepted' }
    catch { if ($_.Exception.Message -cne 'replay_fresh_event_duplicate') { throw } }
    $auditRow.record_ids=@(100,104)
    $auditRow.adapter_executable='C:\Windows\System32\wevtutil.exe'
    [IO.File]::WriteAllLines($freshAudit,@(($auditRow | ConvertTo-Json -Compress)))
    try { Test-ReplayQueryAudit $freshAudit $fixture fresh $shimPath $shimHash; throw 'native_wevtutil_audit_accepted' }
    catch { if ($_.Exception.Message -cne 'replay_adapter_identity_or_metrics_invalid') { throw } }
    $auditRow.adapter_executable=$shimPath
    $auditRow.fixture_workload_sha256=('c' * 64)
    [IO.File]::WriteAllLines($freshAudit,@(($auditRow | ConvertTo-Json -Compress)))
    try { Test-ReplayQueryAudit $freshAudit $fixture fresh $shimPath $shimHash; throw 'replay_workload_mismatch_accepted' }
    catch { if ($_.Exception.Message -cne 'replay_adapter_identity_or_metrics_invalid') { throw } }
    $auditRow.fixture_workload_sha256=$fixture.workload_sha256
    $auditRow.adapter_executable=$shimPath
    $secondAuditRow = $auditRow.Clone()
    $secondAuditRow.checkpoint=104
    $secondAuditRow.record_ids=@(104)
    [IO.File]::WriteAllLines($freshAudit,@(($auditRow | ConvertTo-Json -Compress),($secondAuditRow | ConvertTo-Json -Compress)))
    try { Test-ReplayQueryAudit $freshAudit $fixture fresh $shimPath $shimHash; throw 'replay_extra_query_record_accepted' }
    catch { if ($_.Exception.Message -cne 'replay_fresh_event_set_mismatch') { throw } }

    $recoveryAudit = Join-Path $root 'recovery.jsonl'
    [IO.File]::WriteAllLines($recoveryAudit,@(
        (@{kind='anchor';channel='Security';checkpoint=104;record_ids=@(104);fixture_workload_sha256=$recovery.workload_sha256
            adapter_executable=$shimPath;adapter_pid=15;adapter_cpu_ms=0.1;adapter_peak_bytes=1024} | ConvertTo-Json -Compress),
        (@{kind='anchor';channel='Security';checkpoint=104;record_ids=@(104);fixture_workload_sha256=$recovery.workload_sha256
            adapter_executable=$shimPath;adapter_pid=15;adapter_cpu_ms=0.1;adapter_peak_bytes=1024} | ConvertTo-Json -Compress),
        (@{kind='batch';channel='Security';checkpoint=104;record_ids=@(105);fixture_workload_sha256=$recovery.workload_sha256
            adapter_executable=$shimPath;adapter_pid=15;adapter_cpu_ms=0.1;adapter_peak_bytes=1024} | ConvertTo-Json -Compress),
        (@{kind='anchor';channel='Security';checkpoint=105;record_ids=@(105);fixture_workload_sha256=$recovery.workload_sha256
            adapter_executable=$shimPath;adapter_pid=16;adapter_cpu_ms=0.1;adapter_peak_bytes=1024} | ConvertTo-Json -Compress),
        (@{kind='batch';channel='Security';checkpoint=105;record_ids=@();fixture_workload_sha256=$recovery.workload_sha256
            adapter_executable=$shimPath;adapter_pid=16;adapter_cpu_ms=0.1;adapter_peak_bytes=1024} | ConvertTo-Json -Compress)))
    if ((Test-ReplayQueryAudit $recoveryAudit $recovery recovery $shimPath $shimHash).verdict -cne 'PASS') { throw 'replay_recovery_audit' }
    try {
        $guard = [IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try {
            try { $writer = [IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::None); $writer.Dispose(); throw 'fixture_write_lock_failed' }
            catch [IO.IOException] {}
        } finally { $guard.Dispose() }
    } catch { throw }
    Write-Output '13 replay fixture and query-audit assertions passed (synthetic inputs only)'
} finally {
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}

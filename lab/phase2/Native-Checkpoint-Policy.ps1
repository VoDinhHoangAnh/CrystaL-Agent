function Get-NativeCheckpoint($State, [string]$Channel) {
    if ($null -eq $State -or $null -eq $State.checkpoints -or !$State.checkpoints.Contains($Channel)) { return [long]0 }
    $entry = $State.checkpoints[$Channel]
    if ($null -eq $entry) { return [long]0 }
    $value = $entry.record_id
    if ($null -eq $value) { return [long]0 }
    if ($value -isnot [long] -and $value -isnot [int]) { throw 'native_checkpoint_invalid' }
    if ($value -lt 0) { throw 'native_checkpoint_invalid' }
    return [long]$value
}

function Assert-NativeSourceEnabled($Identity) {
    if ($Identity.enabled -isnot [bool] -or !$Identity.enabled) { throw 'native_source_disabled' }
}

function Assert-NativeCommandResolution([string]$Name, [string]$ExpectedPath) {
    $command = Get-Command -Name $Name -CommandType Application -ErrorAction Stop
    $actual = [IO.Path]::GetFullPath($command.Source)
    $expected = [IO.Path]::GetFullPath($ExpectedPath)
    if ($actual -ine $expected) { throw 'native_executable_path_mismatch' }
    return $actual
}

function Resolve-NativeLogFilePath([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { throw 'native_source_path_unavailable' }
    $expanded = [Environment]::ExpandEnvironmentVariables($Path)
    if ($expanded -match '%[^%]+%') { throw 'native_source_path_unexpanded' }
    if (![IO.Path]::IsPathRooted($expanded)) { throw 'native_source_path_invalid' }
    $resolved = [IO.Path]::GetFullPath($expanded)
    if (!(Test-Path -LiteralPath $resolved -PathType Leaf)) { throw 'native_source_path_unavailable' }
    return $resolved
}

function Get-NativeStateManifest([string]$Directory) {
    $root = [IO.Path]::GetFullPath($Directory)
    if (!(Test-Path -LiteralPath (Join-Path $root 'pbra.json') -PathType Leaf)) { throw 'approved_state_missing' }
    $items = @(Get-ChildItem -LiteralPath $root -Force -Recurse -ErrorAction Stop)
    if ($items.Count -gt 10000) { throw 'native_state_resource_limit' }
    if (@($items | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count) { throw 'approved_state_reparse_point' }
    $files = @($items | Where-Object { !$_.PSIsContainer })
    $bytes = [long](($files | Measure-Object Length -Sum).Sum)
    if ($bytes -gt 536870912) { throw 'native_state_resource_limit' }
    $rows = foreach ($file in $files) {
        $relative = [IO.Path]::GetRelativePath($root, $file.FullName).Replace('\','/')
        $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        "$relative|$($file.Length)|$hash"
    }
    $ordered = @($rows | Sort-Object)
    return @{path=$root;file_count=$files.Count;bytes=$bytes
        sha256=(Get-Sha256 ([Text.Encoding]::UTF8.GetBytes(($ordered -join "`n"))))}
}

function Assert-NativeStateManifestContinuity($Before, $After) {
    if ($Before.path -cne $After.path -or $Before.file_count -ne $After.file_count -or
        $Before.bytes -ne $After.bytes -or $Before.sha256 -cne $After.sha256) {
        throw 'native_historical_c3_changed'
    }
    return $true
}

function Assert-NativeHistoricalC3Summary($Summary, [string]$ApprovedFixtureSha256) {
    if ($Summary.verdict -cnotin @('PASS','FAIL') -or !$Summary.ContainsKey('fixture_sha256') -or
        [string]$Summary.fixture_sha256 -cne $ApprovedFixtureSha256) { throw 'native_seed_summary_invalid' }
    if ($Summary.ContainsKey('benchmark_scope') -and $Summary.benchmark_scope -cne 'live_windows_event_log') {
        throw 'native_seed_replay_evidence_rejected'
    }
    if ($Summary.ContainsKey('live_acceptance')) {
        if ($Summary.live_acceptance -isnot [bool] -or !$Summary.live_acceptance) {
            throw 'native_seed_replay_evidence_rejected'
        }
    }
    foreach ($key in @('base_performance_fixture_sha256','recovery_fixture_sha256','base_workload_sha256',
            'recovery_workload_sha256','replay_query_audits')) {
        if ($Summary.ContainsKey($key) -and $null -ne $Summary[$key]) { throw 'native_seed_replay_evidence_rejected' }
    }
    if ($Summary.ContainsKey('recovery_synthetic_record_count') -and
        [long]$Summary.recovery_synthetic_record_count -ne 0) { throw 'native_seed_replay_evidence_rejected' }
    return @{legacy_scope_fields_missing=(!$Summary.ContainsKey('benchmark_scope') -or !$Summary.ContainsKey('live_acceptance'))
        fixture_sha256=[string]$Summary.fixture_sha256;summary_verdict=[string]$Summary.verdict;live_evidence_accepted=$true}
}

function Assert-NativeHistoricalC3SummarySample($Summary) {
    if ($null -eq $Summary.runs) { throw 'native_seed_checkpoint_evidence_missing' }
    $samples = @($Summary.runs | Where-Object { $_.variant -ceq 'C' -and [int]$_.repeat -eq 3 })
    if ($samples.Count -ne 1) { throw 'native_seed_checkpoint_evidence_invalid' }
    if ($samples[0].verdict -cne 'PASS') { throw 'native_seed_result_invalid' }
    $gates = Assert-NativeHistoricalC3Gates $samples[0].gates
    return @{sample_count=1;variant='C';repeat=3;verdict='PASS';gates=$gates}
}

function Assert-NativeHistoricalC3Gates($Gates) {
    if ($null -eq $Gates -or $Gates -isnot [System.Collections.IDictionary]) { throw 'native_seed_gate_invalid' }
    foreach ($gate in @('event_loss','checkpoint','archive','recovery')) {
        if (!$Gates.Contains($gate) -or $Gates[$gate] -cne 'PASS') { throw 'native_seed_gate_invalid' }
    }
    return @{event_loss='PASS';checkpoint='PASS';archive='PASS';recovery='PASS'}
}

function Assert-NativeHistoricalC3Result($Result, $State, [string[]]$Channels) {
    if ($Result.variant -cne 'C' -or [int]$Result.repeat -ne 3 -or $Result.verdict -cne 'PASS') {
        throw 'native_seed_result_invalid'
    }
    $resultGates = Assert-NativeHistoricalC3Gates $Result.gates
    foreach ($key in @('base_workload_sha256','recovery_workload_sha256','recovery_fixture_sha256','replay_query_audits')) {
        if ($Result.ContainsKey($key) -and $null -ne $Result[$key]) { throw 'native_seed_replay_evidence_rejected' }
    }
    if ($Result.ContainsKey('recovery_synthetic_record_count') -and
        [long]$Result.recovery_synthetic_record_count -ne 0) { throw 'native_seed_replay_evidence_rejected' }
    $rows = @($Result.after_recovery.channels)
    if ($rows.Count -ne $Channels.Count) { throw 'native_seed_checkpoint_evidence_missing' }
    foreach ($channel in $Channels) {
        $row = @($rows | Where-Object channel -CEQ $channel)
        if ($row.Count -ne 1 -or $row[0].checkpoint_gate -cne 'PASS' -or $row[0].event_gate -cne 'PASS' -or
            [long]$row[0].checkpoint -ne [long]$State.checkpoints[$channel].record_id -or
            [long]$row[0].expected -ne [long]$row[0].raw_count -or
            [long]$row[0].expected -ne [long]$row[0].normalized_count -or
            [long]$row[0].expected -ne [long]$row[0].archived_count) {
            throw 'native_seed_checkpoint_evidence_invalid'
        }
    }
    return @{event_loss_gate='PASS';checkpoint_gate='PASS';archive_gate='PASS';recovery_gate='PASS';result_gates=$resultGates
        channels_verified=$Channels.Count;sample_variant='C';sample_repeat=3}
}

function Assert-NativeFreshStateDirectory([string]$StateDirectory, [string]$RunRoot) {
    $root = [IO.Path]::GetFullPath($RunRoot).TrimEnd('\')
    $state = [IO.Path]::GetFullPath($StateDirectory).TrimEnd('\')
    $expected = [IO.Path]::GetFullPath((Join-Path $root 'runtime-state\agent')).TrimEnd('\')
    if ($state -ine $expected -or !$state.StartsWith($root + '\',[StringComparison]::OrdinalIgnoreCase)) {
        throw 'native_state_path_invalid'
    }
    if (Test-Path -LiteralPath $state) { throw 'native_state_path_not_fresh' }
    return $state
}

function Get-NativeOwnershipManifest([string]$StateDirectory) {
    if (!(Test-Path -LiteralPath $StateDirectory -PathType Container)) { throw 'native_state_path_unavailable' }
    $files = @(Get-ChildItem -LiteralPath $StateDirectory -Filter '*.scope' -File -Recurse -Force -ErrorAction Stop)
    if ($files.Count -gt 32) { throw 'native_archive_resource_limit' }
    $root = [IO.Path]::GetFullPath($StateDirectory).TrimEnd('\') + '\'
    $rows = foreach ($file in $files) {
        if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $file.Length -gt 128) {
            throw 'native_archive_ownership_invalid'
        }
        $relative = $file.FullName.Substring($root.Length).Replace('\','/')
        @{path=$relative;length=[long]$file.Length;sha256=(Get-Sha256 ([IO.File]::ReadAllBytes($file.FullName)))}
    }
    $ordered = @($rows | Sort-Object path)
    return @{count=$ordered.Count;sha256=(Get-Sha256 ([Text.Encoding]::UTF8.GetBytes(($ordered | ForEach-Object { "$($_.path)|$($_.length)|$($_.sha256)" }) -join "`n")));files=$ordered}
}

function Assert-NativeOwnershipContinuity($Before, $After) {
    $afterByPath = @{}
    foreach ($row in $After.files) { $afterByPath[[string]$row.path] = $row }
    foreach ($row in $Before.files) {
        $current = $afterByPath[[string]$row.path]
        if ($null -eq $current -or $current.length -ne $row.length -or $current.sha256 -cne $row.sha256) {
            throw 'native_archive_ownership_changed'
        }
    }
    return @{prior_scope_count=$Before.count;current_scope_count=$After.count;prior_scopes_unchanged=$true}
}

function Assert-NativeRestartContinuity($Before, $After, [string[]]$Channels) {
    foreach ($channel in $Channels) {
        $beforeCheckpoint = Get-NativeCheckpoint $Before $channel
        $afterCheckpoint = Get-NativeCheckpoint $After $channel
        if ($afterCheckpoint -lt $beforeCheckpoint) { throw 'native_restart_checkpoint_regression' }
        $cursor = @($After.source_cursors[$channel])
        if ($afterCheckpoint -gt 0 -and ($cursor.Count -ne 2 -or !$cursor[0] -or !$cursor[1])) {
            throw 'native_restart_cursor_invalid'
        }
    }
    return $true
}

function Get-NativeTargetCheckpoint([long]$InitialCheckpoint, $Records) {
    if ($InitialCheckpoint -lt 0) { throw 'native_checkpoint_invalid' }
    $ids = @($Records | ForEach-Object {
        if ($null -eq $_.record_id -or [long]$_.record_id -le $InitialCheckpoint) {
            throw 'native_target_record_invalid'
        }
        [long]$_.record_id
    })
    if (!$ids.Count) { return $InitialCheckpoint }
    return [long](($ids | Measure-Object -Maximum).Maximum)
}

function Get-NativeRequiredRetentionDays($Records, [int]$AuthorizedRetentionMaximum = 433) {
    if ($AuthorizedRetentionMaximum -lt 30 -or $AuthorizedRetentionMaximum -gt 433) {
        throw 'native_retention_authorization_invalid'
    }
    $minimumAgeDays = 0.0
    $now = [DateTimeOffset]::UtcNow
    foreach ($record in @($Records)) {
        try { $eventTime = [DateTimeOffset]::Parse([string]$record.event_time) }
        catch { throw 'native_event_time_invalid' }
        $ageDays = ($now - $eventTime).TotalDays
        if ($ageDays -lt -0.0034722222) { throw 'native_event_time_in_future' }
        $minimumAgeDays = [Math]::Max($minimumAgeDays, [Math]::Max(0.0, $ageDays))
    }
    $required = [Math]::Max(30, [int][Math]::Ceiling($minimumAgeDays))
    if ($required -gt $AuthorizedRetentionMaximum) { throw 'native_retention_authorization_exceeded' }
    return $required
}

function Get-NativeWorkloadAssessment($Selectors, [int]$AuthorizedRetentionMaximum = 433) {
    if ($AuthorizedRetentionMaximum -lt 30 -or $AuthorizedRetentionMaximum -gt 433) {
        throw 'native_retention_authorization_invalid'
    }
    $rows = [Collections.Generic.List[object]]::new()
    $minimumAgeDays = 0.0
    $now = [DateTimeOffset]::UtcNow
    foreach ($channel in @($Selectors.Keys | Sort-Object)) {
        $identity = Get-NativeSourceIdentity $channel
        Assert-NativeSourceEnabled $identity
        $queryAfter = [Math]::Max(0L, [long]$identity.oldest_record - 1L)
        $records = @(Get-NativeRecords $channel $Selectors[$channel] $queryAfter ([long]$identity.high_water))
        foreach ($record in $records) {
            if ($rows.Count -ge 10000) { throw 'native_interval_resource_limit' }
            try { $eventTime = [DateTimeOffset]::Parse([string]$record.event_time) }
            catch { throw 'native_event_time_invalid' }
            $ageDays = ($now - $eventTime).TotalDays
            if ($ageDays -lt -0.0034722222) { throw 'native_event_time_in_future' }
            $minimumAgeDays = [Math]::Max($minimumAgeDays, [Math]::Max(0.0, $ageDays))
            $rows.Add(@{channel=$channel;record_id=[long]$record.record_id;event_id=[int]$record.event_id
                provider=[string]$record.provider;event_time=[string]$record.event_time
                content_sha256=[string]$record.content_sha256})
        }
    }
    if ($rows.Count -gt 10000) { throw 'native_interval_resource_limit' }
    $required = Get-NativeRequiredRetentionDays $rows.ToArray() $AuthorizedRetentionMaximum
    $canonical = @($rows | Sort-Object channel,record_id | ForEach-Object {
        "$($_.channel)|$($_.record_id)|$($_.event_id)|$($_.provider)|$($_.content_sha256)"
    }) -join "`n"
    return @{required_normalized_retention_days=$required;authorized_maximum_days=$AuthorizedRetentionMaximum
        matching_record_count=$rows.Count;oldest_matching_age_days=[Math]::Round($minimumAgeDays,3)
        workload_sha256=(Get-Sha256 ([Text.Encoding]::UTF8.GetBytes($canonical)));records=$rows.ToArray()}
}

function Assert-NativeInitialExpected($InitialExpected, $Observed, [long]$InitialHighWater) {
    $initial = @($InitialExpected)
    $current = @($Observed | Where-Object { [long]$_.record_id -le $InitialHighWater })
    $initialIds = @($initial | ForEach-Object { [long]$_.record_id })
    if (@($initialIds | Sort-Object -Unique).Count -ne $initialIds.Count) { throw 'native_initial_record_duplicate' }
    $currentIds = @($current | ForEach-Object { [long]$_.record_id })
    if (@($currentIds | Sort-Object -Unique).Count -ne $currentIds.Count) { throw 'native_initial_record_duplicate' }
    if (($initialIds | Sort-Object) -join ',' -cne (($currentIds | Sort-Object) -join ',')) { throw 'native_initial_record_missing' }
    $initialById = @{}
    foreach ($record in $initial) { $initialById[[string]$record.record_id] = $record }
    foreach ($record in $current) {
        $original = $initialById[[string]$record.record_id]
        if ($null -eq $original -or [int]$original.event_id -ne [int]$record.event_id -or
            [string]$original.provider -cne [string]$record.provider -or
            [string]$original.content_sha256 -cne [string]$record.content_sha256) {
            throw 'native_initial_record_modified'
        }
    }
    return @{initial_count=$initial.Count;matched_count=$current.Count;verified=$true}
}

function Assert-NativeCheckpointWindow([long]$InitialCheckpoint, [long]$InitialHighWater, [long]$TargetCheckpoint,
    [long]$FinalCheckpoint, [long]$FinalHighWater, [long]$OldestRecord) {
    if ($InitialCheckpoint -lt 0 -or $InitialHighWater -lt $InitialCheckpoint -or
        $TargetCheckpoint -lt $InitialCheckpoint -or $TargetCheckpoint -gt $InitialHighWater -or
        $FinalCheckpoint -lt $TargetCheckpoint -or $FinalCheckpoint -gt $FinalHighWater -or
        $OldestRecord -gt ($InitialCheckpoint + 1)) { throw 'native_checkpoint_window_invalid' }
    return [long]($FinalCheckpoint - $TargetCheckpoint)
}

function Assert-NativeFreshCheckpointWindow([long]$InitialCheckpoint, [long]$InitialHighWater, [long]$TargetCheckpoint,
    [long]$FinalCheckpoint, [long]$FinalHighWater, [long]$OldestRecord) {
    if ($InitialCheckpoint -ne 0 -or $InitialHighWater -lt $OldestRecord -or
        $TargetCheckpoint -lt $InitialCheckpoint -or $TargetCheckpoint -gt $InitialHighWater -or
        $FinalCheckpoint -lt $TargetCheckpoint -or $FinalCheckpoint -gt $FinalHighWater -or
        $OldestRecord -lt 1) { throw 'native_checkpoint_window_invalid' }
    return [long]($FinalCheckpoint - $TargetCheckpoint)
}

function Test-NativeReceiptSummary($Receipt) {
    if (!$Receipt.receiptIndexVerified -or !$Receipt.allRecordsAgentCommitted -or
        $Receipt.pendingPayloadConflict -or [long]$Receipt.conflictingIdentities -ne 0 -or
        [long]$Receipt.receiptCount -lt 1) { return $false }
    return @($Receipt.categories | Where-Object {
        [long]$_.pending -ne 0 -or [long]$_.unverified -ne 0 -or
        [long]$_.conflictingRecords -ne 0 -or [long]$_.identicalDuplicates -ne 0
    }).Count -eq 0
}

function Assert-NativeOutputAcl([string]$Directory) {
    $acl = Get-Acl -LiteralPath $Directory -ErrorAction Stop
    $broadSids = @('S-1-1-0','S-1-5-11','S-1-5-32-545')
    $readWrite = [Security.AccessControl.FileSystemRights]::ReadData -bor
        [Security.AccessControl.FileSystemRights]::WriteData -bor
        [Security.AccessControl.FileSystemRights]::AppendData -bor
        [Security.AccessControl.FileSystemRights]::Modify -bor
        [Security.AccessControl.FileSystemRights]::FullControl
    $rules = $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
    foreach ($rule in $rules) {
        if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
            $rule.IdentityReference.Value -cin $broadSids -and (($rule.FileSystemRights -band $readWrite) -ne 0)) {
            throw 'native_output_acl_not_private'
        }
    }
    return $true
}

function Invoke-NativeEventQuery([string]$Channel, [string]$XPath, [int]$MaxEvents, [int]$TimeoutSeconds = 20) {
    $job = Start-Job -ArgumentList $Channel,$XPath,$MaxEvents -ScriptBlock {
        param($JobChannel,$JobXPath,$JobMaxEvents)
        try {
            $rows = @(Get-WinEvent -LogName $JobChannel -FilterXPath $JobXPath -Oldest -MaxEvents $JobMaxEvents -ErrorAction Stop | ForEach-Object {
                $xml = $_.ToXml()
                @{record_id=[long]$_.RecordId;event_id=[int]$_.Id;channel=[string]$_.LogName
                    provider=[string]$_.ProviderName;time_created=$_.TimeCreated.ToUniversalTime().ToString('o');xml=$xml}
            })
            return @{status='ok';records=$rows}
        } catch {
            if ($_.FullyQualifiedErrorId -match '^NoMatchingEventsFound,') { return @{status='ok';records=@()} }
            if ($_.FullyQualifiedErrorId -match 'Unauthorized|AccessDenied|NoAccess') { return @{status='access_denied';records=@()} }
            return @{status='failed';records=@()}
        }
    }
    try {
        if (!(Wait-Job -Job $job -Timeout $TimeoutSeconds)) { throw 'native_query_timeout' }
        $result = Receive-Job -Job $job -ErrorAction Stop
        if ($job.State -ne 'Completed' -or !$result -or $result.status -cne 'ok') {
            if ($result.status -ceq 'access_denied') { throw 'native_query_access_denied' }
            throw 'native_query_failed'
        }
        return @($result.records)
    } finally {
        if ($job.State -eq 'Running') { Stop-Job -Job $job -ErrorAction SilentlyContinue }
        Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
    }
}

function Get-NativeQueryField([System.Collections.IDictionary]$Record, [string]$Name, [Type[]]$ExpectedTypes) {
    if (!$Record.Contains($Name)) { throw 'native_query_record_missing_key' }
    $value = $Record[$Name]
    if ($null -eq $value -or $ExpectedTypes -notcontains $value.GetType()) { throw 'native_query_record_type_invalid' }
    return $value
}

function Invoke-NativeSourceMetadata([string]$Channel, [int]$TimeoutSeconds = 15) {
    $job = Start-Job -ArgumentList $Channel -ScriptBlock {
        param($JobChannel)
        try {
            $log = Get-WinEvent -ListLog $JobChannel -ErrorAction Stop
            $oldest = @(Get-WinEvent -LogName $JobChannel -Oldest -MaxEvents 1 -ErrorAction Stop)
            $latest = @(Get-WinEvent -LogName $JobChannel -MaxEvents 1 -ErrorAction Stop)
            if ($latest.Count -ne 1 -or $oldest.Count -ne 1) { return @{status='unavailable'} }
            return @{status='ok';high_water=[long]$latest[0].RecordId;oldest_record=[long]$oldest[0].RecordId
                record_count=[long]$log.RecordCount;log_file_path=[string]$log.LogFilePath;enabled=[bool]$log.IsEnabled}
        } catch {
            if ($_.FullyQualifiedErrorId -match 'Unauthorized|AccessDenied|NoAccess') { return @{status='access_denied'} }
            return @{status='failed'}
        }
    }
    try {
        if (!(Wait-Job -Job $job -Timeout $TimeoutSeconds)) { throw 'native_source_query_timeout' }
        $result = Receive-Job -Job $job -ErrorAction Stop
        if ($job.State -ne 'Completed' -or !$result -or $result.status -cne 'ok') {
            if ($result.status -ceq 'access_denied') { throw 'native_source_access_denied' }
            throw 'native_source_high_water_unavailable'
        }
        return $result
    } finally {
        if ($job.State -eq 'Running') { Stop-Job -Job $job -ErrorAction SilentlyContinue }
        Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
    }
}

function Invoke-NativeBoundedProcess([string]$Executable, [string[]]$Arguments, [int]$TimeoutSeconds, [string]$TimeoutCode) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $Executable
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($argument in $Arguments) { $null = $start.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $start
    try {
        if (!$process.Start()) { throw 'native_child_start_failed' }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit($TimeoutSeconds * 1000)) {
            try { $process.Kill($true) } catch { }
            throw $TimeoutCode
        }
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        if ($stdout.Length -gt 4194304 -or $stderr.Length -gt 1048576) { throw 'native_child_output_limit' }
        return @{exit_code=$process.ExitCode;stdout=$stdout;stderr=$stderr}
    } finally { $process.Dispose() }
}

function Get-NativeCanonicalHash([string]$Xml) {
    if ([string]::IsNullOrWhiteSpace($Xml) -or $Xml.Length -gt 1048576) { throw 'native_xml_invalid' }
    $document = [Xml.XmlDocument]::new()
    $document.PreserveWhitespace = $false
    try { $document.LoadXml($Xml) } catch { throw 'native_xml_invalid' }
    return Get-Sha256 ([Text.Encoding]::UTF8.GetBytes($document.OuterXml))
}

function Get-NativeSourceIdentity([string]$Channel) {
    $nativeMetadata = Invoke-NativeSourceMetadata $Channel
    $highWater = [long]$nativeMetadata.high_water
    $oldest = [long]$nativeMetadata.oldest_record
    $recordCount = [long]$nativeMetadata.record_count
    if ($oldest -lt 1 -or $recordCount -lt 1 -or $highWater -lt $oldest) { throw 'native_source_metadata_invalid' }
    if ($recordCount -gt ($highWater - $oldest + 1)) { throw 'native_source_metadata_invalid' }
    $path = Resolve-NativeLogFilePath ([string]$nativeMetadata.log_file_path)
    $file = Get-Item -LiteralPath $path
    $material = @($Channel,$path,$file.CreationTimeUtc.ToString('o')) -join "`n"
    $generationHash = Get-Sha256 ([Text.Encoding]::UTF8.GetBytes($material))
    return @{channel=$Channel;generation=$generationHash;generation_sha256=$generationHash
        oldest_record=$oldest;record_count=$recordCount;high_water=$highWater;enabled=[bool]$nativeMetadata.enabled
        log_file_path_sha256=(Get-Sha256 ([Text.Encoding]::UTF8.GetBytes($path)))}
}

function Get-NativeRecords([string]$Channel, [int[]]$EventIds, [long]$After, [long]$Through) {
    if ($After -lt 0 -or $Through -lt $After) { throw 'native_interval_invalid' }
    if ($Through -eq $After) { return @() }
    $terms = foreach ($id in $EventIds) {
        $provider = Get-BenchmarkProvider $Channel $id
        if (!$provider) { throw 'native_selector_unsupported' }
        "(EventID=$id and Provider[@Name='$provider'])"
    }
    $xpath = "*[System[(EventRecordID > $After) and (EventRecordID <= $Through) and ($($terms -join ' or '))]]"
    $events = @(Invoke-NativeEventQuery $Channel $xpath 10001 20)
    if ($events.Count -gt 10000) { throw 'native_interval_resource_limit' }
    $xmlBytes = 0L
    $records = foreach ($event in $events) {
        if ($event -isnot [System.Collections.IDictionary]) { throw 'native_query_record_type_invalid' }
        $requiredKeys = @('record_id','event_id','channel','provider','time_created','xml')
        foreach ($key in $requiredKeys) { if (!$event.Contains($key)) { throw 'native_query_record_missing_key' } }
        if ($event.Count -ne $requiredKeys.Count) { throw 'native_query_record_keys_invalid' }
        $recordIdValue = Get-NativeQueryField $event 'record_id' @([int],[long])
        $eventIdValue = Get-NativeQueryField $event 'event_id' @([int],[long])
        $channelValue = Get-NativeQueryField $event 'channel' ([string])
        $providerValue = Get-NativeQueryField $event 'provider' ([string])
        $timeValue = Get-NativeQueryField $event 'time_created' ([string])
        $xmlValue = Get-NativeQueryField $event 'xml' ([string])
        $recordId = [long]$recordIdValue
        $eventId = [int]$eventIdValue
        $eventChannel = [string]$channelValue
        if ($recordId -le $After -or $recordId -gt $Through -or
            $eventChannel -cne $Channel -or $eventId -notin $EventIds) { throw 'native_query_identity_invalid' }
        $provider = [string]$providerValue
        if ($provider -cne (Get-BenchmarkProvider $Channel $eventId)) { throw 'native_provider_mismatch' }
        $xml = [string]$xmlValue
        try { $eventTime = ([DateTimeOffset]::Parse($timeValue,[Globalization.CultureInfo]::InvariantCulture)).ToUniversalTime().ToString('o') }
        catch { throw 'native_query_record_type_invalid' }
        $xmlBytes += [Text.Encoding]::UTF8.GetByteCount($xml)
        if ($xmlBytes -gt 67108864) { throw 'native_interval_resource_limit' }
        $canonical = Get-NativeCanonicalHash $xml
        $metadata = Get-NativeEventMetadata $xml
        if ($metadata.channel -cne $Channel -or $metadata.record_id -ne $recordId -or
            $metadata.event_id -ne $eventId -or $metadata.provider -cne $provider -or
            [DateTimeOffset]::Parse($metadata.time_created).ToUniversalTime() -ne [DateTimeOffset]::Parse($eventTime)) {
            throw 'native_event_identity_mismatch'
        }
        @{record_id=$recordId;event_id=$eventId;provider=$provider
            event_time=$eventTime;content_sha256=$canonical;xml=$xml}
    }
    $ids = @($records | ForEach-Object record_id)
    if (@($ids | Sort-Object -Unique).Count -ne $ids.Count) { throw 'native_duplicate_record_id' }
    return @($records | Sort-Object record_id)
}

function Get-NativeEventMetadata([string]$Xml) {
    $document = [Xml.XmlDocument]::new(); $document.PreserveWhitespace = $false
    try { $document.LoadXml($Xml) } catch { throw 'native_xml_invalid' }
    $system = $document.SelectSingleNode("/*[local-name()='Event']/*[local-name()='System']")
    if (!$system) { throw 'native_event_identity_missing' }
    $providerNode = $system.SelectSingleNode("./*[local-name()='Provider']")
    $idNode = $system.SelectSingleNode("./*[local-name()='EventID']")
    $recordNode = $system.SelectSingleNode("./*[local-name()='EventRecordID']")
    $channelNode = $system.SelectSingleNode("./*[local-name()='Channel']")
    $timeNode = $system.SelectSingleNode("./*[local-name()='TimeCreated']")
    if (!$providerNode -or !$idNode -or !$recordNode -or !$channelNode -or !$timeNode -or !$timeNode.GetAttribute('SystemTime')) {
        throw 'native_event_identity_missing'
    }
    try { $eventId = [int]$idNode.InnerText; $recordId = [long]$recordNode.InnerText }
    catch { throw 'native_event_identity_invalid' }
    try { $eventTime = ([DateTimeOffset]::Parse($timeNode.GetAttribute('SystemTime'),[Globalization.CultureInfo]::InvariantCulture)).ToUniversalTime().ToString('o') }
    catch { throw 'native_event_identity_invalid' }
    return @{channel=[string]$channelNode.InnerText;provider=[string]$providerNode.GetAttribute('Name')
        event_id=$eventId;record_id=$recordId;time_created=$eventTime}
}

function Get-NativeStoreIdentity($Record) {
    $key = [string]$Record.envelope.source_event_key
    if ($key -notmatch '\|([0-9]+)$') { throw 'native_store_key_invalid' }
    $rid = [long]$Matches[1]
    $metadata = Get-NativeEventMetadata ([string]$Record.envelope.xml)
    if ($metadata.channel -cne [string]$Record.envelope.source) { throw 'native_event_identity_mismatch' }
    return @{record_id=$rid;event_id=$metadata.event_id;provider=$metadata.provider
        sanitized_xml_sha256=(Get-Sha256 ([Text.Encoding]::UTF8.GetBytes([string]$Record.envelope.xml)))}
}

function Get-NativeSanitizedHashes([string]$Probe, [string]$Root, [string]$Phase, [string]$Channel, $Expected) {
    $inputPath = Join-Path $Root "$Phase-$($Channel.Replace('/','_'))-privacy-input.json"
    $records = @($Expected | ForEach-Object { @{channel=$Channel;event_id=$_.event_id;record_id=$_.record_id;xml=$_.xml} })
    Write-LabResult $inputPath @{records=$records}
    try {
        $process = Invoke-NativeBoundedProcess $Probe @('--privacy-hash',$inputPath) 30 'native_privacy_hash_timeout'
        $lines = @($process.stdout -split "`r?`n" | Where-Object { $_ })
        if ($process.exit_code -ne 0 -or $lines.Count -ne 1 -or !$lines[0].StartsWith('phase2_native_privacy_hashes=')) {
            throw 'native_privacy_hash_failed'
        }
        $result = $lines[0].Substring('phase2_native_privacy_hashes='.Length) | ConvertFrom-Json -AsHashtable
        if ($result.schema -ne 1 -or @($result.records).Count -ne $Expected.Count) { throw 'native_privacy_hash_failed' }
        return @($result.records)
    } finally { Remove-Item -LiteralPath $inputPath -Force -ErrorAction SilentlyContinue }
}

function Compare-NativeStateInterval($State, [string]$StateDir, [string]$Channel, $Expected, $SanitizedHashes, [long]$After, [long]$Through) {
    $hashByRecord = @{}
    foreach ($entry in $SanitizedHashes) {
        if ($entry.channel -cne $Channel -or $hashByRecord.ContainsKey([string]$entry.record_id)) { throw 'native_privacy_hash_failed' }
        $hashByRecord[[string]$entry.record_id] = [string]$entry.sanitized_xml_sha256
    }
    $expectedKeys = @($Expected | ForEach-Object { "$($_.record_id)|$($_.event_id)|$($_.provider)|$($hashByRecord[[string]$_.record_id])" } | Sort-Object)
    $raw = @($State.raw_events | Where-Object {
        $_.envelope.source -ceq $Channel -and $_.envelope.source_event_key -match '\|([0-9]+)$' -and
        [long]$Matches[1] -gt $After -and [long]$Matches[1] -le $Through -and
        $_.envelope.kind -ceq 'winevent'
    } | ForEach-Object { Get-NativeStoreIdentity $_ })
    $rawKeys = @($raw | ForEach-Object { "$($_.record_id)|$($_.event_id)|$($_.provider)|$($_.sanitized_xml_sha256)" } | Sort-Object)
    if (($rawKeys -join "`n") -cne ($expectedKeys -join "`n") -or $raw.Count -ne $expectedKeys.Count) { throw 'native_raw_interval_mismatch' }
    $normalized = @($State.analyzed_events | ForEach-Object { $_.data.normalized } | Where-Object {
        $_.source -ceq $Channel -and $_.windows -and [long]$_.windows.record_id -gt $After -and
        [long]$_.windows.record_id -le $Through
    })
    $normalizedKeys = @($normalized | ForEach-Object { "$($_.windows.record_id)|$($_.windows.event_code)|$($_.windows.provider)" } | Sort-Object)
    $expectedIdentity = @($Expected | ForEach-Object { "$($_.record_id)|$($_.event_id)|$($_.provider)" } | Sort-Object)
    if (($normalizedKeys -join "`n") -cne ($expectedIdentity -join "`n")) { throw 'native_normalized_interval_mismatch' }
    $archive = [Collections.Generic.List[object]]::new()
    $archiveBytes = 0L
    foreach ($file in (Get-ChildItem -LiteralPath (Join-Path $StateDir 'logs') -Recurse -File -Filter '*.log')) {
        $archiveBytes += $file.Length
        if ($archiveBytes -gt 536870912) { throw 'native_archive_resource_limit' }
        foreach ($line in [IO.File]::ReadLines($file.FullName)) {
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            try { $row = $line | ConvertFrom-Json -AsHashtable } catch { throw 'native_archive_record_invalid' }
            $value = $row.normalized
            if ($value.source -ceq $Channel -and $value.windows -and
                [long]$value.windows.record_id -gt $After -and [long]$value.windows.record_id -le $Through) {
                $archive.Add("$($value.windows.record_id)|$($value.windows.event_code)|$($value.windows.provider)")
            }
        }
    }
    $archiveKeys = @($archive.ToArray() | Sort-Object)
    if (($archiveKeys -join "`n") -cne ($expectedIdentity -join "`n")) { throw 'native_archive_interval_mismatch' }
    $digest = Get-Sha256 ([Text.Encoding]::UTF8.GetBytes(($expectedKeys -join "`n")))
    return @{raw=$raw.Count;normalized=$normalized.Count;archive=$archive.Count;interval_sha256=$digest}
}

function Test-NativeProbeResult($Result, [string]$Phase, $Boundary) {
    if ($Result.schema -ne 1 -or $Result.phase -cne $Phase -or $Result.verdict -cne 'PASS' -or
        !$Result.boundary_reached -or !$Result.generation_stable) { return $false }
    if ($Phase -ceq 'initial' -and !$Result.initialized_fresh_state) { return $false }
    if ($Phase -cne 'initial' -and $Result.initialized_fresh_state) { return $false }
    if ($Result.channels.Count -ne $Boundary.channels.Count) { return $false }
    foreach ($item in $Boundary.channels) {
        $observed = @($Result.channels | Where-Object channel -CEQ $item.channel)
        if ($observed.Count -ne 1 -or !$observed[0].current_run_query_success -or
            $observed[0].final_checkpoint -lt $item.target_checkpoint) { return $false }
    }
    return $true
}

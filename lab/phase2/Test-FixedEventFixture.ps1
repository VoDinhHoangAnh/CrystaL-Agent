#Requires -Version 7.5
. (Join-Path $PSScriptRoot 'Lab-Common.ps1')
. (Join-Path $PSScriptRoot 'Runtime-Diagnostics.ps1')
. (Join-Path $PSScriptRoot 'Event-Fixture-Reference.ps1')

$script:FixtureRows = @()
function Get-WinEvent {
    param($FilterHashtable, [switch]$Oldest, [int]$MaxEvents, $ErrorAction)
    foreach ($row in $script:FixtureRows) { $row }
}
function New-Row([long]$RecordId, [int]$Id = 4624, [string]$Channel = 'Security',
    [string]$Provider = 'Microsoft-Windows-Security-Auditing', [string]$Body = 'stable') {
    $xml = "<Event><System><Provider Name=`"$Provider`"/><EventID>$Id</EventID><EventRecordID>$RecordId</EventRecordID><Channel>$Channel</Channel></System><EventData><Data>$Body</Data></EventData></Event>"
    $row = [pscustomobject]@{ LogName=$Channel; ProviderName=$Provider; Id=$Id; RecordId=$RecordId; TimeCreated=[datetime]'2026-12-01T00:00:00Z'; Xml=$xml }
    $row | Add-Member ScriptMethod ToXml { $this.Xml }
    $row | Add-Member ScriptMethod Dispose {}
    return $row
}
function Assert([bool]$Condition, [string]$Name) { if (!$Condition) { throw "assertion_failed:$Name" } }

$script:FixtureRows = @((New-Row 100), (New-Row 101))
$approved = Read-FixtureChannel Security @(4624) -CheckBenchmarkContract
$manifest = @{ approval_reference='approved-test'; channels=@($approved) }
$fingerprint = Get-FixtureWorkloadFingerprint $manifest.channels
Assert ($fingerprint -match '^[a-f0-9]{64}$') 'workload_hash_shape'
Assert ($fingerprint -ceq (Get-FixtureWorkloadFingerprint @($approved))) 'deterministic_workload_order'
Assert (Test-FixtureArtifactHash ([Text.Encoding]::UTF8.GetBytes('approved')) (Get-Sha256 ([Text.Encoding]::UTF8.GetBytes('approved')))) 'fixture_hash_valid'
Assert (!(Test-FixtureArtifactHash ([Text.Encoding]::UTF8.GetBytes('changed')) $approved.xml_sha256)) 'fixture_hash_mismatch'

$script:FixtureRows = @((New-Row 100), (New-Row 101), (New-Row 102))
$actual = Read-FixtureChannel Security @(4624) -CheckBenchmarkContract
$comparison = Compare-FixtureChannel $approved $actual
Assert $comparison.pinned_subset_matches 'additional_event_keeps_pinned_hash'
Assert (!$comparison.full_source_matches -and $comparison.additional_matching_records -eq 1) 'additional_event_rejected_for_full_source'

$script:FixtureRows = @(New-Row 100)
$comparison = Compare-FixtureChannel $approved (Read-FixtureChannel Security @(4624) -CheckBenchmarkContract)
Assert (!$comparison.pinned_subset_matches -and $comparison.missing_approved_records -eq 1) 'missing_approved_event'
$script:FixtureRows = @()
$comparison = Compare-FixtureChannel $approved (Read-FixtureChannel Security @(4624) -CheckBenchmarkContract -AllowEmpty)
Assert (!$comparison.pinned_subset_matches -and $comparison.missing_approved_records -eq 2) 'all_approved_events_missing'

$script:FixtureRows = @((New-Row 100), (New-Row 101 -Body 'modified'))
$comparison = Compare-FixtureChannel $approved (Read-FixtureChannel Security @(4624) -CheckBenchmarkContract)
Assert (!$comparison.pinned_subset_matches -and $comparison.missing_approved_records -eq 0) 'modified_same_record_id'

$script:FixtureRows = @(New-Row 100 -Provider 'Wrong Provider')
try { Read-FixtureChannel Security @(4624) -CheckBenchmarkContract; throw 'invalid_provider_accepted' }
catch { if ($_.Exception.Message -cne 'fixture_provider_mismatch') { throw } }
$script:FixtureRows = @(New-Row 100 -Channel System)
try { Read-FixtureChannel Security @(4624) -CheckBenchmarkContract; throw 'invalid_channel_accepted' }
catch { if ($_.Exception.Message -cne 'fixture_provider_mismatch') { throw } }

$script:FixtureRows = @((New-Row 100), (New-Row 100))
try { Read-FixtureChannel Security @(4624) -CheckBenchmarkContract; throw 'duplicate_record_accepted' }
catch { if ($_.Exception.Message -cne 'fixture_record_id_duplicate') { throw } }
Assert (Test-FixtureCheckpoint 101 101) 'terminal_checkpoint'
Assert (!(Test-FixtureCheckpoint 102 101)) 'checkpoint_overshoot'

$extraWorkload = @{ channel='Security'; event_ids=@(4624); record_ids=@(100,101,102); xml_sha256=$approved.xml_sha256 }
Assert ($fingerprint -cne (Get-FixtureWorkloadFingerprint @($extraWorkload))) 'workload_change_detected'
Assert (!(Test-BenchmarkAcceptanceSample 'diagnostic_baseline_once' $false)) 'diagnostic_not_acceptance'
Assert (Test-BenchmarkAcceptanceSample 'abc' $true) 'abc_sample_qualifies'

Write-Output '17 fixed-fixture scope, identity, hash, provider, checkpoint, workload and qualification assertions passed (synthetic inputs only)'

#Requires -Version 7.5
param(
    [Parameter(Mandatory)][string]$FixtureManifest,
    [Parameter(Mandatory)][string]$FixtureSha256,
    [string]$OutputPath,
    [switch]$LabApproved
)
. (Join-Path $PSScriptRoot 'Lab-Common.ps1')
. (Join-Path $PSScriptRoot 'Runtime-Diagnostics.ps1')
. (Join-Path $PSScriptRoot 'Event-Fixture-Reference.ps1')

if (!$LabApproved) { '{"verdict":"HOLD","reason":"lab_approval_required","acceptance_sample":false}'; exit 2 }
try {
    $manifestPath = Assert-LocalArtifact $FixtureManifest $FixtureSha256
    $manifest = [IO.File]::ReadAllText($manifestPath) | ConvertFrom-Json -AsHashtable
    if (!$manifest.approval_reference -or !$manifest.channels.Count -or $manifest.channels.Count -gt 4) {
        throw 'invalid_fixture_manifest'
    }
    $results = foreach ($approved in $manifest.channels) {
        $actual = Read-FixtureChannel $approved.channel $approved.event_ids -CheckBenchmarkContract -AllowEmpty
        $comparison = Compare-FixtureChannel $approved $actual
        @{
            channel=$approved.channel
            approved_records=$comparison.approved_count
            currently_present_approved_records=$comparison.pinned_subset_count
            additional_matching_records=$comparison.additional_matching_records
            missing_approved_records=$comparison.missing_approved_records
            duplicate_record_ids=$comparison.duplicate_record_ids
            approved_subset_hash=$comparison.approved_subset_hash
            observed_subset_hash=$comparison.pinned_subset_hash
            pinned_subset_matches=$comparison.pinned_subset_matches
            full_source_matches=$comparison.full_source_matches
        }
    }
    $subset = if (@($results | Where-Object { !$_.pinned_subset_matches }).Count) { 'FAIL' } else { 'PASS' }
    $stable = if (@($results | Where-Object { !$_.full_source_matches }).Count) { 'HOLD' } else { 'PASS' }
    $result = @{
        verdict=if ($subset -eq 'FAIL') { 'FAIL' } elseif ($stable -eq 'HOLD') { 'HOLD' } else { 'PASS' }
        acceptance_sample=$false
        objective='approved_subset_integrity_only'
        approved_subset_integrity=$subset
        current_full_source_stability=$stable
        channels=@($results)
    }
    $json = $result | ConvertTo-Json -Depth 8 -Compress
    if ($OutputPath) { [IO.File]::WriteAllText($OutputPath, $json + "`n", [Text.UTF8Encoding]::new($false)) }
    $json
    if ($result.verdict -eq 'FAIL') { exit 1 }
    if ($result.verdict -eq 'HOLD') { exit 2 }
    exit 0
} catch {
    '{"verdict":"HOLD","phase":"preflight","reason":"fixture_subset_check_failed","acceptance_sample":false}'
    exit 2
}

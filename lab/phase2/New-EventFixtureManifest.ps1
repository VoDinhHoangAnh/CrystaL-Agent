#Requires -Version 7.5
param(
    [Parameter(Mandatory)][string]$Selectors,
    [Parameter(Mandatory)][string]$Manifest,
    [switch]$LabApproved
)
. (Join-Path $PSScriptRoot 'Lab-Common.ps1')
. (Join-Path $PSScriptRoot 'Event-Fixture-Reference.ps1')
if (!$LabApproved) { Write-Output '{"verdict":"HOLD","reason":"lab_approval_required"}'; exit 2 }
if (Test-Path -LiteralPath $Manifest) { throw 'manifest_already_exists' }
$plan = Get-Content -LiteralPath $Selectors -Raw | ConvertFrom-Json -AsHashtable
if (!$plan.approval_reference -or !$plan.channels.Count -or $plan.channels.Count -gt 4) { throw 'invalid_fixture_plan' }
$channels = foreach ($row in $plan.channels) { Read-FixtureChannel $row.channel $row.event_ids }
if (@($channels.channel | Sort-Object -Unique).Count -ne @($channels).Count) { throw 'duplicate_fixture_channel' }
Write-LabResult $Manifest @{ approval_reference=$plan.approval_reference; channels=@($channels) }

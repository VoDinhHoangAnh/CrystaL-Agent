param(
    [Parameter(Mandatory)][string]$FixtureDir,
    [Parameter(Mandatory)][string]$EngineCli
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Inventory-ExportName.ps1')
. (Join-Path $PSScriptRoot 'Inventory-RegistryDiagnostics.ps1')

$transcript = Get-Content -LiteralPath (Join-Path $FixtureDir 'inventory.stdout') -Raw
$summary = $transcript | ConvertFrom-Json
$published = @(Get-ChildItem -LiteralPath $FixtureDir -Filter '*.inventory' -File)
$export = Resolve-InventoryExportPath $FixtureDir $summary.file $summary.snapshot_id
if ($published.Count -ne 1 -or $published[0].FullName -cne $export -or $summary.file -isnot [string]) {
    throw 'The Rust CLI summary did not resolve to its published snapshot'
}
'PASS: Windows Rust publisher/console JSON is a string and resolves through the same PowerShell harness guard.'

function Assert-InvalidFilename($Name, $Id, [string]$Case) {
    try {
        $null = Resolve-InventoryExportPath $FixtureDir $Name $Id
        throw "Unsafe filename was accepted ($Case)"
    } catch {
        if ($_.Exception.Message -cne 'invalid_export_name') { throw }
        "PASS: rejected $Case"
    }
}
Assert-InvalidFilename ('{"Windows":[97,101,99]}' | ConvertFrom-Json) $summary.snapshot_id 'previous nested OsStr payload'
Assert-InvalidFilename ('../' + $summary.file) $summary.snapshot_id 'relative traversal'
Assert-InvalidFilename ('C:\unsafe\' + $summary.file) $summary.snapshot_id 'absolute path'
Assert-InvalidFilename ($summary.file + ':stream') $summary.snapshot_id 'alternate data stream'
Assert-InvalidFilename ($summary.file + [char]10) $summary.snapshot_id 'trailing newline'
Assert-InvalidFilename $summary.file 'aec38fb2-a715-4991-8a8d-2819e1d83c67' 'different snapshot ID'
$verification = & node $EngineCli inventory verify --input $export
$c = $LASTEXITCODE
if ($c -ne 0) { throw "Packaged Inventory Engine verify exit $c" }
$verified = $verification | ConvertFrom-Json
if (!$verified.ok -or $verified.snapshot_id -cne $summary.snapshot_id -or $verified.agent_id -cne 'synthetic-cli-fixture' -or
    $verified.software -ne $summary.software -or $verified.updates -ne 1 -or $verified.updates -ne $summary.updates) {
    throw 'Packaged validation and CLI summary disagree'
}
'PASS: packaged Engine validates the shared-publisher payload with one synthetic KB record.'

function New-TestReference([string]$Status, [bool]$Readable, [bool]$Applicable, [string[]]$Signals, [string[]]$Updates) {
    $signalsSet = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($signal in $Signals) { $null = $signalsSet.Add($signal) }
    $updatesSet = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($kb in $Updates) { $null = $updatesSet.Add($kb) }
    return @{status=$Status; kb_read_complete=$Readable; kb_applicable=$Applicable; kb_signals=$signalsSet; updates=$updatesSet}
}
function Test-KbState($Left,$Right,[string]$Want,[string]$Case) {
    $state = Get-KbReferenceAssessment $Left $Right
    if ($state -cne $Want) { throw "Unexpected KB state for $Case" }
    "PASS: $Case -> $state"
}
$emptyWithNamelessApp = New-TestReference 'partial' $true $true @('scoped-key:') @()
$positive = New-TestReference 'complete' $true $true @('scoped-key:KB9000000/security') @('KB9000000/security')
$unreadable = New-TestReference 'partial' $false $true @() @()
$unavailable = New-TestReference 'failed' $false $true @() @()
$userOnly = New-TestReference 'complete' $true $false @() @()
Test-KbState $emptyWithNamelessApp $emptyWithNamelessApp 'verified_empty' 'readable but empty KB subset with incomplete software name'
Test-KbState $positive $positive 'verified_records' 'positive Registry KB reference'
Test-KbState $emptyWithNamelessApp $unreadable 'incomplete_or_unstable' 'unreadable KB evidence'
Test-KbState $emptyWithNamelessApp $unavailable 'unavailable' 'unavailable KB source'
Test-KbState $emptyWithNamelessApp $positive 'incomplete_or_unstable' 'different before/after observations'
Test-KbState $userOnly $userOnly 'not_supported_in_view' 'explicit out-of-scope HKCU KB'
$known = Read-Update @{ scope = 'machine' } 'KB9000000' $null 'Microsoft Corporation' 'Security Update'
$excluded = Read-Update @{ scope = 'current_user' } 'KB9000000' $null 'Microsoft Corporation' 'Security Update'
$ordinary = Read-Update @{ scope = 'machine' } 'ordinary' 'Ordinary Tool' 'Fixture Vendor' 'Update'
if ($known -cne 'KB9000000/security' -or $excluded -or $ordinary) { throw 'KB classifier expectation failed' }
'PASS: positive and out-of-scope synthetic Registry metadata retain the approved KB predicate. No Registry activity.'

#Requires -Version 7.5
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$WorkRoot,
    [Parameter(Mandatory)][string]$AgentExe,
    [Parameter(Mandatory)][string]$ExpectedAgentSha256,
    [Parameter(Mandatory)][string]$AgentDataDir,
    [Parameter(Mandatory)][string]$EngineCli,
    [Parameter(Mandatory)][guid]$FixtureId,
    [ValidateSet('Baseline','Install','Upgrade','Remove')][string]$Stage = 'Baseline',
    [switch]$LabApproved,
    [switch]$ApproveFixtureChange
)
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'Inventory-ExportName.ps1')
if (!$LabApproved) { Write-Output '{"verdict":"HOLD","reason":"lab_approval_required"}'; exit 2 }
$ErrorActionPreference = 'Stop'
if ($Stage -ne 'Baseline' -and !$ApproveFixtureChange) {
    throw 'Fixture writes require explicit approval and -ApproveFixtureChange.'
}
$root = (Resolve-Path -LiteralPath $WorkRoot).ProviderPath
$agent = (Resolve-Path -LiteralPath $AgentExe).ProviderPath
$engine = (Resolve-Path -LiteralPath $EngineCli).ProviderPath
$env:PBRA_DATA_DIR = (Resolve-Path -LiteralPath $AgentDataDir).ProviderPath
$hasher = [Security.Cryptography.SHA256]::Create()
$agentFile = [IO.File]::OpenRead($agent)
try { $actualHash = [BitConverter]::ToString($hasher.ComputeHash($agentFile)).Replace('-', '') }
finally { $agentFile.Dispose(); $hasher.Dispose() }
if ($actualHash -ine $ExpectedAgentSha256) {
    throw 'Agent build hash does not match the verified source build.'
}
if (!(Test-Path -LiteralPath (Join-Path $env:PBRA_DATA_DIR 'agent-id') -PathType Leaf)) {
    throw 'The configured Agent ID does not exist.'
}

$phaseDir = Join-Path $root $Stage
if (Test-Path -LiteralPath $phaseDir) { throw 'Stage evidence directory already exists.' }
[IO.Directory]::CreateDirectory($phaseDir) | Out-Null
$leaf = 'CrystaLInventoryFixture-' + $FixtureId.ToString('N')
$name = 'CrystaL Inventory Lab Utility ' + $FixtureId.ToString('N')
$uninstall = 'Software\Microsoft\Windows\CurrentVersion\Uninstall'
$fixtureReg = 'HKCU:\' + $uninstall + '\' + $leaf
$fixtureDir = Join-Path $root $leaf
$utility = Join-Path $fixtureDir 'Get-LabDate.ps1'
$programV1 = 'Get-Date -Format yyyy-MM-dd'
$programV2 = 'Get-Date -Format yyyy-MM-ddTHH:mm:ss'
$version = switch ($Stage) { 'Install' { '1.0.0' }; 'Upgrade' { '1.1.0' }; default { $null } }

if ($Stage -eq 'Baseline' -or $Stage -eq 'Install') {
    if ((Test-Path -LiteralPath $fixtureReg) -or (Test-Path -LiteralPath $fixtureDir)) { throw 'Fixture collision.' }
} else {
    $old = Get-ItemProperty -LiteralPath $fixtureReg
    if ($old.DisplayName -cne $name -or $old.Publisher -cne 'CrystaL Lab') { throw 'Fixture provenance mismatch.' }
    $requiredVersion = if ($Stage -eq 'Upgrade') { '1.0.0' } else { '1.1.0' }
    $requiredProgram = if ($Stage -eq 'Upgrade') { $programV1 } else { $programV2 }
    if ($old.DisplayVersion -cne $requiredVersion -or
        !(Test-Path -LiteralPath $utility -PathType Leaf) -or
        [IO.File]::ReadAllText($utility) -cne $requiredProgram) {
        throw 'Fixture file provenance mismatch.'
    }
}
switch ($Stage) {
    'Install' {
        [IO.Directory]::CreateDirectory($fixtureDir) | Out-Null
        [IO.File]::WriteAllText($utility, $programV1)
        $fixture = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($uninstall + '\' + $leaf)
        try {
            $fixture.SetValue('DisplayName', $name, 'String')
            $fixture.SetValue('Publisher', 'CrystaL Lab', 'String')
            $fixture.SetValue('DisplayVersion', $version, 'String')
        } finally { $fixture.Dispose() }
    }
    'Upgrade' {
        [IO.File]::WriteAllText($utility, $programV2)
        Set-ItemProperty -LiteralPath $fixtureReg -Name DisplayVersion -Value $version
    }
    'Remove' {
        Remove-Item -LiteralPath $fixtureReg
        Remove-Item -LiteralPath $utility
        [IO.Directory]::Delete($fixtureDir, $false)
    }
}

$stderr = Join-Path $phaseDir 'agent.stderr'
$stdout = Join-Path $phaseDir 'agent.stdout'
$timer = [Diagnostics.Stopwatch]::StartNew()
$run = Start-Process -FilePath $agent -ArgumentList @('inventory','scan','--output-dir',('"' + $phaseDir + '"')) -PassThru -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr
$null = $run.Handle
$observedCpu = $null
$observedPeak = $null
while (!$run.HasExited) {
    if ($timer.ElapsedMilliseconds -gt 30000) {
        $run.Kill()
        $run.WaitForExit()
        throw 'Inventory exceeded the 30 second lab watchdog.'
    }
    try {
        $run.Refresh()
        $observedCpu = $run.TotalProcessorTime.TotalMilliseconds
        $observedPeak = $run.PeakWorkingSet64
    } catch [System.InvalidOperationException] {
        if (!$run.HasExited) { throw }
    }
    Start-Sleep -Milliseconds 10
}
$run.WaitForExit()
$timer.Stop()
$exitCpuAvailable = $true
$exitPeakAvailable = $true
try { $observedCpu = $run.TotalProcessorTime.TotalMilliseconds }
catch [System.InvalidOperationException] { $exitCpuAvailable = $false }
try { $observedPeak = $run.PeakWorkingSet64 }
catch [System.InvalidOperationException] { $exitPeakAvailable = $false }
if ($run.ExitCode -ne 0) { throw "Agent exit code $($run.ExitCode)." }
$summary = Get-Content -LiteralPath $stdout -Raw | ConvertFrom-Json
$export = Resolve-InventoryExportPath $phaseDir $summary.file $summary.snapshot_id
$payload = (Get-Content -LiteralPath $export -Encoding UTF8 -Raw) -split "\n", 3
$snapshot = $payload[2] | ConvertFrom-Json
$agentId = ([IO.File]::ReadAllText((Join-Path $env:PBRA_DATA_DIR 'agent-id'))).Trim()
if ($snapshot.agent_id -cne $agentId) { throw 'Existing Agent ID mismatch.' }

function Invoke-EngineInventory([string[]]$Argv) {
    $line = & node $engine inventory @Argv
    if ($LASTEXITCODE -ne 0) { throw "Engine inventory exit code $LASTEXITCODE." }
    return $line | ConvertFrom-Json
}

$db = Join-Path $root 'live-inventory.sqlite'
if (!(Test-Path -LiteralPath $db)) { $null = Invoke-EngineInventory @('init','--db',$db) }
$verified = Invoke-EngineInventory @('verify','--input',$export)
$import = Invoke-EngineInventory @('import','--db',$db,'--input',$export)
$replay = Invoke-EngineInventory @('import','--db',$db,'--input',$export)
if ($import.status -ne 'accepted' -or $replay.status -ne 'duplicate' -or $verified.digest -cne $import.digest) {
    throw 'Import, replay or checksum mismatch.'
}

$scanRows = @($snapshot.software | Where-Object { $_.name -ceq $name -and $_.source -eq 'registry_user' })
$independentFixture = if (Test-Path -LiteralPath $fixtureReg) { Get-ItemProperty -LiteralPath $fixtureReg }
if ($version) {
    if ($scanRows.Count -ne 1 -or $scanRows[0].raw_version -cne $version -or $scanRows[0].publisher -cne 'CrystaL Lab' -or $scanRows[0].scope -cne 'current_user' -or $scanRows[0].registry_view -cne 'shared' -or $independentFixture.DisplayVersion -cne $version) {
        throw 'Fixture registration and Agent software record disagree.'
    }
} elseif ($scanRows.Count -ne 0 -or $independentFixture) { throw 'Fixture should be absent in the source and export.' }

$observedChanges = [Collections.Generic.List[object]]::new()
$after = $null
do {
    $argsForPage = @('changes','--db',$db,'--agent',$agentId,'--snapshot',$snapshot.snapshot_id,'--limit','500')
    if ($after) { $argsForPage += @('--after',$after) }
    $page = Invoke-EngineInventory $argsForPage
    foreach ($row in $page.items) {
        if (($row.previous -and $row.previous.name -ceq $name) -or ($row.current -and $row.current.name -ceq $name)) {
            $observedChanges.Add($row)
        }
    }
    $after = $page.next
} while ($after)
$userSource = $snapshot.sources | Where-Object id -EQ 'registry_user'
$expectedChange = switch ($Stage) {
    'Install' { 'installed' }
    'Upgrade' { 'version_changed' }
    'Remove' { if ($userSource.status -eq 'complete') { 'removed' } else { 'unknown' } }
    default { $null }
}
if ($expectedChange -and ($observedChanges.Count -ne 1 -or $observedChanges[0].status -ne $expectedChange)) {
    throw 'Inventory lifecycle mismatch.'
}

$cim = Get-CimInstance -OperationTimeoutSec 10 -Query 'SELECT BuildNumber, Version FROM Win32_OperatingSystem'
$nativeView = if ([Environment]::Is64BitOperatingSystem) { 'Registry64' } else { 'Registry32' }
$nativeBase = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $nativeView)
try {
    $os = $nativeBase.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion', $false)
    try { $independentUbr = $os.GetValue('UBR') } finally { $os.Dispose() }
} finally { $nativeBase.Dispose() }
if ($snapshot.os.build -ne [int]$cim.BuildNumber -or $snapshot.os.ubr -ne $independentUbr -or
    "$($snapshot.os.major).$($snapshot.os.minor)" -ne (($cim.Version -split '\.')[0..1] -join '.')) {
    throw 'Windows OS build, source UBR or major/minor versions disagree.'
}

$viewChecks = @()
foreach ($view in @('Registry32','Registry64')) {
    if ($view -eq 'Registry64' -and ![Environment]::Is64BitOperatingSystem) { continue }
    $source = if ($view -eq 'Registry32') { 'registry_machine_32' } else { 'registry_machine_64' }
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view)
    try {
        $key = $base.OpenSubKey($uninstall, $false)
        if (!$key) { $viewChecks += @{ source = $source; state = 'missing' }; continue }
        try {
            if ($key.SubKeyCount -gt 2048) {
                $viewChecks += @{ source = $source; state = 'reference_limit' }
                continue
            }
            $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            $skipped = 0
            foreach ($child in $key.GetSubKeyNames()) {
                try {
                    $leafKey = $key.OpenSubKey($child, $false)
                    if ($leafKey) {
                        try {
                            $label = $leafKey.GetValue('DisplayName', $null, 'DoNotExpandEnvironmentNames')
                            if ($label -is [string] -and $label.Trim()) { $null = $names.Add($label) }
                        } finally { $leafKey.Dispose() }
                    }
                } catch [System.Security.SecurityException] { $skipped++ }
                catch [System.UnauthorizedAccessException] { $skipped++ }
            }
            $rows = @($snapshot.software | Where-Object source -EQ $source)
            $matches = @($rows | Where-Object { $names.Contains($_.name) }).Count
            $viewChecks += @{ source = $source; independently_readable_names = $names.Count; observed = $rows.Count; matched = $matches; independent_denied = $skipped }
            if ($matches -ne $rows.Count) { throw "Registry view $view did not corroborate snapshot names." }
        } finally { $key.Dispose() }
    } finally { $base.Dispose() }
}
$hotfixReference = @(Get-CimInstance -OperationTimeoutSec 10 -Query 'SELECT HotFixID FROM Win32_QuickFixEngineering' | Select-Object -First 2048 -ExpandProperty HotFixID -Unique)
$observedKb = @($snapshot.updates | Select-Object -ExpandProperty kb -Unique)
$intersection = @($observedKb | Where-Object { $hotfixReference -contains $_ })
$summaryResult = [ordered]@{
    verdict = if ($Stage -eq 'Remove' -and $expectedChange -eq 'unknown') { 'HOLD' } else { 'PASS' }
    stage = $Stage; sources = $snapshot.sources | Select-Object id,status,errors
    os_build_ubr_version_confirmed = $true; registry_independent = $viewChecks
    fixture_change = $expectedChange; qfe_reference_count = $hotfixReference.Count
    inventory_kb_count = $observedKb.Count; corroborated_kb_count = $intersection.Count
    collection_ms = ([DateTimeOffset]$snapshot.ended_at - [DateTimeOffset]$snapshot.started_at).TotalMilliseconds
    process_elapsed_ms = $timer.Elapsed.TotalMilliseconds
    cpu_ms = $observedCpu; cpu_final = $exitCpuAvailable
    peak_working_set_bytes = $observedPeak; peak_final = $exitPeakAvailable
    export_bytes = (Get-Item -LiteralPath $export).Length
    sha256 = $verified.digest
}
$summaryResult | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $phaseDir 'acceptance-summary.json') -Encoding UTF8
$summaryResult | ConvertTo-Json -Depth 8


if ($summaryResult.verdict -eq 'HOLD') { exit 2 }

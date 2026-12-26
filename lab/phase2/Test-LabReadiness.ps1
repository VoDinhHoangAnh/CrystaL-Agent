#Requires -Version 7.5
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ExpectedComputerName,
    [Parameter(Mandatory)][string]$ApprovalReference,
    [Parameter(Mandatory)][string[]]$ProtectedDirectories,
    [Parameter(Mandatory)][string]$AgentDataDir,
    [Parameter(Mandatory)][string]$FixtureManifest,
    [Parameter(Mandatory)][string]$FixtureSha256,
    [Parameter(Mandatory)][string]$ApplicationPlan,
    [Parameter(Mandatory)][string[]]$Installers,
    [switch]$OutputAclReviewed,
    [switch]$LabWritesApproved,
    [switch]$IsolatedVmConfirmed
)
. (Join-Path $PSScriptRoot 'Lab-Common.ps1')
. (Join-Path $PSScriptRoot 'Event-Fixture-Reference.ps1')
if (!$IsolatedVmConfirmed -or [string]::IsNullOrWhiteSpace($ApprovalReference) -or
    !$IsWindows -or $env:COMPUTERNAME -ine $ExpectedComputerName) {
    Write-Output '{"verdict":"HOLD","reason":"authorized_vm_identity_required"}'
    exit 2
}

$checks = [ordered]@{}
$checks.vm = 'PASS'
$checks.powershell = if ($PSVersionTable.PSVersion -ge [version]'7.5') {'PASS'} else {'HOLD'}
$nodeVersion = try { & node --version } catch { $null }
$checks.node = if ($nodeVersion -match '^v24\.') {'PASS'} else {'HOLD'}
$rust = try { & rustc --version } catch { $null }
$cargo = try { & cargo --version } catch { $null }
$checks.rust_cargo = if ($rust -match '^rustc \d' -and $cargo -match '^cargo \d') {'PASS'} else {'HOLD'}

$aclStates = foreach ($path in $ProtectedDirectories) {
    try {
        $item = Get-Item -LiteralPath $path
        if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $item.FullName -notmatch '^[A-Za-z]:\\') { 'FAIL'; continue }
        $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($item.FullName))
        if ($drive.DriveType -ne [IO.DriveType]::Fixed) { 'FAIL'; continue }
        $rules = (Get-Acl -LiteralPath $item.FullName).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
        $sensitiveRights = [Security.AccessControl.FileSystemRights]::ReadData -bor
            [Security.AccessControl.FileSystemRights]::WriteData -bor [Security.AccessControl.FileSystemRights]::AppendData
        $wide = @($rules | Where-Object {
            $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights -band $sensitiveRights) -and
            $_.IdentityReference.Value -in 'S-1-1-0','S-1-5-11','S-1-5-32-545','S-1-5-32-546'
        })
        if ($wide.Count) { 'FAIL' } else { 'PASS' }
    } catch { 'HOLD' }
}
$checks.directory_acl_screen = Get-Gate @($aclStates)
$checks.directory_acl_owner_review = if ($OutputAclReviewed) {'PASS'} else {'HOLD'}
$checks.lab_write_authorization = if ($LabWritesApproved) {'PASS'} else {'HOLD'}

$checks.agent_id = try {
    $file = Get-Item -LiteralPath (Join-Path $AgentDataDir 'agent-id')
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.Length -gt 130) { 'FAIL' }
    elseif ([IO.File]::ReadAllText($file.FullName).Trim() -ceq 'phase2-fixed-fixture') { 'PASS' }
    else { 'HOLD' }
} catch { 'HOLD' }

$checks.event_fixtures = try {
    $f = Assert-LocalArtifact $FixtureManifest $FixtureSha256
    $data = [IO.File]::ReadAllText($f) | ConvertFrom-Json -AsHashtable
    if (!$data.approval_reference -or !$data.channels.Count -or $data.channels.Count -gt 4 -or
        @($data.channels.channel | Sort-Object -Unique).Count -ne $data.channels.Count) { 'HOLD' }
    else {
        $fixtures = foreach ($channel in $data.channels) {
            try {
                $actual = Read-FixtureChannel $channel.channel $channel.event_ids
                if ($actual.xml_sha256 -ceq $channel.xml_sha256 -and
                    ($actual.record_ids -join ',') -ceq ($channel.record_ids -join ',')) { 'PASS' }
                else { 'FAIL' }
            } catch { 'HOLD' }
        }
        Get-Gate @($fixtures)
    }
} catch { 'HOLD' }

$packageHashes = @()
$checks.installer_hash_and_signature = try {
    $plan = Get-Content -LiteralPath $ApplicationPlan -Raw | ConvertFrom-Json -AsHashtable
    if (!$plan.approval_reference -or $plan.before.version -ceq $plan.after.version -or
        $Installers.Count -lt 2 -or $Installers.Count -ne $plan.approved_artifact_sha256.Count) { 'HOLD' }
    else {
        $states = foreach ($i in 0..($Installers.Count - 1)) {
            try {
                $installer = Assert-LocalArtifact $Installers[$i] $plan.approved_artifact_sha256[$i]
                $packageHashes += $plan.approved_artifact_sha256[$i]
                $signature = Get-AuthenticodeSignature -LiteralPath $installer
                if ($signature.Status -eq 'Valid') { 'PASS' } else { 'HOLD' }
            } catch { 'FAIL' }
        }
        Get-Gate @($states)
    }
} catch { 'HOLD' }

$result = [ordered]@{
    verdict = (Get-Gate @($checks.Values)); checks=$checks
    approval_reference=$ApprovalReference
    powershell=$PSVersionTable.PSVersion.ToString(); node=$nodeVersion; rust=$rust; cargo=$cargo
    fixture_sha256=$FixtureSha256; inspected_application_sha256=$packageHashes
    required_operator_evidence='Confirm ACL trustees, execution account access, isolation and approved writer scope.'
}
$result | ConvertTo-Json -Depth 8
switch ($result.verdict) { 'FAIL' {exit 1}; 'HOLD' {exit 2}; default {exit 0} }

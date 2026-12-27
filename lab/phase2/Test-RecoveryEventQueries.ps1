#Requires -Version 7.5
param(
    [Parameter(Mandatory)][string]$FixtureManifest,
    [Parameter(Mandatory)][string]$FixtureSha256,
    [switch]$LabApproved
)
. (Join-Path $PSScriptRoot 'Lab-Common.ps1')
. (Join-Path $PSScriptRoot 'Runtime-Diagnostics.ps1')
if (!$LabApproved) { Write-Output '{"verdict":"HOLD","reason":"lab_approval_required"}'; exit 2 }

function Invoke-ReadOnlyEventQuery([string[]]$Arguments) {
    $program = [Diagnostics.ProcessStartInfo]::new((Join-Path $env:SystemRoot 'System32/wevtutil.exe'))
    $program.UseShellExecute = $false
    $program.CreateNoWindow = $true
    $program.RedirectStandardOutput = $true
    $program.RedirectStandardError = $true
    foreach ($argument in $Arguments) { $program.ArgumentList.Add($argument) }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $process = [Diagnostics.Process]::Start($program)
    try {
        # Discard XML and native diagnostic text. Report only the process exit code.
        $out = $process.StandardOutput.BaseStream.CopyToAsync([IO.Stream]::Null)
        $err = $process.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
        if (!$process.WaitForExit(10000)) {
            $process.Kill(); $process.WaitForExit()
            return @{ status='diagnostic_timeout'; elapsed_ms=$timer.Elapsed.TotalMilliseconds }
        }
        $null = $out.GetAwaiter().GetResult(); $null = $err.GetAwaiter().GetResult()
        return @{ status=if ($process.ExitCode -eq 0) {'command_succeeded'} else {'native_exit'}
            exit_code=$process.ExitCode; elapsed_ms=$timer.Elapsed.TotalMilliseconds }
    } finally { $process.Dispose() }
}

try {
    $path = Assert-LocalArtifact $FixtureManifest $FixtureSha256
    $fixture = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -AsHashtable
    $result = @(foreach ($view in $fixture.channels) {
        $channel = $view.channel
        $checkpoint = [long]$view.record_ids[-1]
        if (!$view.event_ids.Count -or $view.event_ids.Count -gt 16 -or $checkpoint -le 0) { throw 'invalid_fixture_selector' }
        $terms = @(foreach ($id in $view.event_ids) {
            $provider = Get-BenchmarkProvider $channel $id
            if (!$provider) { throw 'fixture_unsupported_event' }
            "(EventID=$([int]$id) and Provider[@Name='$provider'])"
        })
        $filter = "*[System[(EventRecordID > $checkpoint) and ($($terms -join ' or '))]]"
        @{
            channel=$channel; checkpoint=$checkpoint
            log_info=(Invoke-ReadOnlyEventQuery @('gli',$channel))
            anchor_at_checkpoint=(Invoke-ReadOnlyEventQuery @('qe',$channel,"/q:*[System[EventRecordID=$checkpoint]]",'/rd:false','/c:1','/f:xml','/uni:true'))
            query_past_checkpoint=(Invoke-ReadOnlyEventQuery @('qe',$channel,"/q:$filter",'/rd:false','/c:1','/f:xml','/uni:true'))
        }
    })
    @{ scope='direct_local_read_only_query'; acceptance_sample=$false; channels=$result } | ConvertTo-Json -Depth 8
} catch {
    @{ verdict='HOLD'; phase='direct_query_diagnostic'; reason=(Get-BenchmarkFailureCode $_) } | ConvertTo-Json -Compress
    exit 2
}

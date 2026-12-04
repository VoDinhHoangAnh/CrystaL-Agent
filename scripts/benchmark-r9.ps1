param([Parameter(Mandatory=$true)][string]$BenchmarkExe, [Parameter(Mandatory=$true)][string]$Label)
$ErrorActionPreference = 'Stop'
if ($Label -notmatch '^[a-z0-9-]+$') { throw 'Invalid benchmark label' }
$benchRoot = Join-Path $PSScriptRoot '../target/r9-benchmark'
New-Item -ItemType Directory -Force -Path $benchRoot | Out-Null
$resultPath = Join-Path $PSScriptRoot "../R9-benchmark-$Label.txt"
@{ source_sha=(git rev-parse HEAD); label=$Label; utc=[DateTime]::UtcNow.ToString('o'); executable=$BenchmarkExe; jobs=1; incremental=0; profile='release' } | ConvertTo-Json -Compress | Set-Content -LiteralPath $resultPath
foreach ($count in @(100,500,1000)) {
    $benchDirectory = Join-Path $benchRoot "$Label-$count-$([Guid]::NewGuid())"
    & $BenchmarkExe $count $benchDirectory | Add-Content -LiteralPath $resultPath
    if ($LASTEXITCODE -ne 0) { throw "Benchmark failed for $count" }
}
Get-Content -LiteralPath $resultPath

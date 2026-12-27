function Get-QfeReliabilitySample($Snapshot, $Validation, $Metrics, [string[]]$ExpectedKb,
    [double]$CollectionMs, [double]$ProcessMs, [double]$CpuMs, [long]$PeakBytes, [long]$ExportBytes) {
    $qfeSource = @($Snapshot.sources | Where-Object id -CEQ 'windows_qfe')
    $actualKb = @($Snapshot.updates | Where-Object source -CEQ 'windows_qfe' | ForEach-Object { $_.kb } | Sort-Object)
    $expected = @($ExpectedKb | Sort-Object)
    $actualUnique = @($actualKb | Sort-Object -Unique)
    $identityMatches = $expected.Count -gt 0 -and $actualKb.Count -eq $actualUnique.Count -and
        ($actualKb -join ',') -ceq ($expected -join ',')
    $qfeStage = if (!$Metrics.qfe_diagnostic_valid) { 'HOLD' }
        elseif ($null -ne $Metrics.qfe_failure_stage) { 'FAIL' } else { 'PASS' }
    $sourceState = if ($qfeSource.Count -ne 1) { 'FAIL' }
        elseif ($qfeSource[0].status -ceq 'complete') { 'PASS' } else { 'FAIL' }
    $cpuGate = if ($null -eq $CpuMs -or $CpuMs -lt 0) { 'HOLD' } elseif ($CpuMs -le 5000) { 'PASS' } else { 'FAIL' }
    $workingSetGate = if ($null -eq $PeakBytes -or $PeakBytes -le 0) { 'HOLD' }
        elseif ($PeakBytes -le 192MB) { 'PASS' } else { 'FAIL' }
    $gates = [ordered]@{
        qfe_diagnostic = $qfeStage
        qfe_source_complete = $sourceState
        qfe_identity = if ($identityMatches) { 'PASS' } else { 'FAIL' }
        supported_sources = [string]$Validation.gates.inventory_supported_sources
        inventory_resource_coverage = [string]$Validation.gates.inventory_resource_coverage
        inventory_workload = [string]$Validation.gates.inventory_workload
        inventory_fresh_sample = [string]$Validation.gates.inventory_fresh_sample
        collection_duration = if ($CollectionMs -lt 0) { 'HOLD' } elseif ($CollectionMs -le 15000) { 'PASS' } else { 'FAIL' }
        process_duration = if ($ProcessMs -lt 0) { 'HOLD' } elseif ($ProcessMs -le 15000) { 'PASS' } else { 'FAIL' }
        cpu = $cpuGate
        working_set = $workingSetGate
        export_size = if ($ExportBytes -lt 0) { 'HOLD' } elseif ($ExportBytes -le 16MB) { 'PASS' } else { 'FAIL' }
    }
    $canonicalKb = [Text.Encoding]::UTF8.GetBytes(($actualKb -join "`n"))
    return @{
        verdict = Get-Gate @($gates.Values)
        gates = $gates
        source_status = if ($qfeSource.Count -eq 1) { $qfeSource[0].status } else { 'missing_or_duplicate_source' }
        qfe_count = $actualKb.Count
        qfe_ids_sha256 = Get-Sha256 $canonicalKb
        qfe_failure_stage = $Metrics.qfe_failure_stage
        collection_ms = $CollectionMs
        process_ms = $ProcessMs
        cpu_ms = $CpuMs
        peak_bytes = $PeakBytes
        export_bytes = $ExportBytes
    }
}

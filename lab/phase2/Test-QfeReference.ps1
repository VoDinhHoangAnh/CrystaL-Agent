#Requires -Version 7.5
. (Join-Path $PSScriptRoot 'Inventory-QfeReference.ps1')
$positive = @{ status = 'complete'; ids = @('KB12345','KB23456') }
$empty = @{ status = 'complete'; ids = @() }
$failed = @{ status = 'failed'; ids = @() }
$complete = @{ status = 'complete' }
$partial = @{ status = 'partial' }
$okay = Compare-QfeReference $positive $positive $complete @('KB23456','KB12345')
if ($okay.verdict -ne 'PASS' -or !$okay.stable_reference) { throw 'match' }
$wrong = Compare-QfeReference $positive $positive $complete @('KB23456','KB99999')
if ($wrong.verdict -ne 'FAIL' -or $wrong.missing[0] -ne 'KB12345' -or $wrong.unexpected[0] -ne 'KB99999') { throw 'identity_diff' }
$verifiedEmpty = Compare-QfeReference $empty $empty $complete @()
if ($verifiedEmpty.verdict -ne 'HOLD' -or $verifiedEmpty.reference_state -ne 'verified_empty') { throw 'verified_empty' }
$unavailable = Compare-QfeReference $failed $empty $complete @()
if ($unavailable.verdict -ne 'HOLD' -or $unavailable.reference_state -eq 'verified_empty') { throw 'unavailable' }
$changed = Compare-QfeReference $positive @{ status = 'complete'; ids = @('KB12345','KB99999') } $complete @('KB12345','KB99999')
if ($changed.verdict -ne 'HOLD' -or $changed.stable_reference) { throw 'unstable_same_count' }
$partialSource = Compare-QfeReference $positive $positive $partial @('KB12345','KB23456')
if ($partialSource.verdict -ne 'HOLD') { throw 'incomplete_source' }
Write-Output '6 QFE reference assertions passed (synthetic inputs)'

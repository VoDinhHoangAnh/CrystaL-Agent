# Phase 2 Native Windows Event Log Acceptance R4.3 Runbook

## Status and scope

R4.3 hardens authorization and child-process result handling while preserving the R4.2 parent/child directory lifecycle. The parent creates a unique orchestration directory for preflight and final summaries and leaves child path `native-sample` absent. Authorization must emit exactly one Boolean true. The child is launched through the existing bounded process runner with a 30-minute outer watchdog; its own phase/query/receipt watchdogs remain in force. Stdout, stderr, and exit code are captured separately, and the callback returns one validated hashtable. Only after the PowerShell 7.5+ checkpoint and orchestration integration regressions, pinned C-3 checks, receipt audit, workload preflight, and explicit operator authorization pass does the child create that directory. One production-created state directory serves initial collection and restart.

This harness-only remediation did not change the Agent, Engine, runtime retention defaults, or acceptance thresholds. The final R4.3 sample is now recorded as PASS in `Phase-2-Final-Acceptance-Report.md`; this runbook is retained as the reproducible procedure, not as a request to repeat the accepted sample. Earlier A-2, C-1 QFE, and Native R3 FAIL results remain historical failures. Previously accepted Inventory, lifecycle, QFE, and replay A/B/C samples were preserved and were not rerun during finalization.

## Package location and one-command run

Copy the R4.3 ZIP and its SHA-256 sidecar into the protected KIEMTRA04 lab root. Open a new PowerShell 7.5+ session after VM restart and run this single block. The block verifies the package checksum, extracts only into the versioned R4.3 folder, and starts the packaged operator. The operator verifies every package artifact and source hash, executes both regression scripts, validates historical C-3 and workload/retention, and only then requests the exact one-time live authorization phrase.

    $ErrorActionPreference = 'Stop'
    Set-StrictMode -Version Latest
    $LabRoot = 'C:\Phase2Lab\Live-04\Run-20261226-092836'
    $ZipPath = Join-Path $LabRoot 'Phase-2-Final-Native-Acceptance-R4.3.zip'
    $Sidecar = Join-Path $LabRoot 'Preparation-SHA256-R4.3.txt'
    $Kit = Join-Path $LabRoot 'Phase-2-Final-Native-Acceptance-R4.3'
    if (!(Test-Path -LiteralPath $ZipPath -PathType Leaf) -or !(Test-Path -LiteralPath $Sidecar -PathType Leaf)) { throw 'preparation_artifact_missing' }
    $line = ([IO.File]::ReadAllText($Sidecar)).Trim()
    if ($line -notmatch '^([0-9a-f]{64}) \*Phase-2-Final-Native-Acceptance-R4\.3\.zip$') { throw 'preparation_manifest_invalid' }
    if ((Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Matches[1]) { throw 'preparation_checksum_mismatch' }
    if (Test-Path -LiteralPath $Kit) { throw 'native_package_extract_path_exists_preserve_evidence' }
    Expand-Archive -LiteralPath $ZipPath -DestinationPath $Kit
    & (Join-Path $Kit 'Native-Final-Acceptance-R4.ps1')

The script writes one unique `Native-Final-R4.3-*` orchestration directory beneath the lab root. Its sanitized `native-acceptance-summary.json`, preflight report, and regression stdout/stderr are evidence. Child stdout/stderr bodies are not copied into the summary; only their byte counts and SHA-256 digests are retained. Preserve every PASS, FAIL, and HOLD directory; do not rerun a failed native sample to seek a passing result.

## Historical C-3 gate

The pinned sample root is `Benchmark-20261226-094758\Final-Retention-20261226-112253\ABC\abc-a75de9306cad4abb8430270e996e0354`. The historical fixture manifest SHA-256 is `28583eb1c843c6f281230f29c6ecf2a62a021f212ff27c64797f45b1d2c38eca`. Preflight requires exactly one `variant=C`, `repeat=3` sample in `runtime-abc.json`; its verdict and `C-3-result.json` verdict must PASS. Both records must explicitly pass `event_loss`, `checkpoint`, `archive`, and `recovery`. It also checks per-channel checkpoint and raw/normalized/archive counts, and an independent receipt audit. Replay indicators are rejected. The overall legacy summary may remain FAIL and is not edited or reclassified. The historical summary, result and state directory are hashed before and after any child attempt.

## Run-root and state ownership

The parent orchestration directory and child `native-sample` directory are distinct. The parent verifies the child path is absent before regression and again before authorization. It never creates the child path. `Native-Checkpoint-Acceptance.ps1` retains its fail-closed existing-root check and creates the child root itself. The production Agent initializes `runtime-state\agent`; both initial and post-restart phases use that exact absolute path. No archive ownership, checkpoint, or journal files are copied or manually edited.

## Retention and checkpoint policy preserved from R4.1

The read-only workload preflight queries approved matching events and derives normalized retention from their timestamps. It permits a lab-only value from the 30-day production default up to the previously approved 433-day maximum. A workload requiring more than 433 days is HOLD before the sample. Production defaults and raw retention are unchanged.

The target checkpoint is the highest independently verified matching Record ID, or the unchanged starting checkpoint when there are no matching records. Zero-match channels still require a successful current-run query. Nonmatching channel high-water records do not become target checkpoints. Retention gaps, source-generation changes, checkpoint regressions, missing/modified/extra events, unaccounted overshoot, archive discrepancies, pending receipts, and restart continuity failures remain rejected.

## Expected outcome

Only a child summary with exit code 0, verdict PASS, and `acceptance_sample=true`, plus preserved historical C-3 evidence, can produce a parent PASS. Child FAIL remains FAIL; child HOLD remains HOLD. A regression or preflight HOLD prevents the child from being invoked and leaves `native-sample` absent. Any native PASS is a new result and does not rewrite previous failures.

Authorization is accepted only when the callback produces one object whose exact runtime type is Boolean and whose value is true. False means authorization not given; null, strings, or multiple pipeline objects are invalid and block the child. A child callback that leaks a success-stream object before its response is likewise rejected. The real child uses `Invoke-NativeBoundedProcess`, reads its summary file, and constructs one response hashtable containing exit code, summary, and output sizes/digests.

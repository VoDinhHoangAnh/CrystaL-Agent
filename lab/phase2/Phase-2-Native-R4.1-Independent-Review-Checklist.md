# Phase 2 Native R4.1 Independent Review Checklist

## Source behavior

- [ ] Compare R4.1 boundary `initial_checkpoint` and `target_checkpoint` with production `WindowsEventCollector::collect_channel`, `query_filter`, `AgentRuntime::process_event_batches_with_engine`, and `JsonStore::commit_event`.
- [ ] Confirm target is highest independently matched supported record ID, or unchanged starting checkpoint if no matches.
- [ ] Confirm current-run successful query health remains mandatory when checkpoint does not advance.
- [ ] Confirm overshoot is accepted only when exact matching records through the observed final checkpoint are present in raw, normalized, archive, and receipt accounting.
- [ ] Confirm source generation, retained oldest boundary, checkpoint regression, and post-restart cursor checks fail closed.

## Retention

- [ ] Confirm the workload preflight uses native matching event timestamps and does not use arbitrary channel high-water events for its target.
- [ ] Confirm the normalized retention is `max(30, ceil(max_matching_event_age_days))`, capped at the previously authorized lab-only 433 days.
- [ ] Confirm workloads requiring over 433 days stop before starting the Agent sample.
- [ ] Confirm only the process-local `PBRA_NORM_RETENTION_DAYS` override is set and is restored after the run; production configuration defaults and raw retention are unchanged.

## Historical C-3

- [ ] Confirm the exact KIEMTRA04 C-3 root and approved manifest SHA-256.
- [ ] Confirm missing `benchmark_scope` / `live_acceptance` fields are accepted only for legacy summaries pinned to the approved fixture and with no contradictory replay fields.
- [ ] Confirm an overall historical summary FAIL remains intact while a separately passing C-3 repeat-3 sample can be used as historical evidence.
- [ ] Confirm C-3 sample gates, per-channel checkpoint/counts, read-only receipt audit, and full state manifest.
- [ ] Confirm the C-3 summary, sample result, and state hashes are checked after both child success and child failure.

## Operator and tests

- [ ] Verify artifact and source manifests from the ZIP before running scripts.
- [ ] Run the packaged `Test-NativeCheckpointAcceptance.ps1` under PowerShell 7.5+ and capture its actual exit code and assertion summary.
- [ ] Confirm package preflight returns HOLD on test failure and never reaches the operator authorization prompt.
- [ ] Confirm native sample requires exact `RUN-NATIVE-ACCEPTANCE-R4.1` input.
- [ ] On KIEMTRA04, run one sample only, preserve all output on PASS/HOLD/FAIL, and independently review the summary.
- [ ] Confirm R3, A-2, and C-1 historical failures were not altered.

## Current known limitation

The development workspace cannot access KIEMTRA04 and has no runnable PowerShell 7.5+ executable. The R4.1 automated PowerShell suite and native sample remain NOT RUN here; the operator script enforces the regression suite as a live preflight gate.

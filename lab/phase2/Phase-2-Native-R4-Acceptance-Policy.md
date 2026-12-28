# Phase 2 Native R4 Acceptance Policy

Status: **archive-ownership/fresh-state architecture approved in principle; R4.1 execution gates remain pending**.

## Preserved historical result

R3 copied C-3 state beneath a different Agent data path. Archive `.scope` ownership is bound to the canonical ArchiveJournal control directory. The copied `Auth.log.scope`, `Network.log.scope`, and `Sysmon.log.scope` remained bound to the original path, so the R3 run correctly encountered an archive ownership failure. R3 remains FAIL. C-3 remains read-only historical evidence and is not used to seed R4.1 state.

## Starting condition

R4.1 creates a unique empty Agent state directory beneath the native run root. The unchanged production Agent creates `pbra.json`, archive control state, scope files, checkpoints, and receipts at that exact path. The native initial and post-restart runs use that same absolute `PBRA_DATA_DIR`. The probe allows absent state only on the initial invocation and requires parseable state after restart.

The approved C-3 sample result must independently PASS its C-3 repeat-3 event-loss, checkpoint, archive, and recovery gates. The overall legacy benchmark summary may remain FAIL because another sample (including historical A-2) failed. Missing legacy `benchmark_scope` or `live_acceptance` fields are accepted only with the exact approved fixture hash and no contradictory replay indicators. R4.1 verifies per-channel C-3 checkpoint and raw/normalized/archive counts, runs the receipt audit read-only, and hashes the historical summary/result/state before and after the native attempt.

## Checkpoint and retention interpretation

The production collector advances a channel checkpoint only through durably archived matching records. Therefore, the target is the highest independently verified matching Record ID in the captured interval. For an empty matching result, the target stays at the initial checkpoint and current-run query health is still required. The event log high-water is a boundary for independent enumeration, not an Agent checkpoint target.

The lab workload preflight reads actual matching event timestamps and computes normalized retention required across the restart. The harness preserves production defaults and may use only the previously authorized lab-local maximum of 433 days. A workload needing more than 433 days is held before sample execution. Accounting, privacy, archive, receipt, source-generation, checkpoint, and recovery gates remain unchanged.

## Explicitly retained failures

No result in this policy alters historical A-2 FAIL, C-1 QFE FAIL, or Native R3 FAIL. A replay result never counts as native Windows Event Log acceptance.

# Phase 2 Native R4.1 Root Cause and Remediation Report

## Verdict

**HOLD** pending execution of the packaged PowerShell 7.5+ regression gate and one authorized native run on KIEMTRA04. The historical R3 FAIL, A-2 FAIL, and C-1 QFE FAIL remain preserved. No inventory, lifecycle, QFE, replay A/B/C, or production Agent/Engine behavior was changed.

## Confirmed root causes and corrections

### Checkpoint target

Production `WindowsEventCollector::collect_channel` uses the persisted channel checkpoint in `query_filter`, which selects only the configured Event IDs with Record IDs greater than that checkpoint. `AgentRuntime` commits each matching record with the checkpoint only after durable archive acknowledgement. A successful query with no matching events updates current-run health but does not advance the checkpoint. Therefore, the channel's arbitrary high-water Record ID is not a valid target.

R4.1 builds the target from independently verified matching records: the greatest matching Record ID in the captured interval, or the unchanged starting checkpoint when the interval is empty. The production probe still requires healthy current-run query evidence even when the target is unchanged. Independently observed events collected beyond the captured high-water are still included in final raw, normalized, archive, and receipt accounting. Checkpoint regression, source reset, retention gaps, missing/modified/extra records, and unaccounted overshoot remain rejected.

For fresh state, the actual Agent checkpoint is 0. Independent source enumeration begins at `max(0, oldest retained Record ID - 1)`. This permits exact accounting of the currently retained workload without claiming that events removed before the source's oldest retained record exist. Post-restart enumeration starts at the actual persisted checkpoint.

### Normalized retention

The previous harness fixed `PBRA_NORM_RETENTION_DAYS=30`, while the previously approved lab workload was measured with a 433-day lab-only override. R4.1 reads matching native event timestamps during a bounded read-only preflight and computes the minimum retention needed to keep the normalized workload across restart. The value is at least the 30-day production default and cannot exceed the previously authorized 433-day lab maximum. If the observed workload needs more than 433 days, preflight holds before an acceptance sample starts. Raw retention and production defaults are unchanged.

### Historical C-3 evidence

The operator now uses the exact C-3 evidence root supplied for KIEMTRA04 and the pinned approved manifest SHA-256. Missing legacy `benchmark_scope` and `live_acceptance` fields are accepted only with the exact fixture hash and no contradictory replay markers. An overall legacy summary verdict of FAIL is preserved and may be accepted as C-3 provenance only when the separate C-3 repeat-3 sample passes its event-loss, checkpoint, archive, and recovery gates. The persisted state checkpoint is cross-checked against per-channel C-3 results, and the receipt auditor independently verifies historical receipts. The summary, sample result, and entire state directory are hashed before and after the native attempt.

## Automated checks

| Check | Result |
|---|---|
| Native probe example tests | **PASS, 7/7**; `cargo test --locked --example phase2_native_acceptance_probe -j 1` |
| Native probe release build | **PASS**; `cargo build --locked --release --example phase2_native_acceptance_probe -j 1` |
| Rust formatting | **PASS**; `cargo fmt --all -- --check` |
| Native probe Clippy | **PASS**; `cargo clippy --locked --example phase2_native_acceptance_probe -j 1 -- -D warnings` |
| PowerShell syntax parser on development host | **PASS, syntax-only, 7 files** under Windows PowerShell 5.1; not an execution test |
| Node receipt auditor syntax | **PASS**; `node --check AegisPulse-Engine/tools/receipt-audit.mjs` |
| `git diff --check` | **PASS**; line-ending normalization notices only |
| PowerShell 7.5+ harness regressions | **NOT RUN**; no executable PowerShell 7.5 runtime is available on the development host. The packaged operator script makes this a mandatory preflight gate and refuses to start live acceptance if it fails. |
| KIEMTRA04 native acceptance | **NOT RUN**; development host cannot access the approved VM. |
| R4.1 artifact/source manifests | **PASS, 22/22 artifacts and 9/9 source files**; hashes verified from ZIP contents and source manifest |

Only tests actually run are reported as executed. The operator regression gate must emit the expected assertion summary and exit 0 before the script offers the live-acceptance authorization prompt.

## Operator execution

See `Phase-2-Final-Native-Acceptance-Runbook.md`. It uses one PowerShell command block, fixed approved paths, package/source checksum verification, the regression gate, C-3 read-only verification, workload/retention preflight, and then asks for the exact R4.1 authorization phrase. It writes a sanitized preflight summary and the final native summary under a unique lab run folder.

## Independent self-review checklist

- [ ] Confirm target checkpoint is derived only from matching event records or preserved starting checkpoint for empty results.
- [ ] Confirm current-run health/query success is required even for zero matches.
- [ ] Confirm no matching Event Log records are ignored: source generation, query bounds, final interval accounting, and receipt audit are retained.
- [ ] Confirm normalized retention is computed from actual matching timestamps and capped at the explicitly authorized lab maximum of 433 days.
- [ ] Confirm C-3 exact root and manifest hash; verify legacy summary compatibility and reject replay evidence.
- [ ] Confirm C-3 result gates, channel checkpoint/counts, receipts, and post-run immutable evidence hashes.
- [ ] Run the PowerShell 7.5+ regression gate on KIEMTRA04; do not accept syntax parsing in its place.
- [ ] Run the native sample exactly once after the preflight and explicit authorization; preserve HOLD/FAIL evidence.
- [ ] Confirm no historical FAIL was overwritten and no production source or default retention changed.

## Scope and limitations

The approved VM is not connected to this development environment. R4.1 has not been run against actual KIEMTRA04 files, so the exact placement of the pinned C-3 evidence files and the historical JSON field layout remain subject to the operator preflight. Any mismatch produces HOLD/FAIL before the native sample. The PowerShell regression gate is mandatory and remains pending. No Phase 3 or Phase 4 work was started.

# Phase 2 Native Acceptance R4.2 Verification Report

## Verdict

**HOLD.** R4.2 corrects the proven parent/child run-root lifecycle conflict and adds behavioral integration regressions. No native acceptance was run. The PowerShell 7.5+ checkpoint regression suite was not executable on the development host and remains a mandatory VM preflight gate. KIEMTRA04 native acceptance remains pending. Historical A-2 FAIL, C-1 QFE FAIL, and Native R3 FAIL remain unchanged.

## Root cause and remediation

R4.1's parent created an orchestration directory and passed that same existing path as the child's `RunRoot`. `Native-Checkpoint-Acceptance.ps1` correctly rejects an existing run root to preserve evidence. R4.2 now creates a unique orchestration/preflight root and passes a distinct nested `native-sample` path that remains absent until the child starts. The parent checks absence before preflight, before authorization, and the child retains its fail-closed existing-root guard. The child alone creates `native-sample`; production Agent creates its state beneath that root. Initial collection and post-restart continue to use one identical absolute state directory.

Historical C-3 validation now requires exactly one `C`/repeat-3 row in `runtime-abc.json`, and that row must PASS. The separate `C-3-result.json` must also PASS and retain the event-loss, checkpoint, archive, and recovery gates, plus per-channel checkpoint and raw/normalized/archive equality. Summary-level historical FAIL remains read-only and is preserved. Replay indicators remain rejected; C-3 state, summary, result, and receipt evidence are hashed/verified and checked for continuity after a child attempt.

R4.1 behavior remains intact: target checkpoint derives from matching records, a zero-match channel keeps its checkpoint while requiring current-run query success, normalized retention is workload-derived up to the approved 433-day lab-only maximum, and fresh state/archive ownership are retained. No Agent/Engine production source, defaults, or thresholds changed.

## Verification performed

| Gate | Result | Evidence |
|---|---|---|
| Native probe Rust unit tests | **PASS, 7/7** | `cargo test --locked --example phase2_native_acceptance_probe -j 1` |
| Rust formatting | **PASS** | `cargo fmt --all -- --check` |
| Native probe Clippy | **PASS** | `cargo clippy --locked --example phase2_native_acceptance_probe -j 1 -- -D warnings` |
| Native probe release build | **PASS** | `cargo build --locked --release --example phase2_native_acceptance_probe -j 1`; artifact hash remains pinned to R4.1 `d07f3f2c…3497daf`. |
| Parent/child integration behavior | **PASS, 24 assertions** | Executed the exact integration test body under Windows PowerShell 5.1 with only the 7.5 version guard removed and `ConvertFrom-Json -AsHashtable` adapted to the older runtime. Covered child PASS/FAIL/HOLD, child-root absence before callback, final summary, history verifier, preflight HOLD, and preservation of a pre-existing child directory. This compatibility execution is not represented as PowerShell 7.5 execution. |
| PowerShell 7.5+ full checkpoint regression | **NOT RUN** | Development host has Windows PowerShell 5.1 and a `pwsh.exe` application-execution alias stub; no actual PowerShell 7.5 runtime is installed. The packaged operator runs this as a hard gate before offering authorization. |
| C-3 helper sample-count assertions | **NOT RUN** | Included in the PowerShell 7.5 checkpoint regression script; no actual PS 7.5 runtime available. |
| Windows native Event Log and acceptance | **NOT RUN** | KIEMTRA04 is external and not accessible from this workspace. |
| Previously accepted Inventory/lifecycle/QFE/replay samples | **Preserved; not rerun** | No related source was changed. |
| Production Agent and Engine changes | **None** | Changes are limited to native acceptance harness, tests, and documentation. |
| `git diff --check` | **PASS** | Exit code 0; only existing line-ending normalization notices. |
| R4.2 package artifact manifest | **PASS, 26/26** | Re-extracted ZIP and verified each file SHA-256 against `Artifact-SHA256.txt`. |
| R4.2 package source manifest | **PASS, 11/11** | Re-extracted ZIP and verified each file SHA-256 against `Source-SHA256.txt`. |
| R4.2 preparation sidecar | **PASS** | ZIP SHA-256 matches `Preparation-SHA256-R4.2.txt`. |

The official R4.2 operator requires PowerShell 7.5+, verifies ZIP and all internal artifact/source hashes, executes `Test-NativeCheckpointAcceptance.ps1` and `Test-NativeOrchestrationIntegration.ps1`, validates exact C-3 and current workload/retention, then requests `RUN-NATIVE-ACCEPTANCE-R4.2`. If any gate fails or holds, the native child is not started. The native run itself is not automatically authorized by this report.

## Changed files for R4.2

- `lab/phase2/Native-Final-Acceptance-R4.ps1`: separate orchestration and child roots, exact C-3 summary sample check, execute both regression scripts, and safely diagnose early failures before dependencies load.
- `lab/phase2/Native-Orchestration-Policy.ps1`: parent orchestration contract and final summary decision path.
- `lab/phase2/Native-Checkpoint-Policy.ps1`: exact-one C-3 summary sample validator.
- `lab/phase2/Test-NativeCheckpointAcceptance.ps1`: R4.2 version references, C-3 exact-sample positive/negative cases, syntax gate for integration components.
- `lab/phase2/Test-NativeOrchestrationIntegration.ps1`: callback-based full orchestration integration cases for PASS/FAIL/HOLD and blocked/pre-existing roots.
- `lab/phase2/Phase-2-Final-Native-Acceptance-Runbook.md`: one fresh-session command block and R4.2 workflow.
- `lab/phase2/Phase-2-Native-R4.2-Verification-Report.md`: this report.

## Remaining gates

1. Verify R4.2 package and sidecar hashes on KIEMTRA04.
2. Run the mandatory PowerShell 7.5+ checkpoint and integration regression gates.
3. Complete read-only C-3, receipt, source, and workload/retention preflight.
4. Only after all gates pass, explicitly authorize and execute exactly one fresh-state native sample.
5. Independently review the resulting summary and evidence. Until then Phase 2 stays HOLD; PR #2 must not be merged.

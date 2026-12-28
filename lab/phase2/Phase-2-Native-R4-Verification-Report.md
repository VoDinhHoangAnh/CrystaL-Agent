# Phase 2 Native Acceptance R4 Verification Report

## Verdict

**HOLD.** The R4 harness remediation is prepared, but its PowerShell 7.5 regression suite and KIEMTRA04 live acceptance were not executed in this environment. R3 remains a historical **FAIL**. The earlier A-2 recovery and C-1 QFE failures remain unchanged.

## Root cause

At the reviewed production candidate, `AgentRuntime` configures archive control beneath the Agent data directory. `ArchiveJournal` binds ownership to the canonical control path and records that scope in each `.scope` file. R3 copied a valid C-3 runtime state to a different data path. The copied archive owner therefore did not match the new canonical path; the archive write failed while the checkpoint remained at 14045. The supplied VM evidence confirms distinct original/copied scope values and unchanged owner files. This is a harness state-preparation defect; the evidence does not establish a production archive ownership defect.

R4 keeps C-3 as read-only historical evidence, creates an empty runtime state directory under the final unique run root, and lets the unchanged Agent initialize its own state there. Both native probe processes use exactly that same absolute directory. This changes the starting condition from C-3 checkpoint continuation to a new checkpoint window beginning at each source's `oldest_record - 1`. That policy change is explicitly marked proposed and requires independent review before live execution.

## Remediation

- Removed copied-state continuation from the native run design.
- Added strict fresh-state and post-restart state validation to the native probe.
- Added checkpoint, source cursor, and archive ownership continuity checks.
- Added a bounded, privacy-safe C-3 state manifest and checks that C-3 state, summary, and sample result remain unchanged after either PASS or failure.
- Corrected the Start-Job JSON mock to use `ConvertFrom-Json -AsHashtable -DateKind String` and retained strict production type checks.
- Added R4 operator orchestration, a single-block runbook, and a proposed acceptance-policy note.
- No Agent or Inventory Engine production source was changed.

## Verification performed

| Gate | Result | Evidence |
|---|---|---|
| Rust native probe example tests | PASS, 6/6 | `cargo test --locked --example phase2_native_acceptance_probe -j 1` |
| Rust native probe release build | PASS | `cargo build --locked --release --example phase2_native_acceptance_probe -j 1` |
| PowerShell syntax parse | PASS, syntax-only | Windows PowerShell 5.1 parser reported zero parse errors in seven harness scripts. This does not establish PowerShell 7.5 execution compatibility. |
| PowerShell 7.5+ parsing and regression suite | NOT RUN | `pwsh.exe` resolves to a WindowsApps stub that cannot be executed. The R4 suite was not run under unsupported Windows PowerShell 5.1. |
| R4 PowerShell regression suite | NOT RUN | Requires PowerShell 7.5+; no compatible executable available. |
| KIEMTRA04 R4 native acceptance | NOT RUN | This development host has no access to the approved VM. |
| Historical C-3 integrity after R4 | NOT RUN | Must be checked on KIEMTRA04 by the packaged script. |
| Inventory, lifecycle, QFE, replay A/B/C | PRESERVED | Not rerun; no changes were made to those implementations or their prior evidence. |
| Packaged artifact/source manifests | PASS, 19/19 and 9/9 | ZIP entries and every manifest digest were checked against the packaged bytes. |
| Node receipt auditor syntax | PASS | `node --check AegisPulse-Engine/tools/receipt-audit.mjs` |
| `git diff --check` | PASS | Completed; only line-ending normalization warnings were emitted for existing PowerShell working files. |

The release probe binary is built from the current unchanged-candidate harness source. It is a native-acceptance probe, not a rebuilt production Agent. No live Windows acceptance result is claimed.

## Independent-review checks

1. Review `Phase-2-Native-R4-Acceptance-Policy.md` and approve or reject the fresh-state starting condition before running the sample.
2. Verify package and source manifests.
3. Inspect the R4 script's single state path across both collector process invocations and C-3 read-only hash checks.
4. Run the PowerShell 7.5+ regression suite in a supported environment.
5. On KIEMTRA04, run exactly one R4 attempt after review; retain its summary and all phase outputs, including a failure.
6. Do not replace the R3 failure or earlier historical failures with the new result.

## Changed files in this remediation package

The package contains the native acceptance probe source and release executable, native harness policy/orchestrator/test, the R4 one-shot operator script, runbook, proposed acceptance policy, and this report. It also retains the reviewed R3 dependency scripts and receipt audit code. Workspace changes outside this R4 package, including unrelated brute-force scripts and existing QFE harness edits, are not represented as R4 changes.

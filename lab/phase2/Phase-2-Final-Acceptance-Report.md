# CrystaL Agent Phase 2 Final Acceptance Report

## Final verdict

**PASS — Phase 2 accepted.** The approved Windows VM operator reports that the R4.3 Native Windows Event Log acceptance passed. The acceptance evidence is recorded as a new sample and does not replace any historical FAIL.

## Final Native R4.3 evidence

| Gate | Operator-reported result |
|---|---:|
| Native process exit code | 0 |
| Native verdict | PASS |
| `acceptance_sample` | true |
| Regression gate | PASS |
| Historical C-3 integrity | PASS |
| Initial native event accounting | 331 events verified |
| Checkpoint continuity | PASS |
| Archive accounting | PASS |
| Receipt audit | PASS |
| Restart recovery | PASS |

Operator-reported final summary SHA-256: `1fc01aa6ad37839a7dc67796a2fa663aab50d4a6b39c48d66512a1bcd7540160`.

The raw final summary was not present in the development workspace at report preparation time. Its result and SHA-256 are recorded as operator-provided evidence; this report does not claim to have locally re-hashed that JSON.

## Previously accepted Phase 2 evidence

The following VM results remain part of the accepted Phase 2 record and were not rerun for this finalization:

- Inventory: 97/97 identified software records matched, 124/124 scoped Registry registrations corroborated, 27/27 unresolved registrations matched, and 3/3 QFE records matched.
- Controlled Registry lifecycle: baseline, install, upgrade, and removal passed.
- Real benign software lifecycle: SumatraPDF 3.6 install, upgrade to 3.6.1, and uninstall passed.
- QFE reliability: idle 3/3 and concurrent 3/3 passed.
- Deterministic replay A/B/C: 9/9 passed; concurrent overhead was -1.32337779030025%.
- Official replay smoke: 4/4 passed. QFE idle and concurrent samples were 3/3 each, with no QFE timeout in the later accepted samples. Recorded medians were baseline 15109.8886 ms, candidate 15173.4298 ms, and concurrent 14972.628 ms.
- SQLite integrity, history, replay, archive and checkpoint evidence were reported passing in their respective acceptance runs.

## Historical native remediation record

The intermediate remediation reports and review checklists were consolidated and archived outside the repository. Their outcomes remain part of the acceptance history:

- Native R3 **FAIL**: the harness copied C-3 state beneath a different canonical archive-control path. Archive ownership scopes correctly rejected the copy; the checkpoint remained at 14045. This was a state-preparation defect, not evidence of a production ownership defect.
- R3 query-row handling was corrected for deserialized `IDictionary`/`Hashtable` records. Its regression also fixed JSON date handling with `ConvertFrom-Json -AsHashtable -DateKind String`; those historical diagnostic and test results remain archived.
- R4.1 corrected the harness target checkpoint to the highest independently verified matching Record ID, retained the checkpoint on zero matches while requiring current-run query success, and derived normalized retention from the bounded workload preflight, capped at the approved lab-only 433 days.
- R4.2 separated parent orchestration and child run roots while preserving the child's no-overwrite guard and one production-created state path across initial collection and restart.
- R4.3 required exactly one Boolean authorization result, isolated bounded child stdout/stderr/exit status, and verified all four historical C-3 gates in both the summary sample and result. The final live R4.3 sample passed; the earlier R4.3 preparation report's HOLD describes its pre-live state and is not the final verdict.
- The accepted operator script pins the R4.3 ZIP and sidecar. The checkpoint regression checks the emitted `read-only-workload-preflight.json` evidence path rather than the stale token that was not present in the operator script.

All prior A-2 runtime, C-1 QFE, and Native R3 FAIL results remain preserved. A later passing sample does not rewrite them.

The strict full-coverage inventory policy remains separately HOLD because some registrations have unresolved identity and Registry KB sources can be verified empty. Phase 2 software inventory acceptance uses the previously reviewed `scoped-inventory-v1` policy; snapshot completeness was not rewritten to true and unresolved records were not converted into removal or vulnerability evidence.

## Historical failures preserved

- Original native runtime A-2: FAIL (`Security` query failure/recovery evidence); root cause remains inconclusive.
- Earlier replay/concurrent sample C-1: FAIL (`windows_qfe` timeout).
- Native R3: FAIL (`Security` archive error and checkpoint did not advance).

These records remain unchanged. Later passing samples and final Native R4.3 acceptance do not alter their verdicts.

## Candidate and harness integrity

- Candidate production source revision accepted for Phase 2: `e981e31d94cafeae5d4cd43799ec92251ae991b7`.
- R4.3 preparation ZIP SHA-256: `42a9f9c028cde4213d4b12e3c199fa2c06ca8a144edf5a6832264c46e1cea976`.
- R4.3 package manifest verification: 28/28 artifact hashes and 11/11 source hashes passed; all packaged source files matched this candidate working tree.
- Native Probe binary SHA-256: `d07f3f2ccdda903c6fcd03f1177af5752b4af6708aa4d11dc8de316da3497daf` (unchanged).
- R4.3 targeted source checks: PowerShell parser passed for seven scripts; the development-host integration compatibility run passed 44 assertions. The operator-reported VM regression gate passed on the approved Windows environment.
- No production changes were made after the accepted production candidate. Finalization is documentation and harness-only.

## Merge record

PR #2 was merged after final native acceptance. Candidate commit: `58c4182937c2bd8a01ff0efa7418607ba8cf759c`. Merge commit and verified `main` revision: `a554a467c7c0670d4969f463b86d6b1b76438389`. No raw Event Log XML, inventory export, runtime database, credential, or private VM state is included in source control.

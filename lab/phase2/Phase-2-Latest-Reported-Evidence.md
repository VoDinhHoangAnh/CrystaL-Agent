# Phase 2 — Latest Operator-Reported Evidence

The following results were supplied in the latest Windows VM acceptance request. They are preserved here as reported results; the raw VM output and its manifest were not attached to this workspace and were not re-executed or independently re-hashed here.

| Gate | Reported result |
|---|---:|
| Software Inventory Collector | PASS (prior live acceptance) |
| Inventory Engine | PASS (prior live acceptance) |
| Controlled Registry lifecycle | PASS |
| SumatraPDF 3.6 → 3.6.1 → uninstall lifecycle | PASS |
| Official replay smoke | 4/4 PASS |
| QFE idle | 3/3 PASS |
| QFE concurrent | 3/3 PASS |
| Deterministic replay A/B/C | 9/9 PASS |
| Fixture integrity and replay recovery | PASS |
| Concurrent inventory validations | 3/3 PASS |
| QFE timeout in new samples | 0 |
| Baseline median | 15109.8886 ms |
| Candidate median | 15173.4298 ms |
| Concurrent median | 14972.628 ms |
| Concurrent overhead | -1.32337779030025% |

These results do not replace or alter any historical failures:

- Original runtime A/B/C: overall FAIL; baseline A was 2/3 because A-2 reported Security `query_failed`; candidate B was 3/3 and concurrent C was 3/3.
- Earlier deterministic replay A/B/C after QFE remediation: overall FAIL; A was 3/3, B was 3/3, C was 2/3 because C-1 reported `windows_qfe` `qfe_timeout`.
- Historical native A-2 recovery: FAIL/inconclusive as to root cause.
- Historical QFE C-1: FAIL.

The current reported replay 9/9 and QFE 6/6 successes remain separate later samples. The inventory and lifecycle results above are also preserved and are not scheduled for rerun. None of these results proves native Windows Event Log acceptance. Do not rerun these completed QFE, lifecycle, or replay benchmark samples because of harness-only changes unless an independent reviewer determines that a change invalidates the pinned workload or artifacts.

## Final Native R4.3 acceptance

The operator reports that the R4.3 native acceptance completed on the approved Windows VM with native exit code 0, verdict PASS, `acceptance_sample=true`, regression gate PASS, historical C-3 integrity PASS, 331 initial native events verified, and checkpoint, archive, receipt audit, and restart gates PASS.

Operator-reported `native-acceptance-summary.json` SHA-256: `1fc01aa6ad37839a7dc67796a2fa663aab50d4a6b39c48d66512a1bcd7540160`.

The raw summary JSON was not attached to this development workspace, so this register preserves the operator-reported digest and result without claiming a local re-hash. The R4.3 preparation ZIP and its internal artifact/source manifests were independently rechecked against this candidate: ZIP SHA-256 `42a9f9c028cde4213d4b12e3c199fa2c06ca8a144edf5a6832264c46e1cea976`, 28/28 artifact files, and 11/11 source files. The production Native Probe binary remains SHA-256 `d07f3f2ccdda903c6fcd03f1177af5752b4af6708aa4d11dc8de316da3497daf`.

Final native PASS is a new sample. It does not erase the historical A-2 runtime FAIL, C-1 QFE FAIL, or Native R3 FAIL. Phase 2 is accepted on the combined previously accepted inventory, lifecycle, QFE, replay, and final native evidence. The strict inventory coverage HOLD remains recorded separately; the approved scoped-inventory-v1 acceptance is retained.

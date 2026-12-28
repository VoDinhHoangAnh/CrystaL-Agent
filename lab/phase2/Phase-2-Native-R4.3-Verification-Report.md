# Phase 2 Native Acceptance R4.3 Verification Report

## Verdict

**HOLD.** R4.3 hardens only PowerShell authorization and child-result orchestration, and expands C-3 gate validation. Native acceptance did not run. The official PowerShell 7.5+ checkpoint regression and actual bounded-child-process regression remain mandatory on KIEMTRA04. Historical A-2 FAIL, C-1 QFE FAIL, and Native R3 FAIL remain preserved. PR #2 is not merged.

## Changes

1. `AuthorizationRunner` uses `Write-Host` for the operator notice and returns one Boolean. Orchestration captures all callback output in an array and proceeds only if exactly one object has runtime type `[bool]` and value `$true`. False is rejected as authorization not given; null, strings, and zero/multiple outputs are invalid and cannot start the child.
2. `ChildRunner` calls the existing `Invoke-NativeBoundedProcess` with a bounded 30-minute outer watchdog, leaving its existing phase/query/receipt timeouts in force. Exit code, stdout, and stderr are captured independently. Raw streams do not enter the parent result or final summary; the child callback returns exactly one validated six-key hashtable with exit code, parsed child summary, output byte counts, and SHA-256 digests. Extra keys, wrong types, zero/multiple objects, and callback stream noise are rejected.
3. C-3 summary validation requires exactly one C/repeat-3 row, PASS verdict, and explicit PASS values for `event_loss`, `checkpoint`, `archive`, and `recovery`. The same four explicit gates are required in `C-3-result.json`. Historical overall FAIL remains read-only and unchanged.
4. Integration tests exercise valid and invalid authorization, multiple callback outputs, child PASS/FAIL/HOLD, callback stdout noise, child blocking, final summaries, C-3 gates, and hash-separated child streams. On PowerShell 7+, the suite also executes a real bounded subprocess that writes distinct stdout and stderr and validates the single response hashtable.

No production Agent, Engine, native probe binary, checkpoint logic, retention behavior, thresholds, or historical evidence changed.

## Verification performed

| Gate | Result | Evidence |
|---|---|---|
| PowerShell parser | **PASS, 7 files** | Windows PowerShell 5.1 parser accepted parent, orchestration, checkpoint policy/acceptance, diagnostics, and both test scripts. Syntax only. |
| Orchestration/C-3 integration compatibility run | **PASS, 44 assertions** | Executed under Windows PowerShell 5.1 with only the 7.5 guard removed, `ConvertFrom-Json -AsHashtable` adapted, and SHA-256 helper adapted for .NET Framework. Covered valid Boolean confirmation; false/null/string/multiple outputs; child PASS/FAIL/HOLD; child output noise rejection; one valid child result hashtable and extra-key rejection; all four C-3 gates in summary and result; and historical overall FAIL preservation. This is not a PowerShell 7.5 result. |
| Real bounded-process subprocess case | **NOT RUN** | Test is conditional on PowerShell 7+ because the existing runner uses .NET `ProcessStartInfo.ArgumentList`; no actual PowerShell 7 runtime is installed on the development host. Included in the required VM regression. |
| Full PowerShell 7.5 checkpoint regression | **NOT RUN** | No actual PowerShell 7.5 installation is available on the development host. The packaged operator runs this hard gate before offering authorization. |
| Native KIEMTRA04 acceptance | **NOT RUN** | External VM unavailable from this workspace. |
| Inventory/lifecycle/QFE/replay and unrelated Rust tests | **NOT RUN** | Explicitly excluded by scope; accepted evidence remains unchanged. |
| Native probe binary | **Preserved unchanged** | R4.2 reviewed binary reused; production probe not rebuilt. |
| `git diff --check` | **PASS** | No whitespace errors; existing line-ending normalization notices only. |
| R4.3 artifact manifest | **PASS, 28/28** | ZIP re-extracted and every artifact hash verified. |
| R4.3 source manifest | **PASS, 11/11** | ZIP re-extracted and every source hash verified. |
| R4.3 preparation sidecar | **PASS** | ZIP SHA-256 matches `Preparation-SHA256-R4.3.txt`. |

## Required VM gates

Use the single PowerShell block in `Phase-2-Final-Native-Acceptance-Runbook.md`. It verifies the R4.3 ZIP and internal manifests, runs both PowerShell 7.5+ regression scripts, validates historical C-3 and read-only workload/retention preflight, then requires the exact R4.3 authorization phrase. Invalid authorization must leave the child unstarted. Only a successful bounded child response and preserved historical C-3 integrity can produce a parent PASS.

Until the actual VM gates pass and independent review confirms the evidence, Phase 2 remains HOLD. Do not merge PR #2.

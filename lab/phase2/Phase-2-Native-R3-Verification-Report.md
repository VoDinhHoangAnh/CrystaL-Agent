# Phase 2 Native Acceptance R3 Verification Report

## Status

Verdict: **HOLD**. This is a harness-only remediation. It does not constitute native acceptance and does not change any historic PASS, FAIL, or HOLD result. No Inventory, QFE, lifecycle, or A/B/C benchmark was rerun. No production Agent or Engine source was changed, and the approved C-3 state was not modified.

## Root cause

`Invoke-NativeEventQuery` runs `Get-WinEvent` in a PowerShell job and returns rows as dictionaries with lowercase keys. `Receive-Job` preserves these as `System.Collections.Hashtable` values. `Get-NativeRecords` treated each row as an object with `PSObject.Properties` and fell back to EventLogRecord properties. A hashtable exposes the expected values through keys, not properties, so strict mode raised `PropertyNotFoundStrict` on `.RecordId` before `initial-boundary.json` could be written.

## Remediation

- `Get-NativeRecords` accepts dictionary rows only and reads the six exact keys: `record_id`, `event_id`, `channel`, `provider`, `time_created`, and `xml`.
- It rejects missing or extra keys, unsupported value types, invalid intervals, mismatched channel/provider/XML identity, malformed time or XML, out-of-range IDs, duplicate Record IDs, and resource-limit overflow. It does not fall back to `EventLogRecord` properties.
- XML identity and canonical content digest remain part of the existing acceptance checks.
- The regression harness now uses real `Start-Job` serialization/deserialization of JSON-backed dictionaries and includes zero, one, multiple, malformed, missing-key, duplicate-ID, channel-mismatch, provider-mismatch, and extra-key cases.
- Runbook exception summaries include only stage, exception type, error ID, source line, and source filename. They omit exception messages and event content.
- The runbook imports `Lab-Common.ps1` before its first helper call, assigns `selected.state_sha256` from the verified state manifest, compares the approved host case-insensitively, and retains the live native C-run summary/result discovery predicates.

## Verification performed

- Windows PowerShell 5.1 parser: **PASS**, zero syntax errors in `Native-Checkpoint-Policy.ps1`, `Native-Checkpoint-Acceptance.ps1`, `Runtime-Diagnostics.ps1`, and `Test-NativeCheckpointAcceptance.ps1`.
- Embedded PowerShell runbook block: **PASS**, 169 lines parsed with zero syntax errors.
- Windows Event Log read-only exercise: **PASS**. The updated `Get-NativeRecords` function queried the real System channel over a bounded 500-Record-ID interval for supported IDs 7036 and 7045. The query completed with zero matching records. This is a real System query, not an acceptance sample.
- Job serialization shape: **PASS**. A real System event was projected to the six-field dictionary contract, passed through `Start-Job`/`Receive-Job`, and returned as `System.Collections.Hashtable` with all six required keys. The diagnostic output did not include event XML.
- `git diff --check`: **PASS** (only Git line-ending notices on existing edited files).
- `node --check AegisPulse-Engine/tools/receipt-audit.mjs`: **PASS**.
- Native R3 regression script execution: **NOT RUN**. This environment has Windows PowerShell 5.1 but no runnable PowerShell 7.5 executable. The test script declares `#Requires -Version 7.5`; it was not bypassed. In particular, the synthetic Start-Job regression cases have only been syntax-checked here and require execution under PowerShell 7.5 before native acceptance.

## Remaining gates

1. Execute `Test-NativeCheckpointAcceptance.ps1` under PowerShell 7.5+ and preserve its complete sanitized output. It must exercise the Hashtable round-trip and all listed negative cases.
2. Independently verify the R3 ZIP and manifests.
3. Only after those checks, run the native acceptance once on KIEMTRA04 using the existing, unchanged C-3 state. Preserve the previous HOLD and every historical failure.

No native acceptance run was started from this development host.

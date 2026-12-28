# R4.3 Independent Review Checklist

- [ ] Verify ZIP SHA-256 and all artifact/source manifest rows.
- [ ] Confirm authorization emits exactly one Boolean true; false, null, string, and multiple output objects block child invocation.
- [ ] Confirm child launch uses `Invoke-NativeBoundedProcess`; stdout, stderr and exit code are captured separately and only hashes/byte counts reach the summary.
- [ ] Run PowerShell 7.5+ integration test, including the real bounded subprocess case.
- [ ] Run full PowerShell 7.5+ checkpoint regression and verify four C-3 gates in both summary sample and result.
- [ ] Verify exactly one C/repeat-3 PASS sample and preserve overall historical FAIL without modification.
- [ ] Verify child PASS, FAIL, HOLD, stream noise, invalid result, and authorization rejection cases.
- [ ] Preserve native probe binary hash and all prior accepted and failed evidence.
- [ ] Keep Phase 2 HOLD and PR #2 unmerged until actual KIEMTRA04 native acceptance and independent review pass.

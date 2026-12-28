# R4.2 Independent Review Checklist

- [ ] Verify the SHA-256 in `Preparation-SHA256-R4.2.txt` against the ZIP.
- [ ] Verify every row in `Artifact-SHA256.txt` and `Source-SHA256.txt`.
- [ ] Confirm parent creates only the orchestration root and that `native-sample` is absent until the child callback.
- [ ] Confirm the child existing-RunRoot rejection remains enabled.
- [ ] Execute the integration suite under PowerShell 7.5+ and verify child PASS, FAIL, HOLD, blocked preflight, and pre-existing-root preservation cases.
- [ ] Execute the full checkpoint suite under PowerShell 7.5+ on KIEMTRA04, including native System metadata/query assertions and exact-one C-3 sample tests.
- [ ] Verify the pinned C-3 sample is exactly one C/3 PASS and the separate C-3 result passes event-loss, checkpoint, archive, recovery, and per-channel accounting checks while the summary-level historical FAIL remains unchanged.
- [ ] Verify the native workload/retention preflight and approved 433-day maximum before authorizing any live sample.
- [ ] If and only if all prior gates pass, authorize one native test and verify one absolute state directory is used for initial and post-restart stages.
- [ ] Confirm no production Agent/Engine source, defaults, thresholds, historical evidence, or previous accepted samples changed.
- [ ] Keep Phase 2 HOLD and PR #2 unmerged until native acceptance passes and independent review is complete.

# Separate finding: Windows service masks fatal runtime errors

Status: confirmed by source inspection; outside the requested R2 privacy remediation implementation.

`src/Service/WindowsServiceManager.rs:30` constructs all statuses with `ServiceExitCode::Win32(0)`. At line 65, the service discards the result of `Agent::run_until`, then reports Stopped using that same success code. Therefore a fatal storage/runtime failure can be reported to SCM as a successful service stop. No live service or production telemetry was used to reproduce this.

R2 now contains event-level privacy failures and keeps independent sources running. Fatal writer errors still terminate `run_until` under the R1 contract. The SCM wrapper can still mask that fatal result; it was deliberately left unchanged in this remediation.

Proposed separate, narrow change:

1. Capture `run_until`'s result in the service entry point.
2. Use success only for orderly stop/shutdown; map fatal initialization/runtime failure to a documented nonzero service-specific exit code when reporting Stopped.
3. Emit only a fixed diagnostic code, never raw event payload, collector stderr or unfiltered error text.
4. Keep stop-control handling, checkpoints/wait hints and writer poison semantics unchanged.
5. Unit-test result-to-exit-code mapping and then perform explicit synthetic SCM acceptance for orderly stop and injected runtime/storage failure. Review SCM recovery-policy behavior separately before enabling automatic restarts.

No SCM change, service installation, restart or recovery-policy mutation was performed in R2 Round 2.

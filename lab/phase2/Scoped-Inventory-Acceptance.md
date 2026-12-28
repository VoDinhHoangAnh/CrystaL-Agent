# Scoped Inventory Acceptance v1

The default `strict` policy still requires complete applicable sources, nonempty Registry software views and positive independently matched Registry KB evidence. The separate `scoped-inventory-v1` policy evaluates a specifically approved Windows workload. It changes no snapshot status, package identity, SQLite schema or removal decision. The scoped verdict does not imply full Windows software or update coverage.

The reference must be a fresh schema v3 export and a hash-pinned `coverage.json` from the updated independent comparator. The report binds to the Agent, snapshot ID and payload digest. The lab operator independently reviews the report, reference export, binary identities and stable event fixture before pinning the hashes. Reports from the earlier kit do not contain the scoped evidence required by v1.

Each applicable Registry view must have stable before/after enumeration, complete Agent enumeration and exact agreement on eligible software and its metadata. The report accounts for the full bounded registration count. The only permitted incomplete metadata is `missing_display_name`. Every unresolved locator and reason must agree with the independent reference and with the exact source error count. Any other error or collection limit is ineligible. Each machine Registry view must have independently verified, exact KB IDs and classifications or verified-empty results. Current-user Registry KB is out of scope. Native QFE must be complete and match a stable, independent, nonempty set of KB IDs exactly. QFE absence says nothing about patch absence.

Use `-InventoryPolicy scoped-inventory-v1` on `Runtime-ABC.ps1` only after explicit review of that policy and the pinned reference. The default invocation still uses strict. Every concurrent sample must validate against the production contract and match the full canonical OS, source, software, unresolved and KB workload. Snapshot IDs must differ, samples must start after the reference ended and have positive duration, and the runtime wrapper still requires actual temporal overlap. It retains three clean runs per configuration, event IDs, checkpoint, receipt and recovery checks, and the 15 s scan wall time, 5 s CPU, 192 MiB working set, 16 MiB export and 20% median runtime-overhead thresholds.

For independent reference review, use Node.js 24 and run the gate before invoking the benchmark. Supply the local packaged contract module, exact reference export and report, and the approved SHA-256 of the report.

~~~powershell
node (Join-Path $Lab 'inventory-benchmark-gate.mjs') $Contract $ReferencePath $CoverageReport $CoverageHash --policy scoped-inventory-v1
~~~

Exit 0 qualifies the supplied reference under the selected policy. Exit 1 rejects invalid artifacts or a sample that violates a required gate. Exit 2 holds incomplete or insufficient evidence. This program validates files and cannot establish that a lab execution took place. Keep the strict coverage verdict, scoped result and actual benchmark result in the review record. Keep raw inventory, event data, SQLite and host details in the protected VM.

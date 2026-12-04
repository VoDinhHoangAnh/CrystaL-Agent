# Final R8/R9 targeted remediation

Branch: `feat/rust-r8-r9-detection-performance`. Entry HEAD matched baseline `95e75e64154c175e2114344019b0210e0b4e5d12`; worktree was clean. Review scope was only Confirmed Findings F-01 through F-04 in `../CrystaL-Rust-Review/R8-R9-INDEPENDENT-REVIEW.md`.

Remediation commit: `f690dab1903af1528498ab41ffdd521d4b55559b` (`fix(detection-storage): resolve R8 R9 independent findings`).

| Finding | Changed function | Regression evidence | Result |
|---|---|---|---|
| F-01 identity correlation | `Detection::{sid,name,analyze,emit}`, private Evidence | `f01_null_sid_success_union_conflicts_and_scope`: NULL-SID failures join real-SID success; mixed matching SID/name support is emitted once, duplicate delivery is ignored, conflicting SIDs and different accounts/domains/hosts/IPs/classes are excluded. `f01_matching_sid_tolerates_missing_names_but_not_conflicting_domains` covers valid SID with incomplete name metadata. `f01_realistic_lockout_is_unresolved_without_sid_binding` preserves realistic 4740 missing domain/IP and requires direct SID support. `f01_restart_and_replay_preserve_bridged_finding_ids` checks committed restart/replay. | PASS, focused synthetic scope |
| F-02 spray complexity | `SprayWindow::expire`, `Detection::analyze` | `f02_spray_reference_counts_expiration_and_rearming` checks duplicate account reference counts, inclusive expiration, rearming, support counts and deterministic replay order. Existing exact-boundary tests pass. Release-only `f02_analysis_cost_at_maximum_bound` checks one spray finding and exact retained counts at 4096/16384 records. | PASS; measured analysis below |
| F-03 recovery capacity | `JsonStore::open_with_policy` | `f03_compact_recovery_capacity_boundary_preserves_evidence_and_reopens`: reduced output capacity one byte below compact size rejects before creating recovery output; main and newer temporary evidence stay byte-identical. Exact-size capacity recovers compactly, removes temporary only after replacement, keeps canary protected, and permits subsequent writer/read-only reopen. Existing recovery, privacy, lock and writer-poisoning tests pass. | PASS, focused synthetic scope |
| F-04 eligibility / case | `Detection::{name,analyze,emit}` | `f04_case_domain_and_eligibility_before_retention` checks ASCII account/domain case variants, original protected output/source values, domain isolation, and unsupported/malformed/unknown-success records not evicting failures. F-01 tests also cover SID conflicts. Existing privacy and bounded-state assertions remain. | PASS, focused synthetic scope |

## Correlation and quality contracts

Evidence retains valid SID and the normalized domain/account name together, referencing the original protected AuthenticationFacts. ASCII case is folded for Windows account/domain and reporting-host comparisons; Unicode spelling and domain aliases are not guessed. Reported host and name-based identity retain protected original spelling. These contracts supersede the earlier report's exact-case grouping and pre-filter retention descriptions. No persisted event model, configuration or schema changes were introduced.

A successful 4624 can combine eligible preceding matching-SID failures with SID-less failures for its exact normalized domain/account, within the same agent, reporting host, source IP and logon class. A success bearing both SID and name supplies the evidence for that join. Explicitly conflicting valid SIDs or known names/domains are excluded. Missing-name SID groups can match compatible SID evidence; when a nameless success encounters multiple conflicting known name groups, those groups remain unresolved. Combined supports sort by source time and durable key, deduplicate, and yield one success observation for each distinct supporting set. Its distinct-account count is one. Stable finding IDs still hash rule ID and ordered source identities; replay of the same retained evidence is deterministic.

4740 remains intentionally conservative: only direct matching valid SIDs join preceding qualifying failure groups on the same agent and host. No SID-to-name binding cache was added. NULL-SID failures plus a real-SID lockout, without a directly matching failure SID, remain unresolved. Caller computer never supplies target domain or source IP. The failure group's IP is reported only as supporting failure evidence, not as an inferred lockout origin. Lockout alone remains insufficient proof of brute force.

Eligibility now precedes the max_events bound: supported code/outcome, reporting host, account identity, supported logon class and remote address must be usable. Lockouts require a valid SID; their source class/IP can remain absent. Eligible newer records can still displace older eligible records at the configured bound, explicitly marking truncation. Unsupported/unknown-outcome events no longer consume that budget.

Spray buckets keep an ordered VecDeque and per-account BTreeMap reference counts. Each expired record is removed once; insert/remove is O(log N), distinct count is O(1). Inclusive millisecond window comparisons, pre-insertion threshold rearming, deterministic evidence ordering, threshold findings and SID/name population separation are preserved. Whole-window support is materialized only when emitting a crossing, rather than on every event.

Residual quality limitations: `LAB` and `lab` are equivalent, but `LAB` and `LAB.EXAMPLE` remain different observed domains. SID-less aliases, Unicode case variants and different spellings for one principal can still inflate spray counts. Merging them without directory/source evidence risks combining different domains or accounts. SID/name populations stay separate for spray counting, so incomplete SID coverage can also reduce detection coverage. These are attack hypotheses, not proof of spraying or compromise. No response action was added. Other bounded rule scans remain; the performance result below is specific to the stated spray distribution.

## Analysis benchmark

The review's referenced source fixture was unavailable in the review workspace. The operator approved reproducing the described worst case: unique 4625 Failure accounts in one agent/host/IP/network-logon bucket, all at one UTC source timestamp inside the 600-second window. Fixtures are constructed before timing; each size uses max_events equal to its record count and otherwise default thresholds. One release analysis call runs per size, with no storage ingestion benchmark. Single samples have no statistical confidence interval and are not a universal throughput guarantee.

| Eligible events | Release analysis latency |
|---:|---:|
| 4096 | 30.009 ms |
| 16384 | 91.8354 ms |

Measured latency growth: **3.060262x for 4x input**. Both cases retained the exact input count, reported no truncation and emitted exactly one spray finding. The final run completed with one benchmark test passed. This measures analysis only; fixture construction and the release build are outside the timed region.

Command: `cargo test --locked --release -j 1 --test detection f02_analysis_cost_at_maximum_bound -- --ignored --nocapture`. Raw output: `R8-R9-final-analysis-benchmark.txt`. The manual benchmark is ignored during ordinary tests and was explicitly executed here. Compared sizes differ by 4x input; the result is a measured growth ratio, not an exact speedup against the unavailable original review fixture.

## Verification and remaining work

All Cargo commands used jobs=1, incremental=0 and `D:\DACN\Agent\BuildCache\CrystaL-Codex`.

- Focused detection: 13 passed; one manual benchmark ignored in that run and executed separately in release mode.
- Focused `--lib Store::JsonFileStore::`: 25 passed; child helper invocations are not double-counted. This includes existing abrupt archive/state recovery, read-only, privacy-boundary and writer-poisoning coverage.
- `cargo check --locked --all-targets -j 1`, `cargo clippy --locked --all-targets -j 1 -- -D warnings`, `cargo fmt --all -- --check` and `git diff --check`: passed.
- Captured check/test outputs: adjacent `R8-R9-final-{detection,storage,check,clippy}.txt`. New tests were added without removing or weakening existing 162-test baseline assertions; the full suite was not rerun.

Recovery now uses the same bounded compact `serialize_state` before opening recovery output, replacing main state, or deleting recoverable temporary state. Privacy sanitization, fsync, atomic replacement, writer locking and fatal commit semantics remain. No storage-engine/dependency change, repeated full storage benchmarks, real authentication failures, host policy changes, push, merge or R10 work occurred. Operator full-suite and final application release verification remain pending; live R6/R7/SCM acceptance remains deferred to R10.

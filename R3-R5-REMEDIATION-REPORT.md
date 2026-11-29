# R3–R5 targeted remediation

Baseline: `ca77bd0d08c836c615a25f8dd6d60feea588a753`, 110 passing tests. Entry HEAD, branch `feat/rust-r3-r5-telemetry-pipeline` and clean worktree verified. Scope: only the 11 requested findings; no reviewer files or dependencies changed.

## Findings and regressions

All tests below passed after remediation. Test names omit their module path and the common `targeted_` prefix.

| Finding | Changed functions | Regression evidence |
|---|---|---|
| R3-F01 | `save_health`, `process_records`, `process_event_batches` | `r3_idle_heartbeat_and_transitions`, `r3_stopped_batch_is_not_healthy`: timestamp-only writes suppressed until 60 seconds; immediate meaningful transitions; cancelled batch cannot publish success |
| R3-F02 | `inspect_source`, `source_generation`, `probe` | `r3_log_denied_preserves_presence`: known presence survives denied log-open; absent, configuration-denied and disabled cases remain distinct |
| R3-F03 | `event_metadata`, `envelope` | `r3_metadata_errors`: typed identity/XML/record errors versus timestamp errors; no message matching |
| R4-F01 | `parse_address`, snapshot `ip`/`prepare` | `r4_scoped_and_equivalent_tcp_rows`: scoped IPv6, duplicate Bound/Listen/TimeWait, null listening remote, conflicting rows and unchanged previous state |
| R4-F02 | `hydrate` | `r4_hydration_reject_is_transactional`: mismatched legacy termination cannot remove or mutate a valid slot/ancestry |
| R4-F03 | `observe`, `unique_pid` | `r4_successor_boundary`, `r4_precise_pid_bounds`: exclusive successor bound, nanosecond precision, old/new parent selection and ambiguous simultaneous evidence; existing delayed/duplicate termination tests retained |
| R4-F04 | `trace_process`, `canonical_guid`, `merge_process_node` | `r4_trace_merges_creation_and_guid_selectors`, `r4_sysmon_trace_read_only`: GUID case/braces and instance selectors; Sysmon 1/3/5 preserve creation, termination and TCP data; state bytes unchanged, canary protected |
| R4-F05 | `SnapshotProgress::tick`/`needs_fresh`, `commit_source`, `run_until`, `reject` | `r4_snapshot_privacy_isolation_and_counting`, `r4_snapshot_archive_retry_and_restart_hold`: network progresses while process held; one count per candidate; unchanged bytes on idle retry; bounded retries, restart hold, baseline acknowledgement and fatal poisoning |
| R5-F01 | `bootstrap`, `append` | `r5_restored_full_sparse_segments`: offline full primary, B in fallback, restored A replay, sparse/multiple segments and reopened writer deduplicate |
| R5-F02 | `own`, `append` | `r5_scope_write_failure_can_fallback`: blocked scope temporary publication permits fallback only with established absence; foreign/corrupt ownership fails closed |
| R5-F03 | `scan`, `bootstrap`, `append` | `r5_read_only_legacy_bootstrap`, `r5_unreadable_history_and_pending_stay_closed`: read-only historical A imported; B falls back; reopen deduplicates; unreadable history and uncertain pending remain blocked |

Reproductions were run before their corresponding fixes: R3 4 failed tests (exit 101); R4 F01–F04 failed, and F05 reproduced 3 events_seen versus expected 1 after using a deterministically rejected XML carrier (exit 101); R5 3 failed tests (exit 101). The initial R4-F05 command-line-only fixture did not trigger privacy rejection and was corrected before fixing the defect. Focused final unit gates: R3 70 passed, R4 78 passed, R5/integrated 82 passed (all exit 0). No existing assertions were removed or weakened.

## Contract changes and limits

- Health retains the last persisted successful observation until a meaningful change or 60-second heartbeat. Cancelled/incomplete batches do not publish a new success. CLI adds `presence_known` and optional `enabled`, so `present=false` alone is no longer interpreted as confirmed absence.
- Graph successor bounds are exclusive and separate from source termination timestamps. A termination exactly at a PID reuse boundary without identifying evidence stays unresolved; simultaneous conflicting instances are not guessed. Hydration promotes each observation only if its recomputed identity matches.
- Scoped IPv6 retains numeric interface scope. Equivalent TCP rows describe one observation, not proof of a unique kernel socket. Conflicting rows still reject the snapshot. Process/network pending queues and baselines advance independently; network identity still uses CIM before/after evidence. Archive retries remain capped at three, at least 30 seconds apart; privacy and exhausted/restart-restored holds require operator recovery. Uncommitted candidates remain volatile.
- Available archive directories are inventoried before deduplication/rotation; only unregistered segments are scanned. Import and receipt persistence occur under coordinator/segment ownership. Historical read-only import validates complete records and durably stores their identities; it does not assert that this agent performed the original historical write/fsync. New pending append acknowledgement still requires successful archive sync and index persistence. No fsync error is suppressed.
- Historical identities in an offline, never-imported destination are unavailable to deduplication. Replaying such an identity while that destination remains offline can produce a copy elsewhere; restoration prevents subsequent copies but does not delete existing evidence or retroactively guarantee exactly-once delivery. Keep coordinator/index with archives.
- Ordinary scope publication failure may fall back only before pending publication and after confirming ownership absence. Conflicting/corrupt/uncertain ownership and uncertain pending recovery fail closed. Unknown corruption and unreadable historical files are never treated as empty.

No requested finding remains unresolved in the automated coverage. This is implementation verification, not renewed independent approval or live Windows acceptance.

## Commits and final verification

| Phase | Commit |
|---|---|
| R3 | `2e4f433dd33df0871e8b2ea6dde99ec35a04ad76` |
| R4 | `38559e0bf9cdc71e44ecede3b501f5fee3c3a941` |
| R5 / final implementation HEAD | `d841d702f314ff76fa3cb5ff2cbe9a666189c7d2` |

The full sequential gate ran on the clean final implementation HEAD above. Environment: `CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`, `CARGO_TARGET_DIR=D:\DACN\Agent\BuildCache\CrystaL-Codex`.

| Command | Exit |
|---|---:|
| `cargo check --locked --all-targets -j 1` | 0 |
| `cargo test --locked --all-targets -j 1` | 0 |
| `cargo fmt --all -- --check` | 0 |
| `cargo clippy --locked --all-targets -j 1 -- -D warnings` | 0 |
| `cargo build --locked --release -j 1` | 0 |
| `git diff --check` | 0 |

Total: **126 passed, 0 failed, 0 ignored** = 82 library + 44 integration (9 + 18 + 8 + 6 + 3). The child-process helper is not counted twice. Baseline 110 tests retained, 16 new tests. `git diff --exit-code BASE -- tests Cargo.lock Cargo.toml` exited 0. A report-only commit follows this tested HEAD; its handoff SHA is recorded in the delivery message to avoid a self-referential commit hash.

Implementation `git diff --stat ca77bd0..d841d70`:

```text
 src/Agent/AgentRuntime.rs                     | 443 +++++++++++++++++++++-----
 src/Collector/SnapshotState.rs                |  78 ++++-
 src/Collector/SourceProtocol.rs               | 159 ++++++---
 src/Dto/EventDtos.rs                          |   2 +
 src/Normalize/EventNormalizer.rs              |  42 ++-
 src/ProcessGraph/ProcessGraph.rs              | 111 ++++++-
 src/Service/EventSource/EventSourceService.rs |  38 ++-
 src/Store/ArchiveJournal.rs                   | 197 ++++++++++--
 src/Store/JsonFileStore.rs                    | 216 +++++++++++--
 src/main.rs                                   |   6 +-
 10 files changed, 1085 insertions(+), 207 deletions(-)
```

Windows acceptance still requires an isolated operator-controlled deployment: verify idle disk writes/heartbeat and mid-batch shutdown; native channel configuration versus log access; scoped IPv6/duplicate TCP rows; PID reuse and Sysmon trace; independent process/network holds; restored/read-only archives and interrupted writes. Use synthetic data and fresh paths. No production telemetry, service installation, audit policy change, push, merge or R6 work occurred.

# CrystaL Rust R3–R5 integration handoff

Date: 2026-11-29. Repository: https://github.com/VoDinhHoangAnh/CrystaL-Agent.git. Workspace: `D:\DACN\Agent\CrystaL-Rust-Codex`. Branch: `feat/rust-r3-r5-telemetry-pipeline`.

## Accepted baseline and commit sequence

Accepted R2 SHA: `69a0f3c2a4e5e23379789701eedf03abb5d2aa4c`. The owner explicitly confirmed R2 approval and Windows operation/acceptance after the initial prerequisite stop. Independent V5 review confirms F01–F14 closed, including F10–F12. The Windows report describes non-elevated acceptance; its untested elevated channels/SCM/power-loss cases are not represented as passed here. All available R0/R1, R2 audit/remediation, SCM-note and independent review reports V1–V5 were consulted, including the sibling review workspace.

Entry HEAD matched accepted R2; branch and worktree were verified clean. R1 `08e314fdb6d64c437496545c79764348662b3182` is an ancestor (exit 0). The actual baseline regression rerun passed 71 tests (exit 0). The independent reviewer also recorded check/fmt/clippy/release success at that SHA; this campaign does not claim those baseline build commands were rerun before R3.

| Phase | Commit | Gate before proceeding |
|---|---|---|
| R3 | `63205e17f09005daf9a9fc2c7e3481da4a840a0b` | 82 tests; all six checks passed |
| R4 | `244c456a9ba6e0ddb5a03e0d709c3e5ba24a01fc` | 94 tests; all six checks passed |
| R5 | `f5f8b051fe328e3956cacaf4a1d681b46ca06c67` | 110 tests; all six checks passed |
| Integration follow-up | `81ace059298bb7f9ffbaf999017d77788d215a06` | 110 tests; all six checks passed |

R3, R4 and R5 use the exact requested commit messages. Each phase was implemented and verified before the next phase's implementation began. The final small integration follow-up exposes source state/accessibility in validate-sources output, preserves privacy failure classification through the source-query boundary, propagates envelope schema version to normalization, and rejects privacy-changing identity material before hashing metadata. A final report-only commit records all implementation SHAs; no push or merge occurred.

Tested-source provenance: each gate ran on the named phase's working tree over the previous listed SHA, then that source was committed without further source changes. The commit SHA in the table identifies the verified source; the gate itself preceded commit creation. Report content added after verification does not alter the tested Rust/configuration. The final follow-up was also verified before committing its exact source. No live Windows telemetry/service acceptance is inferred from these tests.

## Actual sequential verification

Environment for every build/test: `CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`, `CARGO_TARGET_DIR=D:\DACN\Agent\BuildCache\CrystaL-Codex`. Commands ran serially and the verification script stopped at any nonzero exit. Initial baseline cache access was denied by the sandbox (exit 1); an authorized retry used the requested external cache. Toolchain/dependency versions and Cargo.lock were not changed; only the existing windows-sys Win32_Security feature was enabled for native Event Log metadata APIs.

| Command | R3 exit | R4 exit | R5 exit | Final integration exit |
|---|---:|---:|---:|---:|
| cargo check --locked --all-targets -j 1 | 0 | 0 | 0 | 0 |
| cargo test --locked --all-targets -j 1 | 0 | 0 | 0 | 0 |
| cargo fmt --all -- --check | 0 | 0 | 0 | 0 |
| cargo clippy --locked --all-targets -j 1 -- -D warnings | 0 | 0 | 0 | 0 |
| cargo build --locked --release -j 1 | 0 | 0 | 0 | 0 |
| git diff --check | 0 | 0 | 0 | 0 |

| Phase | Before | After | Breakdown after |
|---|---:|---:|---|
| R3 | 71 | 82 | 38 library + 44 integration |
| R4 | 82 | 94 | 50 library + 44 integration |
| R5 | 94 | 110 | 66 library + 44 integration |
| Final integration | 110 | 110 | 66 library + 44 integration |

All suites reported zero failures and zero ignored tests. Child-process helper execution is not double-counted. Final release build durations: R3 53.78 seconds, R4 46.37 seconds, R5 49.05 seconds. After conversation interruption, the complete integration gate was rerun to capture its exit results reliably; the final release command completed in 0.23 seconds using the existing build cache. Original integration test files and Cargo.lock compare byte-for-byte at the Git-content level against R2 (`git diff --exit-code ... -- tests Cargo.lock`, exit 0). Existing regression assertions were retained. Development reproduction/compile/focused-test failures and their corrections are recorded in the phase reports; they are distinct from the final passing gates.

## Architecture and resolved findings

| Area | Before | Result |
|---|---|---|
| Source validation | Exit-code-only sample detection; missing/disabled/empty conflated | Read-only native source evidence, configured provider/ID query, metadata-validated sample and explicit states visible in CLI |
| Event time | Invalid source time silently replaced with observation time | Required source timestamp, both XML forms, UTC fraction/offset handling, explicit failure |
| Identity/checkpoint | Channel/record identity without reset evidence | Generation/metadata identity, persisted anchor, monotonic channel checkpoint, reset/gap containment |
| Channel health/SCM | Silent holds, weak success visibility, discarded runtime error | Bounded event-log probes, typed failures, counters/times/checkpoint, honest liveness, nonzero fatal SCM result |
| Process identity/ancestry | Different GUIDs merged by PID; RAM-only correlation | GUID or creation-evidence identity, conservative unresolved observations, bounded PID intervals, cycle-safe parent links, retained-evidence hydration |
| Snapshots | Missing first baseline; SilentlyContinue; premature state advancement | Explicit baseline, strict complete arrays, before/after creation evidence, batch acknowledgement before state replacement |
| Network facts/lifecycle | Source always treated as local; repeated snapshots lacked lifecycle | Direction-aware attribution, TCP state strings, IPv4/IPv6, conservative process association, observation/state-change/disappearance distinctions |
| Archive dedup | Last-line lookup only | Shared bounded durable receipt index across primary/fallback/rotation, legacy import, scope/writer ownership |
| Interrupted JSONL | Blind newline after a partial record | Synced complete pending candidate, exact-prefix repair, fsync then receipt then state, unknown corruption preserved and rejected |
| Capacity/retention | Unbounded category files | Configured segment/identity caps, bounded recovery artifacts, no automatic archive deletion |

R3 source identity and R4 candidate identity feed R5 dedup unchanged. The end-to-end ordering remains validate/sanitize → durable archive acknowledgement → state/checkpoint commit. Tests inject failure after archive write/sync and before state commit, verify checkpoint holds and single-record replay, retain R1 poisoned-writer behavior, and inspect R2 privacy at persisted state/archive/journal boundaries. No R6–R10 detection/storage engine was implemented.

## Changed files by phase

R3: Cargo.toml; R3-EVENTLOG-REPORT.md; src/Agent/AgentRuntime.rs; src/Collector/{CollectorModule.rs, SourceProtocol.rs, WindowsEventCollector.rs}; src/Config/AgentConfiguration.rs; src/Dto/EventDtos.rs; src/Model/EventModels.rs; src/Normalize/EventNormalizer.rs; src/Service/EventSource/EventSourceService.rs; src/Service/WindowsServiceManager.rs; src/Store/JsonFileStore.rs.

R4: R4-PROCESS-NETWORK-REPORT.md; src/Agent/AgentRuntime.rs; src/Collector/{CollectorModule.rs, SnapshotState.rs, WindowsEventCollector.rs}; src/Model/EventModels.rs; src/Normalize/EventNormalizer.rs; src/ProcessGraph/ProcessGraph.rs; src/Store/JsonFileStore.rs.

R5: .env.example; R5-ARCHIVE-STORAGE-REPORT.md; src/Agent/AgentRuntime.rs; src/Store/{ArchiveJournal.rs, CategoryLogStore.rs, JsonFileStore.rs, StoreModule.rs}.

Integration follow-up: src/main.rs; src/Collector/{SourceProtocol.rs, WindowsEventCollector.rs}; src/Normalize/EventNormalizer.rs. Final documentation: this report only.

## Remaining limits and compatibility

- State schema 2 reads legacy schema 1 and rejects unsupported versions. Older R2 binaries must not write schema 2. Preserve the original deployment state before upgrade. Legacy checkpoint migration requires a matching retained/source anchor; otherwise the channel holds.
- Windows file creation time is generation evidence, not an immutable source UUID. Missing/reset anchors cause explicit containment, not proof of lost filtered events or automatic recovery past missing evidence. Event Log retention may already have removed records. Polling remains serial and bounded by command timeout.
- Snapshot candidates are volatile; restart-restored failure holds without a retained candidate require operator resolution. Snapshots cannot observe every short-lived process/connection or prove a precise disappearance time. Graph hydration only uses retained committed evidence; missing identity evidence reduces correlation rather than guessing by PID.
- Archive dedup is scoped to intact managed coordinator/files and cooperating writers. External deletion/tampering, unsupported shared destinations, or a separately exported scope are outside the guarantee. An uncertain published append cannot switch destinations until recovered.
- Archive retention is retain-and-stop-at-capacity, not automatic deletion. An operator must explicitly export/preserve and provision a new scope when required. Unknown corrupt historical tails are not silently repaired. Direct archive API callers must provision an independently writable control directory when primary failure could also make their default coordinator inaccessible.
- Whole-document JSON state and bounded JSON receipt-index rewrites remain scalability limits for R9. No new database dependency was introduced. R2 remains a bounded recognition policy, not universal DLP. Historical archives are not rewritten by reads.
- Synthetic/fault-injection tests are not proof of live R3–R5 Windows acceptance, SCM recovery-policy behavior or physical device power-loss durability.

## Windows acceptance procedure

1. Use an operator-controlled test VM and fresh data/log/control directories. Preserve the accepted R2 deployment separately. Use synthetic processes, connections and canaries only.
2. Run validate-sources under known source/access conditions. Check state, accessible and sample fields against actual configured provider/ID evidence. Include empty, absent, disabled and denied sources without automatically changing audit policy.
3. Exercise more than 500 matching synthetic Event Log records, restart/replay and independent channels. Verify UTC source time versus observation time, checkpoint anchors and explicit reset/retention-gap containment. Never clear real Event Logs to test reset; use synthetic fixtures or separately provisioned test sources.
4. Exercise Sysmon/Security create/terminate evidence, PID reuse, missing/delayed parents, restart hydration and read-only trace. Compare inbound/outbound IPv4/IPv6 endpoints with actual local sockets. Verify failed/incomplete snapshot handling and command-line opt-out/redaction.
5. Exercise archive failure/restoration, repeated interleaved identities, journal interruption and small rotation/capacity settings. Confirm valid JSONL, unchanged evidence on unknown corruption, no duplicate managed identities and no checkpoint beyond required acknowledgement. Inspect every new sink/recovery artifact for canary leakage.
6. Perform SCM orderly-stop and injected fatal initialization/storage tests only with explicit test-service authorization. Do not install a production service or change recovery policy automatically. Record actual exit codes and live findings separately before declaring Windows R3–R5 acceptance.

Detailed procedures/contracts: [R3](R3-EVENTLOG-REPORT.md), [R4](R4-PROCESS-NETWORK-REPORT.md), [R5](R5-ARCHIVE-STORAGE-REPORT.md).

## Git evidence

Implementation diff, `git diff --stat 69a0f3c2a4e5e23379789701eedf03abb5d2aa4c 81ace059298bb7f9ffbaf999017d77788d215a06` (excludes this final report-only commit):

```text
 .env.example                                  |   6 +
 Cargo.toml                                    |   1 +
 R3-EVENTLOG-REPORT.md                         |  34 ++
 R4-PROCESS-NETWORK-REPORT.md                  |  33 ++
 R5-ARCHIVE-STORAGE-REPORT.md                  |  68 +++
 src/Agent/AgentRuntime.rs                     | 314 +++++++++--
 src/Collector/CollectorModule.rs              |   6 +
 src/Collector/SnapshotState.rs                | 325 +++++++++++
 src/Collector/SourceProtocol.rs               | 336 +++++++++++
 src/Collector/WindowsEventCollector.rs        | 291 +++-------
 src/Config/AgentConfiguration.rs              |   4 +-
 src/Dto/EventDtos.rs                          |   2 +
 src/Model/EventModels.rs                      |  14 +
 src/Normalize/EventNormalizer.rs              | 233 +++++++-
 src/ProcessGraph/ProcessGraph.rs              | 376 ++++++++++---
 src/Service/EventSource/EventSourceService.rs | 141 ++++-
 src/Service/WindowsServiceManager.rs          |  34 +-
 src/Store/ArchiveJournal.rs                   | 775 ++++++++++++++++++++++++++
 src/Store/CategoryLogStore.rs                 | 299 +++++-----
 src/Store/JsonFileStore.rs                    |  79 ++-
 src/Store/StoreModule.rs                      |   4 +
 src/main.rs                                   |   6 +-
 22 files changed, 2827 insertions(+), 554 deletions(-)
```

Final implementation worktree was clean before this report was added. Final handoff worktree is verified clean after the report-only commit (`git status --porcelain=v1 --untracked-files=all`: no output; `git diff --check`: exit 0). Main, upstream/main and origin/main remain `914f2ee6748108dd342012e44a81212465910571`; no push, merge, Event Log clearing, production telemetry collection, audit-policy mutation or service installation was performed.

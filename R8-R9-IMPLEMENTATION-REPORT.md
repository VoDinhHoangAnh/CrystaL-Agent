# R8/R9 implementation report

Baseline: `af6296bb5e45f2c43fddea8a25c3776befb28fc6`; entry HEAD matched on `feat/rust-r8-r9-detection-performance`, with a clean worktree. The accepted 149-test baseline is operator evidence; the full suite was not rerun here.

| Phase | Commit |
|---|---|
| R8 | `1f963ba9af9ec437932b40ee95981c756c80175d` |
| R9 | `de0fb353b6e6a3c1344521c054a99620d3c78f03` |

## R8 contracts

`Service/NetworkLogin/Authentication::map_auth` parses trimmed status text with either `0x` or `0X`. Original source fields remain in WindowsFacts. For 4740, TargetDomainName supplies caller workstation, target domain remains absent, and TargetSid remains the account SID. Checked against the installed Security-Auditing 4740 template and Microsoft's [4740 field documentation](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4740). No target domain is inferred from caller computer or subject domain.

`Service/BruteForce/Detection::{DetectionConfig,analyze,emit}` reconstructs observations from retained committed AuthenticationFacts. `AuthenticationFinding` embeds the existing Model::Finding and adds source times, counts, host, protected identity, address, logon class and evidence quality. Findings are available through `JsonSnapshot::authentication_findings`, `Controller::BruteForce::findings` and read-only CLI `auth-findings`. No additional alert journal or mutable detection state exists; the event's atomic state commit is the durability boundary. A crash before a query loses no separately persisted finding. There is no external notification/delivery system or automated response.

| Rule ID | Contract |
|---|---|
| auth_repeated_failures | First threshold crossing: default five unique 4625 Failure observations in an inclusive 300-second trailing source-time window. |
| auth_password_spray | Default ten distinct account identities with 4625 Failure from the same source and reporting host in an inclusive 600-second window. SID and name-only populations are separate to avoid alias inflation. |
| auth_success_after_failures | A 4624 Success with matching group after at least the configured failure threshold, still within the failure window. Equal timestamps do not prove subsequent success. Compromise is never asserted. |
| auth_lockout_support | 4740 supports an already qualifying failure group only through a valid target SID, same agent and reporting host within the failure window. It adds no failure count and does not establish the caller IP or cause. Multiple plausible groups remain separate supporting hypotheses. |

All rules use medium severity and 25 heuristic points; wording separates observed counts from attack hypotheses. Existing per-event risk assessments and process tracking remain unchanged. Source identities in Finding.event_ids are serialized `(agent_id, source, source_event_key)` tuples; collection-generated event UUIDs are not the deduplication key. Finding IDs are UUIDv5 of rule ID and the ordered full supporting identities.

Grouping includes agent, exact reporting host, canonical IP, conservative account identity and logon class. A syntactically valid non-null SID takes precedence; otherwise both domain and account are required. Whitespace around names is trimmed, case/Unicode spelling and domains are retained. Redacted/unknown account identities are unresolved unless a valid SID exists. Local types 2/5/7/9/11, network types 3/8 and RDP type 10 remain separate. Missing/invalid/unspecified IPs cannot form remote groups; missing IPs are allowed for explicitly local evidence. Mapped IPv4 is canonicalized; loopback remains explicitly observed data.

Only 4625 supplies failed-logon counts. 4771/4776 remain separate typed authority evidence and are excluded from these counts. 4648, 1149, ticket operations and credential validation cannot supply successful-logon or established-session proof. No LogonId/session join is introduced.

Events sort by UTC source timestamp and durable key, independently of delivery order. Window endpoints are inclusive with millisecond comparisons. A finding is emitted at a threshold crossing; a group must drop below threshold before another crossing. Each qualifying subsequent success and supporting lockout can add an observation. Late records trigger deterministic reconstruction, rather than collection-time expiration. Identical retained evidence and configuration produce identical IDs after replay/restart. Adding late evidence, changing configuration or removing retention anchors can revise the supporting set and IDs; there is no claim of immutable incident identity across changed evidence.

## Configuration, bounds and limitations

Config::load rejects invalid detection settings; CLI and API validate them again. Defaults and inclusive ranges:

| Environment variable | Default | Range |
|---|---:|---:|
| PBRA_AUTH_FAILURES | 5 | 2..4096 |
| PBRA_AUTH_FAILURE_SECONDS | 300 | 1..86400 |
| PBRA_AUTH_SPRAY_ACCOUNTS | 10 | 2..4096 |
| PBRA_AUTH_SPRAY_SECONDS | 600 | 1..86400 |
| PBRA_AUTH_MAX_EVENTS | 4096 | max(thresholds)..16384 |

Analysis retains the newest source-time records up to the configured count, across eligible 4624/4625/4740 input. Truncation is explicit. It bounds results to 256 findings and 256 supporting identities per finding, preserving the final identity and full counts/hash when support is truncated. `supporting_events_truncated` marks incomplete support; output-cap truncation sets the analysis flag. Other retained events remain in durable state; these limits do not delete evidence. The bounded analysis still scans the retained document, and on-demand analysis can become expensive at the maximum setting. Existing normalized retention can remove prior observations; no backfill of pre-R6 untyped records occurs. Name/SID ambiguity and case/domain aliases intentionally reduce detection coverage.

R9 caps serialized state at 256 MiB with a bounded serializer and refuses oversized main/temporary files on open. Oversize writes fail before opening a temporary file, poison the writer, preserve the old durable checkpoint and require operator retention/capacity recovery. This is a serialized-file limit, not a promised total process-memory ceiling. Large pre-existing state above this new limit requires operator-managed recovery; it is preserved rather than silently discarded.

Collector stdout/stderr reads are capped at 64 MiB/1 MiB; overflow rejects the whole batch. Existing 120-second command timeout and shutdown cancellation remain. Event-log requests use PBRA_QUEUE_SIZE clamped to 1..500 per channel, allowing smaller requests when large records exceed the byte cap. Channels are bounded by configured sources; there is no new background queue. Snapshot arrays retain their existing 100,000-entry limits; pending snapshot work remains bounded by those arrays and output bytes, rather than truncated. Retry state remains per source with existing backoff/holds. Slow storage blocks synchronous ingestion. Archive capacity/free-space/ownership failures withhold acknowledgement; checkpoint holds and degraded source health expose backlog. Source-log rollover while held can still create a detectable source gap. Snapshot history cannot be recreated after an unobserved change. No silent event-dropping path or new retry loop was introduced.

## R9 changed functions and safety contract

- `JsonFileStore::{save_inner,serialize_state,read_document}`: compact bounded JSON serialization and reuse of already validated private state. Full privacy transformation still occurs on open/recovery. Raw/input candidates validate at persisted EVENT_DEPTH, health/checkpoints in map context, agents/transitions at RECORD_DEPTH. Derived entity/cursor strings copy validated fields; retention removes records. The new invariant test compares the complete mutated document with full privacy sanitization after each mutation family, alongside existing boundary/atomicity tests. New mutation paths must preserve this invariant.
- `ArchiveJournal::{inject_crash,crash_at,recover}`: test-only process-exit hooks. Archive production acknowledgement/index/fsync behavior is unchanged; receipt caching was not introduced.
- `WindowsEventCollector::{read_limited,run_command_interruptible,collect_channel,collect_event_logs}`: bounded output and batch size. `Detection::{text,analyze}`: exclude redacted identities and separate mixed SID/name spraying populations.
- `examples/ingestion_bench.rs`, `scripts/benchmark-r9.ps1`: fixed release workloads and captured resource/latency/storage metrics. See R9-BENCHMARK-RESULTS.md for measurements and methodology.

No batching, storage-engine migration, dependency/Cargo.lock change, schema migration, skipped fsync or deferred archive acknowledgement. Compact JSON is compatible with existing JSON readers and schema 2. Each state still syncs its temporary file and uses the existing atomic write-through replacement. Writer exclusion, fatal poisoning, monotonic commit timestamps and read-only snapshot behavior remain covered by focused tests.

Release synthetic ingestion time, before -> after: 100 events 5.004 -> 3.048 seconds; 500 events 67.428 -> 17.810 seconds; 1000 events 245.354 -> 41.621 seconds. The 500-event throughput gain is 3.79x (7.42 -> 28.07 events/sec), exceeding the target. Whole-document write amplification remains; complete methodology, resource/latency tables and the before-1000 overlap limitation are in R9-BENCHMARK-RESULTS.md.

## Verification

Every Cargo invocation used `--locked`, jobs=1, incremental=0 and `D:\DACN\Agent\BuildCache\CrystaL-Codex`. Captured outputs are adjacent R9-focused-*.txt, R9-cargo-check.txt and R9-clippy.txt.

| Focused check | Result |
|---|---|
| R8 phase: detection / authentication / RDP | 5 / 5 / 6 passed |
| Final `--lib Store::` | 44 passed (child helper invocations not counted again) |
| Final integration: detection / authentication / RDP | 7 / 5 / 6 passed |
| Final integration: privacy_pipeline / privacy_live / privacy_v4 | 18 / 7 / 6 passed |
| `--lib r9_` after collector cap | 5 passed, including one child helper/no-op |
| `--lib Normalize::` | 5 passed |
| `--lib Agent::AgentRuntime::privacy_tests::r5_` | 2 passed |
| check all targets / clippy all targets -D warnings / fmt check / diff check | Passed |

New abrupt-process tests cover before archive append, partial append, archive bytes before/after sync, receipt persisted before pending removal, acknowledgement before state commit, partial temporary state, synced temporary state before replacement, replaced state, state committed before finding query, and orderly close. Eleven child scenarios reconstruct five managed records and one finding after duplicate replay, with checkpoints tied to durable evidence and no persisted canary. These are synthetic process-exit/I/O tests, not machine power-loss or hardware/filesystem certification. Existing archive failure/ownership/receipt tests and runtime checkpoint-ordering tests also passed.

Initial development errors were a missing Rust tuple-map annotation and a threshold fixture that supplied four rather than five eligible records; corrected before R8 commit. A staged diff check caught trailing blank lines in captured logs; normalized before R9 commit. Existing 149 tests/assertions were preserved. The full suite, expensive 502-event test and final application release build remain for the operator. Only release benchmark examples were built here.

All live R6/R7 network/RDP and SCM tests remain explicitly deferred to R10 because an authorized lab is unavailable. No full R6/R7 runtime PASS is claimed. No push, merge, real brute force, production credentials, policy/firewall changes, automated response or R10 implementation occurred.

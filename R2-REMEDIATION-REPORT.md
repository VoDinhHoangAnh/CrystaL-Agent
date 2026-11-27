# R2 Privacy Remediation — Round 2

Date: 2026-11-27. Workspace: `D:\DACN\Agent\CrystaL-Rust-Codex`.

## Baseline and scope

- Verified clean worktree on `fix/rust-r2-privacy-protection`, HEAD `57b479e4fb82d1d4fbb030aa7f92a9880c39d749`, before any edits.
- R1 ancestor: `08e314fdb6d64c437496545c79764348662b3182`; ancestry check exit 0.
- Read `R2-PRIVACY-AUDIT.md` and Antigravity's `D:\DACN\Agent\CrystaL-Rust-Review\R2-INDEPENDENT-REVIEW.md`. The review workspace was only read.
- Synthetic fixtures only. No production telemetry collection, service installation, push, merge, main/upstream modification, dependency change, or R3 work.
- The final commit's full SHA is supplied in the handoff. This report belongs to that commit; it cannot contain its own content-dependent Git object ID.

## Reproduction before production-code changes

Added adversarial fixtures first and ran `cargo test --locked --test privacy_pipeline remediation_ -j 1` against the reviewed R2 implementation.

| Finding | Observed baseline evidence |
|---|---|
| F01 | All 23 free-text samples leaked; 16 of 20 keys leaked in each of JSON, XML named fields and XML attributes. The matrix includes all reviewer examples and additional spelling variants. Assertions print counts, not secret values. |
| F02 | All 5 valid Windows samples failed normalization. |
| F03 | Both independent XML collapse cases reproduced. The first exploratory fixture included extra metadata that masked the second case; rerunning with the reviewer's minimal second XML reproduced 2/2. |
| F05 | `ensure_agent` validation failure poisoned the writer; the next independent checkpoint write failed. `close_case_inner` also visibly changed status and appended a transition before the same validating save, confirmed by source inspection and later mutation-sensitive regression tests. |
| F04 | Source-path verification: both eventlog and snapshot loops propagated `ingest(...)?` out of `run_until`; channel collection used one fallible aggregate and discarded other channels on error. No live service was run to trigger this. |

Final baseline reproduction: **0 passed, 4 failed**, tool command exit **1**. The first attempt could not open the external BuildCache lock (sandbox access denied, exit 1); the authorized rerun used the requested cache. No production source had been changed when the four-test failure was recorded.

## Findings, root causes and changes

### R2-F01 — P1, secret coverage

The free-text regex used word boundaries before secret aliases, while structured keys used a separate exact-name list and only two suffixes. Underscore/alphabetic prefixes prevented the text pattern from matching. Bearer assignments and empty URL usernames were missing.

`SensitiveDataRedactor` now discovers identifier assignments, classifies the identifier through the same `is_secret_key` used by JSON/XML, and consumes the complete quoted/escaped or unquoted value. Non-secret candidate identifiers do not consume possible assignments in their values. Existing recognizable-token, authorization and PEM rules remain. URL credentials accept an empty username.

The shared suffix families cover password/passwd/pwd, secret/secretkey/secretaccesskey, token, apikey, privatekey, connectionstring and credential(s), in addition to existing exact aliases. This protects `DB_PASSWORD`, `PGPASSWORD`, `MYSQL_PWD`, `AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, `AUTH_TOKEN`, `APP_API_KEY`, `OAUTH_CLIENT_SECRET`, `DB_CONNECTION_STRING`, `SecretKey`, bearer `=`/`:`, and the requested structured variants. JSON names/keys, XML named Data elements and attributes share that classifier.

### R2-F02 — P1, valid Windows telemetry

The old policy treated any opening bracket/brace/angle bracket as a document contract. The new policy distinguishes structural carriers from ordinary text:

- `xml` carriers always use strict XML parsing; `payload` is an object/array or encoded JSON object/array, with strict validation. Scalar/malformed payloads are rejected.
- Valid embedded JSON is parsed recursively. Failed parsing with JSON syntax evidence (quoted object members or JSON array value prefixes) fails closed. PowerShell script blocks, type names and IPv6 literals remain text and still pass through mandatory redaction.
- XML document evidence such as closing/self-closing tags, declarations/DTD, attributes or content after an opening tag requires strict parsing. Bare placeholders such as `<unknown>` are ordinary text, escaped when written back to XML.
- There is no return-original-on-document-error path. Existing malformed XML/embedded JSON, DTD, unknown entity, duplicate attribute, multiple-root and depth tests remain.

The five reviewer values now normalize, archive and commit successfully with the original event identity and expected checkpoint.

### R2-F03 — P2, XML integrity

The old `node.text()` concatenated every descendant, then replaced the whole subtree if a secret regex matched across sibling boundaries. Joining is now limited to logical fields and inline descendants. Event/System/EventData/UserData and independent named fields are excluded. Unknown UserData child fields remain separate.

Logical field text is examined **before** redacting individual fragments. This also protects a value split as `password=first<fragment>…</fragment>last`, where fragment-by-fragment redaction would otherwise remove the label before seeing the suffix. CDATA, entities and inline markup remain covered within a field.

Tests verify parseable/idempotent XML, persisted raw XML, independent Data fields, EventID, EventRecordID, Channel, Provider, Computer, SystemTime, ProcessId and ProcessGuid. Normalizer now also reads SystemTime on a non-empty TimeCreated start tag because sanitized XML expands empty elements.

### R2-F04 — P2, failure containment

Collector returns one result per channel. A failed channel cannot discard batches from healthy channels. Runtime routes records through the same tested batch handler used by `run_until`.

`IngestFailure` distinguishes `PrivacyValidation`, `Archive`, and fatal `Storage`; `CollectionFailure` distinguishes privacy validation from command/collection failure. Classification is based on operation boundaries, not matching error-message text. Privacy validation happens before archive/state writes. A poisoned writer is checked before further archive writes, and storage/health persistence failures propagate out of the runtime.

- Privacy rejection holds only that source until restart/operator remediation. Later events in that source are skipped without committing or advancing its checkpoint; independent sources continue.
- Eventlog archive/collection failures allow at most 3 attempts, at least 30 seconds apart, then hold the channel until restart. Replay starts from the unchanged committed checkpoint. A batch-local held set also prevents later records from being processed even if the retry clock expires during that batch.
- Snapshot privacy/archive failures hold their source immediately because snapshot deltas lack durable replay. The hold is restored from CollectorHealth on restart, preventing later snapshots from silently overtaking the rejected event. An operator must resolve the pending data/source and clear its degraded health; no new recovery CLI is introduced in R2.
- CollectorHealth stores fixed reason codes and generic last_error text, without raw payloads. Existing identical-health deduplication avoids repeated disk writes; the repeated archive warning was removed. Failures do not generate unbounded retries or repeated logs.

SCM's discarded runtime result and success exit code are documented separately in [R2-SCM-EXIT-CODE-NOTE.md](R2-SCM-EXIT-CODE-NOTE.md). SCM was not changed.

### R2-F05 — P3, validate before mutation

`ensure_agent` previously inserted an AgentRecord (or updated an existing record) before validation. `close_case_inner` changed entity status and appended the Transition before validation. Both now sanitize the complete candidate before mutation, using the same depth budget the candidate will have inside the persisted document, including the document/array nesting.

Tests compare the entire in-memory document and disk bytes after rejection, covering new/existing agents, case transitions, malformed input and depth-boundary input. Writer remains usable after validation rejection. R1 `save()` poisoning on real persistence failure remains unchanged.

## Regression mapping

All **32 original tests are retained**. One existing private-runtime test was adapted from `Result<bool, String>` assertions to the typed failure/`Result<(), IngestFailure>` contract; its privacy/checkpoint/archive/retry assertions remain. No regression was removed or ignored.

| Tests (prefix `remediation_`) | Coverage |
|---|---|
| `f01_all_reviewed_carriers` | Complete text/JSON/XML named/attribute matrix, bearer assignment, password-only URL userinfo |
| `f01_persisted_state_archive_temporary_and_cli` | Raw and normalized DTOs; actual JSON state, category log, CLI trace/status, failed-replacement temporary bytes, recovery and writer poison |
| `cli_redacts_prefixed_secrets_in_legacy_state` | Legacy plaintext fixture through CLI with command collection on/off; no stdout/stderr secret, no disk mutation |
| `f02_windows_text_is_not_a_document` | All 5 reviewer XML samples: normalize, category archive, commit, persisted field value, identity and checkpoint |
| `false_positives_and_windows_values_persist_with_identity` | Benign text/JSON fields and real persisted metadata/commands |
| `f03_both_xml_collapse_cases` | Both exact independent sibling/container-collapse patterns |
| `xml_logical_fields_and_metadata_survive_round_trip` | CDATA/inline split labels and values, persisted XML structure and metadata, malformed embedded carriers |
| `f04_privacy_holds_source_and_allows_independent_channels` | Good event before rejection, later event held, other eventlog/snapshot sources continue, no repeated health writes, snapshot hold restoration |
| `f04_collection_failure_does_not_discard_other_batches` | Healthy batches before/after malformed and command-error channels |
| `f04_archive_retries_are_bounded_without_skipping` | Backoff, 3-attempt limit, no later event commit, restart/replay and dedupe |
| `f04_poisoned_storage_is_fatal_before_any_more_archive_writes` | Fatal replacement failure halts batch; poisoned writer cannot append another archive record |
| `f05_validation_does_not_poison_or_mutate` | Rejected admin input preserves tracked entity and allows subsequent independent write |
| `f05_all_entity_state_is_unchanged_before_validation` | Full RAM/disk equivalence and no poison for all admin operations, including depth edges |

R1 locking (including child-process ownership), read-only snapshots/CLI, monotonic checkpoint/timestamps, interrupted replace, temporary recovery and archive dedupe tests all remain passing.

## False positives exercised

`tokenizer`, `monkey`, `author`, ordinary key/value assignments, `https://host:8443/path`, `redis://host:6379/0`, Windows executable paths, the five reported Windows values, braced ProcessGuid UUID, safe event/agent/source identities, timestamps, process IDs, separate username `secret`, computer `token`, and independent UserData fields. Values and metadata are checked after normalization and persistence, not just by calling `redact`.

## Actual validation

Windows MSVC toolchain: `rustc 1.100.0 (0ef1bc386 2026-11-09)`. Environment for every Cargo build/test: `CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`, `CARGO_TARGET_DIR=D:\DACN\Agent\BuildCache\CrystaL-Codex`.

Final commands were run sequentially in the requested order:

| Command | Exit | Result |
|---|---:|---|
| `cargo check --locked --all-targets -j 1` | 0 | PASS |
| `cargo test --locked --all-targets -j 1` | 0 | PASS: 45 tests (24 library, 18 privacy integration, 3 CLI integration); child probe not counted twice |
| `cargo fmt --all -- --check` | 0 | PASS |
| `cargo clippy --locked --all-targets -j 1 -- -D warnings` | 0 | PASS |
| `cargo build --locked --release -j 1` | 0 | PASS (44.53 seconds) |
| `git diff --check` | 0 | PASS |

Intermediate test runs also passed (15 privacy tests, then 36/43/45 total as fixtures were added). The shell profile prints a Starship dumb-terminal diagnostic; Cargo command exit codes are recorded independently above.

## Residual risks and operational limits

- Secret classification is a bounded policy, not general DLP. Unlabelled/opaque/encoded secrets and unknown aliases need separate fixtures/policy. Suffix families intentionally conservatively redact matching identifiers; they do not classify every word containing `key`, `auth` or `token`.
- Arbitrary malformed text is distinguished using syntax evidence, not a complete parser for PowerShell or every possible application language. Ambiguous document-looking content can still be rejected safely. Explicit structural carriers always retain strict validation.
- Unknown XML container schemas are handled as independent fields unless a logical field/inline relationship is recognizable; cross-field concatenation is intentionally not a secret-detection mechanism.
- A rejected channel remains held pending remediation/restart; no automatic discard or checkpoint skip is provided. Snapshot holds persist across restart and require explicit operator resolution. Snapshot delta replay/durability remains the R1 backlog; this work does not invent missing source data.
- Existing archives/backups are not rewritten. Legacy CLI/snapshot reads sanitize in memory and remain read-only.
- No production Event Log/SCM acceptance or physical power-loss testing was performed. Whole-document sanitization/save CPU and memory costs remain.
- Separate SCM exit-code issue remains open; see the companion note. No claim of production readiness or R3 completion.

## Git diff --stat

Final diff against reviewed R2, including the reports:

```text
 R2-REMEDIATION-REPORT.md               | 147 +++++++++
 R2-SCM-EXIT-CODE-NOTE.md               |  17 ++
 src/Agent/AgentRuntime.rs              | 522 +++++++++++++++++++++++++++++----
 src/Collector/CollectorModule.rs       |   4 +-
 src/Collector/WindowsEventCollector.rs | 129 ++++----
 src/Normalize/EventNormalizer.rs       |  12 +
 src/Privacy/SensitiveDataRedactor.rs   |  65 +++-
 src/Privacy/TelemetryPrivacy.rs        |  99 ++++++-
 src/Store/JsonFileStore.rs             |  80 ++++-
 tests/privacy_pipeline.rs              | 437 +++++++++++++++++++++++++++
 tests/storage_cli.rs                   |  70 +++++
 11 files changed, 1444 insertions(+), 138 deletions(-)
```

Staged whitespace validation and unstaged-diff checks also passed (exit 0). The full committed SHA is supplied in the final handoff.

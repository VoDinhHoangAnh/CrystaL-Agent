# R2-LIVE-DEFECT-01

Baseline: `d49992c8f8218fd237b24990613ea7548c5ef470`; branch `feat/rust-r3-r5-telemetry-pipeline`. Entry HEAD matched and worktree was clean. Regression baseline: 131 tests.

## Evidence and change

Read section 4 of the sibling review workspace's R3-LIVE-REACCEPTANCE-REPORT.md. Its Sysmon RecordID 157157 contains a PowerShell `try { [Console]::... } catch {}` command; the old fallback classified the opening type expression as malformed JSON and rejected the whole batch after record 157152. No live telemetry was read during this fix.

Only production function changed: `PrivacyPolicy::text` in TelemetryPrivacy.rs. Explicit `payload` and `xml` carriers retain strict parsing. In arbitrary text, failed object parsing no longer infers JSON solely from an opening type expression or nested brace. Quoted statements are distinguished using their closing quote and statement delimiter; Windows path backslashes are handled as literal text. Quoted member syntax and ambiguous/truncated members still fail closed. Array checks remain strict. The existing scanner continues into inner spans, recursively sanitizes valid JSON/XML, and applies mandatory secret redaction to accepted text. No class-name exceptions, skip logic or checkpoint changes were added.

## Regression evidence

Before implementation, `privacy_live` reproduced the defect: two tests failed and the malformed-carrier test passed (exit 101). An added quoted Windows-path fixture also reproduced rejection and was addressed before final verification.

- `live_powershell_blocks_preserve_safe_text`: exact reported block, arbitrary type names, quoted strings/Windows paths and nested blocks; raw text and both CommandLine/ParentCommandLine XML fields preserve safe content.
- `live_powershell_secrets_and_structures`: nested token/password assignments, Bearer credentials, valid nested JSON/XML, both XML fields, idempotence and safe trailing arguments.
- `live_powershell_malformed_carriers_still_closed`: explicit malformed JSON/XML, malformed embedded members including escaped sensitive keys/missing colons and unterminated markup remain rejected.
- `live_powershell_pagination_and_rejection_checkpoint`: synthetic UTF-16LE Sysmon batches of 500 and 2 events, restart and interleaved replay. PowerShell cases occupy records 499–502. Normalization, privacy, required archive acknowledgement and state commit are exercised; metadata, 502 unique archived identities and absence of canaries are checked. A subsequent valid-prefix/malformed-tail batch cannot move checkpoint beyond 502 or append an event.

Focused results: three privacy tests passed (exit 0), and pagination/rejection passed (exit 0, 787.40 seconds). The long pagination run exercises per-event whole-document privacy/persistence rather than mocked storage. Full verification retains all 131 existing tests and UTF-16LE fixes. No original assertion was changed.

## Sequential verification

Environment: `CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`, `CARGO_TARGET_DIR=D:\DACN\Agent\BuildCache\CrystaL-Codex`. Tested source is the final working tree over the baseline, committed unchanged with this report.

| Command | Exit |
|---|---:|
| `cargo check --locked --all-targets -j 1` | PENDING |
| `cargo test --locked --all-targets -j 1` | PENDING |
| `cargo fmt --all -- --check` | PENDING |
| `cargo clippy --locked --all-targets -j 1 -- -D warnings` | PENDING |
| `cargo build --locked --release -j 1` | PENDING |
| `git diff --check` | PENDING |

Total: PENDING. Cargo.toml, Cargo.lock, prior integration test files and SourceProtocol.rs compare unchanged against baseline.

## Limitations

This is bounded carrier recognition and credential redaction, not a PowerShell parser/interpreter or universal DLP. Ambiguous malformed structured text can still be rejected conservatively. Pagination tests use synthetic query responses and real temporary storage; they do not establish live Windows acceptance or native wevtutil pagination correctness. Repeat the operator-controlled Windows cold-start/>500 Sysmon acceptance, including inherited ParentCommandLine, before claiming runtime acceptance. No production telemetry, policy changes, service installation, dependency changes, reviewer modifications, push, merge or R6/R7 implementation occurred.

# R3-LIVE-DEFECT-01

Baseline: `c03d15c0de76ba1652058301699c19257107bd24`, branch `feat/rust-r3-r5-telemetry-pipeline`; entry HEAD matched and worktree was clean. Regression baseline: 126 tests.

## Change

- `SourceProtocol::query` uses `xml_query_command` to request `/f:xml /uni:true` and `decode_xml_output` to decode the entire successful stdout stream strictly as UTF-16LE before existing XML/privacy validation.
- `decode_xml_output` accepts optional leading UTF-16LE BOM and empty/BOM-only output. Odd byte lengths and invalid surrogate sequences return sanitized `SourceError::Query`. No lossy conversion or ANSI/UTF-8 fallback; XML validation failures retain their existing privacy classification.
- Validation samples, normal collection and checkpoint anchor reads already share `query`; command construction tests cover all three forms. Exit-code handling, identity construction, checkpoint ordering and diagnostics remain unchanged. No stdout/stderr is added to diagnostics.

## Regression evidence

Before fixing the decoder, three new synthetic tests failed (exit 101), reproducing UTF-16LE XML/BOM/multiple-event rejection. Final focused gate: five tests passed, exit 0:

| Test | Coverage |
|---|---|
| `live_utf16_query_arguments` | Unicode flag on validation, batch and anchor query forms |
| `live_utf16_xml_unicode_and_bom` | ASCII, Microsoft® Windows®, Vietnamese/Japanese/Greek and supplementary characters, with/without BOM |
| `live_utf16_empty_and_invalid` | Empty and BOM-only success; odd bytes, lone/mismatched surrogates rejected; UTF-8 XML cannot trigger fallback |
| `live_utf16_multiple_events_preserve_identity` | Two XML events retain exact XML, metadata-derived identity, source key and event time |
| `live_utf16_failed_decode_holds_checkpoint` | A valid event prefix followed by invalid bytes delivers nothing, archives nothing, persists query failure and retains checkpoint 7 across reopen |

During test development an incorrect statistics field name caused a compile error and was corrected. An even-length UTF-8 fixture consists of valid UTF-16 code units but invalid XML; its expectation was corrected to the existing XML/privacy failure classification. The first full gate passed check/test/fmt, then stopped at clippy (exit 101: prefer `as_chunks::<2>()` over `chunks_exact(2)`). The suggested iterator change was applied and the complete gate rerun. No prior test assertion changed.

## Sequential verification

Environment: `CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`, `CARGO_TARGET_DIR=D:\DACN\Agent\BuildCache\CrystaL-Codex`. Gates ran on the final source working tree over the baseline; the requested commit contains that source unchanged plus this report.

| Command | Exit |
|---|---:|
| `cargo check --locked --all-targets -j 1` | 0 |
| `cargo test --locked --all-targets -j 1` | 0 |
| `cargo fmt --all -- --check` | 0 |
| `cargo clippy --locked --all-targets -j 1 -- -D warnings` | 0 |
| `cargo build --locked --release -j 1` | 0 |
| `git diff --check` | 0 |

Total: **131 passed, 0 failed, 0 ignored** (87 library + 44 integration; child-process helper counted once). All 126 baseline tests are retained, with five new regression tests. `git diff --exit-code BASE -- tests Cargo.toml Cargo.lock` exited 0: dependency files and existing integration tests are unchanged.

## Remaining limitations

Synthetic tests establish encoding and checkpoint behavior; live Windows acceptance must rerun validate-sources, normal Sysmon collection and checkpoint restart/anchor queries using synthetic Unicode events. This change does not claim successful live acceptance. No production telemetry, policy/service changes, push, merge or R6/R7 work was performed.

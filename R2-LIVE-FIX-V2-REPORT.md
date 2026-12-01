# R2-LIVE-DEFECT-02

Baseline/unchanged HEAD: `73962a5e617eba76d77e52400e0e8374906c3fde`; branch `feat/rust-r3-r5-telemetry-pipeline`. Initial worktree clean. Read only section 5 of the reviewer's R2-LIVE-REACCEPTANCE-REPORT.md. No reviewer files changed.

## Change and contract

`PrivacyPolicy::text` now recognizes JSON-shaped Windows CLI escaped carriers after plain JSON parsing fails. New helpers `escaped_json_prefix`, `decode_cli_json`, and `encode_cli_json` handle only that bounded span. Odd backslash runs before quotes decode using the Windows CLI rule (2n+1 backslashes plus quote become n backslashes plus quote); backslashes elsewhere remain unchanged. Balanced containers and decoded JSON syntax are required, including nested arrays/objects. Quoted carrier boundaries and malformed trailing suffixes are checked.

The existing recursive sanitizer protects decoded keys/values, including Unicode-escaped keys and Bearer text. Safe carrier spelling is preserved exactly; changed carriers are serialized and locally re-encoded with the inverse quote rule. Surrounding arguments remain text. There is no global replacement, parameter-name exception or plaintext fallback after recognizing an invalid carrier. Explicit payload/XML contracts, plain JSON/XML processing, depth limits, UTF-16LE collection, identity and checkpoint code remain unchanged.

## Regression evidence

Before the fix, the two new carrier tests failed (exit 101): valid escaped carriers were rejected, while some malformed/truncated escaped objects were accepted. After the fix, three additional tests in tests/privacy_live.rs cover:

- `live_cli_escaped_json_matrix`: objects, arrays, quoted arguments, nested structures, escaped secret keys, token/password/Bearer canaries, Unicode, escaped quotes and Windows paths; safe text, idempotence, CommandLine/ParentCommandLine XML and both collection modes.
- `live_cli_escaped_json_malformed`: truncated/malformed structures, missing quoted-argument closure, malformed suffixes and strict explicit structural carriers.
- `live_cli_escaped_json_persistence`: small normalization → archive acknowledgement → state/checkpoint test in each collection mode. Identity and record metadata are retained; recursive scanning of temporary test-directory files finds no canary. Rejected structural input cannot advance checkpoint beyond 1.

All 135 prior tests/assertions are retained; three tests added (expected full inventory 138, **not a full-suite pass claim**). The existing 502-event test was not changed or run. Dependency files, SourceProtocol.rs, AgentRuntime.rs and earlier integration test files compare unchanged against baseline (exit 0).

## Actual verification

Environment: CARGO_BUILD_JOBS=1, CARGO_INCREMENTAL=0, CARGO_TARGET_DIR=D:\DACN\Agent\BuildCache\CrystaL-Codex.

| Check | Result |
|---|---|
| `cargo test --locked --test privacy_live --test privacy_final --test privacy_pipeline --test privacy_round3 --test privacy_v4 -j 1` | Exit 0; 47 passed, 0 failed, 0 ignored (6 + 9 + 18 + 8 + 6) |
| `cargo check --locked --all-targets -j 1` | Exit 0 |
| `cargo fmt --all -- --check` | Exit 0 |
| `cargo clippy --locked --all-targets -j 1 -- -D warnings` | Exit 0 |
| `git diff --check` | Exit 0 |

## Pending operator verification

The preserved 1500-record corpus was not located in the reviewer workspace file inventory. Its external scratch path was requested; no path was supplied during this work, so no corpus preflight was performed. Once available, run isolated read-only privacy validation before full verification, reporting counts only and never raw commands/secrets.

Operator must run `cargo test --locked --all-targets -j 1` and `cargo build --locked --release -j 1` with the same environment before committing, then repeat live Windows acceptance. No full suite or release build was run in this task. Changes remain uncommitted. This report is covered by the repository's Markdown ignore rule; include it explicitly with `git add -f R2-LIVE-FIX-V2-REPORT.md` when preparing the operator's commit.

Carrier recognition is bounded, not a complete shell interpreter or universal DLP policy. Unsupported/mixed quote encodings may still fail closed; there is no live-acceptance claim. No dependency changes, production collection, push, merge or R6/R7 implementation occurred.

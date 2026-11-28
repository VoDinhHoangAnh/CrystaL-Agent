# R2 Final Remediation

Date: 2026-11-28. Branch: `fix/rust-r2-privacy-protection`.

The initial F10-F12 remediation below was independently reviewed at `02611e798684734898e945fba1ffa40de98e4cb3`. The final section records the subsequent F13/F14 corrections and supersedes the initial quote-boundary and name-only XML classification behavior.

## Baseline and scope

Entry HEAD was the reviewed baseline `2e326ef600492929b99bd72f0671f0f7c5e5faa6`; the worktree was clean. Read `D:\DACN\Agent\CrystaL-Rust-Review\R2-INDEPENDENT-REVIEW-V3.md` in full. Reviewer files were not modified.

This change addresses only F10 (P1), F11 (P2), F12 (P3), and the quoted-header fidelity case explicitly included in the task. Implementation changes are confined to `src/Privacy/SensitiveDataRedactor.rs` and `src/Privacy/TelemetryPrivacy.rs`. No dependency, privacy pipeline architecture, SCM, or R3 changes. No push or merge.

## Reproduction before implementation changes

Added the first five tests in `tests/privacy_final.rs` and ran `cargo test --locked --test privacy_final -j 1` against unchanged baseline implementation. Initial sandbox execution could not open the configured external Cargo cache lock; the authorized retry compiled the tests and exited 1 with **0 passed, 5 failed**.

| Finding | Observed baseline result |
|---|---|
| F10 mid-string Bearer | All 3 reviewer examples retained the synthetic credential / missed detection. |
| F10 Authorization prefixes | All 4 combinations of Bearer/Basic and leading `-`/`/` retained the synthetic credential. |
| F10 quoted headers | Focused header test failed on the first Bearer header; credential remained visible. |
| F11 Windows text | All 5 reviewer examples were rejected or failed exact preservation. |
| F12 idempotence | Both reviewer flag sequences changed on their second redaction pass. |

Before editing implementation, also ran `cargo test --locked --all-targets -j 1 -- --skip final_f`: **56 passed, 0 failed**, exit 0. Only the five new failing tests were filtered out. Synthetic credentials only.

## Changes

### F10: credential context and quote boundaries

- Recognize standalone Bearer schemes in mid-string text after whitespace, quotes, and delimiters, while leaving embedded identifier/path words alone.
- Retain CLI missing-value protection. Standalone Bearer skips a following double-dash flag; single-dash and slash credential prefixes are accepted. An explicit Authorization Bearer/Basic scheme consumes its credential regardless of a leading dash or slash.
- Carry the enclosing quote context into the existing bounded value lexer. A closing HTTP header quote terminates the credential and stays in the output; safe arguments following the header remain intact. Apostrophes within prose words do not open header quotes. Quoted credential values, escaped characters, and existing assignment redaction remain covered.
- Use the same value boundaries for direct redaction and secret spans enclosing embedded documents.

### F11: local XML evidence

- `<` followed by whitespace, a comparison operand, or other non-name syntax does not invoke XML parsing. A trailing `=` elsewhere in the command and ordinary text after a placeholder no longer count as XML evidence.
- For a plausible tag name, inspect its opening syntax for attributes/self-closing markup and look for a closing tag for that name. Declarations, known telemetry elements, and sensitive/command elements retain conservative structural treatment, including the existing truncated `<Message>password=...` regression.
- Explicit `xml` and `payload` carriers retain their existing strict validators. Recognized embedded XML/JSON still undergoes mandatory recursive sanitization; no unsanitized fallback was added.

### F12: stable markers

- An unassigned sensitive parameter does not absorb a standalone `[REDACTED]` or `[OMITTED]` argument. This preserves a valueless flag before a previously redacted argument.
- Marker recognition uses the actual value boundary. A marker followed by a credential suffix or an escaped continuation is still redacted, preventing the marker exemption from becoming a bypass.

## Regression coverage

All previous test files and their assertions are unchanged. Added **9 tests** in `tests/privacy_final.rs`:

| Test | Coverage |
|---|---|
| `final_f10_mid_string_bearer` | 3 reported samples plus 36 delimiter/credential-prefix combinations; safe suffix and idempotence. |
| `final_f10_authorization_prefixes` | Bearer/Basic credentials beginning with `-` and `/`. |
| `final_f10_quoted_headers_preserve_neighbors` | 5 header forms in both quote styles; safe leading/trailing arguments, URL, closing quote, and idempotence. |
| `final_f10_authorization_context_and_cli_context` | 384 header/scheme/prefix/quote combinations through direct redaction and policy sanitization; 8 benign CLI/text cases and 5 quoted/escaped credential cases, including a preceding prose apostrophe. |
| `final_f11_windows_text_is_not_xml` | 10 Windows redirection/comparison/placeholder strings preserved exactly. |
| `final_f11_embedded_secrets_and_strict_carriers` | 40 combinations of those text prefixes and embedded XML/JSON/CLI secrets; malformed embedded documents and explicit structural carriers rejected. |
| `final_f11_windows_events_normalize_and_persist` | 30 Sysmon Event ID 1 fixtures with XML-escaped command lines, including F10 credentials and F12 flag chains; exact normalized/persisted command, event/record/PID identity, risk signal, archive output, and checkpoint advancement. Actual state/archive bytes contain no synthetic secret. |
| `final_f12_valueless_flags_and_markers_are_idempotent` | Both reported flag chains and both standalone markers. |
| `final_f12_marker_boundaries_and_chained_flags` | Marker preservation with chained flags and enclosing quotes; marker-plus-secret suffix/escaped continuation still protected. |

The expanded focused suite passed all 9 tests. One intermediate test compilation identified a missing `RepositoryReader` trait import in the new test; it was corrected before verification. Final diff review identified a prose-apostrophe edge case in the quote-context change. An added regression failed before that correction; after fixing it, the focused suite passed and the required verification sequence was restarted on the final source.

## Required sequential verification

Environment: Windows, `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `cargo 1.100.0 (3acc79c0c 2026-11-05)`, `CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`, `CARGO_TARGET_DIR=D:\DACN\Agent\BuildCache\CrystaL-Codex`. Cargo cache writes required sandbox authorization. No toolchain/dependency changes.

The final-source commands completed sequentially in the requested order:

| Command | Exit | Result |
|---|---:|---|
| `cargo check --locked --all-targets -j 1` | 0 | PASS |
| `cargo test --locked --all-targets -j 1` | 0 | PASS: **65 passed, 0 failed** |
| `cargo fmt --all -- --check` | 0 | PASS |
| `cargo clippy --locked --all-targets -j 1 -- -D warnings` | 0 | PASS, no warnings |
| `cargo build --locked --release -j 1` | 0 | PASS (43.19 seconds) |
| `git diff --check` | 0 | PASS |

Test totals: 27 library + 9 final remediation + 18 privacy pipeline + 8 prior R2 round-three + 3 CLI = 65. Child-process probes are not counted twice. The 56 original tests remain unchanged and passing. Dependency manifests/lockfile, previous integration tests, runtime, and storage source paths were also checked against the baseline with `git diff --exit-code` and were unchanged.

The repository ignores `*.md`; this explicitly requested report is force-added by its exact path without changing ignore rules.

## Handoff boundary

These are automated fixture/build results, not live Windows acceptance. Live Windows Event Log collection, CIM snapshots, SCM lifecycle, and physical power-loss acceptance were not performed. The existing bounded recognition policy and unknown/encoded credential limitations remain; this is not a general shell evaluator or universal DLP system.

Stop at R2 handoff for independent review and Windows acceptance. No push, merge, or R3 work is authorized by this remediation. The final commit SHA and post-commit worktree status are supplied in the handoff response because this document cannot embed its own content-dependent commit SHA.

## V4 follow-up: F13 and F14

Entry HEAD: `02611e798684734898e945fba1ffa40de98e4cb3`; clean worktree on the same remediation branch. Read `D:\DACN\Agent\CrystaL-Rust-Review\R2-INDEPENDENT-REVIEW-V4.md`. The reviewer confirmed the 65-test baseline and F10-F12 closure in their reported scope, but withheld Windows acceptance for F13/F14. Reviewer workspace and isolated harness were not modified.

### Reproduced before implementation changes

Added four regression tests to `tests/privacy_v4.rs`, then ran `cargo test --locked --test privacy_v4 -j 1` against unchanged implementation: **0 passed, 4 failed**, exit 1.

| Finding | Actual baseline evidence |
|---|---|
| F13 direct redaction | All 5 reported quoted credential cases leaked the synthetic canary. |
| F13 full persistence | Leak counts were **[5, 5, 5]** for normalized events, `pbra.json`, and `Sysmon.log`, respectively, through normalize, archive append, and event commit. |
| F14 arbitrary text | All 5 reported placeholder values were rejected. |
| F14 Security Event 4688 | All 5 values, correctly XML-escaped in `SubjectUserName`, were rejected by normalization. |

### Focused implementation changes

- **F13:** A quote at value offset zero opens the credential; it cannot end the credential at zero length because of a surrounding quote. Quotes within bracketed credential values also belong to that value. Closing header quotes after an actual value continue to preserve adjacent arguments.
- **F13:** Track the opening quote position when inspecting context. A double quote after the trailing backslash of a drive-qualified or UNC Windows path closes that path when followed by whitespace or the token end. Existing backslash/backtick escape handling for credential contents is retained.
- **F14:** A known telemetry, secret, or command element name alone no longer establishes XML structure. Standalone placeholders and ordinary trailing text separated by whitespace pass through mandatory text redaction. Truncated known opening tags, immediately attached element bodies, attributes, self-closing tags, and closing tags still establish structural evidence. An immediate mismatched closing tag is validated and rejected, rather than treated as placeholder text. Unclosed secret elements such as `<Token>secret` also remain rejected.
- Explicit XML and payload carriers still use strict validators. The malformed unescaped `<System>` child example is rejected; the real Windows string value uses `&lt;System&gt;` or CDATA in its XML carrier.

Only the two privacy source files changed. No dependencies, storage/runtime/SCM logic, privacy pipeline redesign, or R3 changes. All 65 pre-existing tests and their assertions remain unchanged (`git diff --exit-code` against the entry SHA confirmed unchanged old test files, manifests, runtime, and storage source paths).

### Added regression coverage

Six tests in `tests/privacy_v4.rs` cover:

- The five exact F13 cases and their actual normalized/state/archive bytes. Event IDs, record IDs, secret indicators, and checkpoint progress are checked.
- 20 quoted credential/context combinations, including whitespace, escaped quotes, and encoded nested JSON; exact preservation of the Windows path or safe suffix and repeated-redaction stability.
- 9 path/header combinations: drive, UNC, and extended Windows paths followed by Bearer, Basic, or API-key headers. Exact output retains the path and safe neighboring arguments.
- 2 bracketed credential cases under unmatched enclosing quotes, preventing the outer quote from splitting structured credential values.
- The five exact F14 cases through Security Event 4688 normalization, state commit, archive append, identity preservation, exact field preservation, and checkpoint advancement. The existing archive categorization writes these endpoint events to `Sysmon.log`.
- 32 placeholder/name/suffix combinations and 96 combinations with adjacent CLI, JSON, or XML secrets. The placeholder and safe suffix survive; the secret does not. Explicit carriers, truncated tags, and malformed/mismatched XML remain rejected; complete embedded structured secrets remain protected.

The expanded focused suite passed **6/6**. During test development, corrected the new test's archive filename assumption to the existing `Sysmon.log` categorization and encoded nested JSON quotes as actual escaped credential content. Added boundary tests also exposed bracketed-value truncation and mismatched-closing-tag acceptance. Final review added unclosed sensitive-element cases and reproduced their acceptance under an overly narrow assignment-body check; the final predicate retains strict validation for directly attached element content. These were corrected before restarting the final verification sequence. No existing test was weakened or changed.

### Final V4 sequential verification

Same Windows toolchain and agent Cargo cache as above, separate from the reviewer's isolated cache. The following commands completed sequentially on the final source:

| Command | Exit | Result |
|---|---:|---|
| `cargo check --locked --all-targets -j 1` | 0 | PASS |
| `cargo test --locked --all-targets -j 1` | 0 | **71 passed, 0 failed** |
| `cargo fmt --all -- --check` | 0 | PASS |
| `cargo clippy --locked --all-targets -j 1 -- -D warnings` | 0 | PASS, no warnings |
| `cargo build --locked --release -j 1` | 0 | PASS (43.11 seconds) |
| `git diff --check` | 0 | PASS |

Totals: 27 library + 9 F10-F12 + 18 privacy pipeline + 8 prior R2 round-three + 6 F13/F14 + 3 CLI = 71 tests. Child-process probes are not double-counted. The full suite retains all 65 original tests without modification. Post-commit SHA and clean worktree status are supplied in the handoff response.

Independent review and live Windows acceptance remain pending. No production/service acceptance, push, merge, or R3 work was performed. The recognizer remains a bounded privacy policy, not a universal shell parser.

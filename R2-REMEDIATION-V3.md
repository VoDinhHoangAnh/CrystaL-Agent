# R2 Privacy Remediation — Round 3

Date: 2026-11-28. Branch: `fix/rust-r2-privacy-protection`.

## Verified baseline and scope

HEAD at entry was `1889f091b13729cfbf098c5f42cedf9c85a0dc4c` (the independently reviewed R2 commit). R1 `08e314fdb6d64c437496545c79764348662b3182` is an ancestor (`git merge-base --is-ancestor`, exit 0).

The workspace already contained uncommitted Round 3 implementation changes in five source files and `tests/privacy_round3.rs`. These were preserved, inspected, completed and verified. The baseline was therefore reproduced from `git archive HEAD` in the ignored local `target/round3-baseline` directory, with the new regression tests copied into it. No reviewer files were changed. Read the audit, remediation report, SCM note, and both independent reviews (the latter from `../CrystaL-Rust-Review`).

Synthetic canaries only. No dependency/toolchain, SCM, R3, main/upstream, service or production telemetry changes. No push or merge. The final commit SHA is supplied separately because this report cannot contain its own content-dependent object ID.

## Reproduction before further implementation edits

Executed the four focused regressions against the archived baseline before editing implementation in this session. The first cache access was denied (exit 1); authorized execution used the required external cache. An initial run reused a stale executable and was discarded as evidence. Refreshing baseline source timestamps and using the unique test target `baseline_round3_reproduction` forced compilation from the archived baseline path.

Command: `cargo test --manifest-path D:\DACN\Agent\CrystaL-Rust-Codex\target\round3-baseline\Cargo.toml --locked --test baseline_round3_reproduction -j 1 round3_f -- --skip generated --skip matrix --skip context --skip persistence`.

Actual result: **0 passed, 4 failed**, command exit **1**.

| Finding | Observed baseline failure |
|---|---|
| F06, P1 | Sensitive Password descendant survived a parent text transformation. |
| F07, P1 credential leakage | All 8 required parameter/prefix samples retained the synthetic canary. |
| F08, P2 | All 3 date/numeric-prefix text samples were rejected. |
| F09, P3 | Rejected append left raw_count=1 in RAM instead of 0; disk stayed unchanged. Source inspection confirms save failure poisons that writer. |

## Root causes and implementation decisions

**F06:** Text joining and early return ran before semantic traversal. XML now uses two passes: `protect_node` first removes command subtrees/attributes under opt-out and replaces secret content throughout the tree; `redact_node` then processes contiguous inline runs. Sensitive fields, named fields and structural containers form boundaries. A removed subtree needs no further traversal; every retained descendant's attributes have already been protected. Text replacement clears all original fragments while retaining markup and sanitized attributes. No transformation reads the original tree afterward. CDATA and decoded entities participate in the same text runs. Normalization now maps protected XML/payload, preventing flattening of original nested values from discarding their secret labels. Original command text contributes only a boolean risk signal.

**F07:** A whitespace regex treated ordinary values as secret parameter names and consumed the next flag; identifier recognition excluded leading underscores/digits, and exact-only families differed from prefixed families. The new bounded lexer separates identifier, assignment/flag context, and value. Space-delimited secret values require flag context or an authorization scheme/header. A missing value followed by another flag leaves scanning active. Quotes, backslash/backtick escapes and bracketed values are consumed together. All carriers share a single suffix-family classifier, including cookie, account key, signature and authorization. Regex remains only for recognizable tokens, URLs and PEM forms; this is not a universal shell parser.

**F08:** First-token document guessing rejected ordinary bracketed text. Explicit `xml` and `payload` carriers stay strict (payload must be an object/array or encoded object/array). Arbitrary strings scan for complete embedded JSON/XML spans, including after prefixes, and recursively sanitize them. Safe embedded JSON retains its exact spelling when unchanged. Enclosing secret argument/URL spans are protected before document extraction so a bracket cannot detach a credential suffix from its label. Malformed quoted/composite JSON or scalar-array syntax and XML with structural evidence reject with the fixed privacy error. Ambiguous dates, IPv6, type expressions and script blocks remain text and still undergo mandatory redaction. There is no unprotected-original fallback.

**F09:** Candidate depth zero disagreed with final Document wrapper depth. Central `validate_raw` and `validate_input` use EVENT_DEPTH=3; records use RECORD_DEPTH=2. Health additionally validates its actual dynamic map context; checkpoint maps are checked before mutation and reject changed identities. Runtime preflights these same candidates and checkpoints before archive append. Validation errors leave the writer usable. Actual save/I/O failures retain R1 poisoning. Boundary tests use the real serialized Document as an independent oracle for wrapper depth.

## Architectural invariants and regression mapping

| Invariant | Evidence |
|---|---|
| 1. Traversal completeness | `round3_f06_sensitive_descendants`, XML matrix: sensitive siblings before/after text, nested attributes and wrappers. |
| 2. Mandatory sink protection | XML matrix inspects actual raw XML, normalized records, state, category log and failed-replace temporary; existing direct-sink/fallback/legacy/CLI tests retained. |
| 3. Complete command opt-out | XML matrix runs both collection modes, nested CommandLine/ParentCommandLine elements and attributes; existing JSON/named/embedded opt-out tests retained. |
| 4. Event identity | XML matrix checks event ID, record ID, PID and checkpoint; text persistence checks command value and event identity. |
| 5. XML integrity | System/EventData/UserData, independent custom fields and safe attributes survive; existing full metadata/collapse tests retained. |
| 6. Idempotence | Repeated sanitization in generated text/JSON/XML and embedded-document matrices. |
| 7. Context consistency | `round3_f09_effective_document_boundaries_are_atomic` compares all four affected APIs to actual Document validation. |
| 8. Validation before mutation | Full serialized RAM and disk equality, no temporary file and no poison after rejection; dynamic map tests cover health/checkpoint keys. |
| 9. Checkpoint safety | Rejected malformed/deep events cannot advance checkpoints or write archives; runtime preflight test includes checkpoint identity rejection. |
| 10. R1 writer integrity | Existing lock, child-process exclusion, monotonicity, atomic replacement, poisoning, recovery, dedupe and read-only tests pass unchanged. |
| 11. Independent channel containment | New runtime depth-rejection test processes an independent healthy channel; all existing F04 failure/hold/retry/fatal-storage tests remain. |

All **45 previous tests and their assertions are retained**. Added 3 library and 8 integration tests: **56 total** (27 library, 18 previous privacy integration, 8 Round 3 integration, 3 CLI). Child-process probes are not counted twice.

## Adversarial matrix and false positives

| Matrix | Actual result |
|---|---|
| F07: 11 families × 3 case variants × 3 prefixes × (16 text combinations + 3 JSON carriers + 3 XML carriers) | 2,178 cases pass; no canary/suffix retained, safe arguments preserved, idempotent. Text cases repeat the sensitive parameter. |
| F06: 2 collection modes × 2 field forms × 3 nesting levels × 3 positions × 3 encodings | 108 cases pass through normalize/archive/commit; actual disk bytes inspected. Password/Token/ApiKey/CommandLine/ParentCommandLine siblings, nested attributes, CDATA, numeric entities and split labels/values. |
| F09: append, persist, commit(raw), commit(input), health × below/at/above boundary | 15 cases pass; accepted/rejected results agree with Document oracle. Every rejected operation preserves complete RAM/disk and subsequent write succeeds. |
| Dynamic health/checkpoint/commit map contexts | 9 operations pass expected accept/reject assertions. |
| Runtime preflight and channel containment | 3 candidates: raw depth, normalized depth, checkpoint map identity. No rejected archive write; independent channel commits. |
| F08 arbitrary text / embedded documents / malformed text / explicit carriers | All table assertions pass, including valid structured secrets after timestamp/numeric prefixes and malformed checkpoint rejection. |

Negative cases preserve Get-Credential -UserName admin, bash pwd, ordinary token/secret/credential usernames and labels, missing-value flags, tokenizer, monkey, safe URLs and Windows paths. Date/numeric labels, spaced numeric labels, IPv6, PowerShell type/script expressions and safe embedded JSON retain safe text. Synthetic secret arguments appended to these samples are still removed. Independent XML computer `token`, username `secret`, custom A/B values and ProcessId remain distinct. This is fixture-based false-positive evidence, not a production false-positive rate.

## Verification

Environment: `CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`, `CARGO_TARGET_DIR=D:\DACN\Agent\BuildCache\CrystaL-Codex`. External-cache access required sandbox authorization. No dependencies or toolchain were changed.

Final commands ran sequentially in the requested order:

| Command | Exit | Actual result |
|---|---:|---|
| `cargo check --locked --all-targets -j 1` | 0 | PASS |
| `cargo test --locked --all-targets -j 1` | 0 | PASS: 56 passed, 0 failed |
| `cargo fmt --all -- --check` | 0 | PASS |
| `cargo clippy --locked --all-targets -j 1 -- -D warnings` | 0 | PASS |
| `cargo build --locked --release -j 1` | 0 | PASS (44.76 seconds) |
| `git diff --check` | 0 | PASS |

The sequence stopped on any nonzero exit; its final exit was 0. An earlier complete test run also passed 56 tests. Original test files were not weakened or edited; library changes add tests without removing old assertions.

## Changed files

- `src/Privacy/TelemetryPrivacy.rs`: two-pass XML traversal, structured-span classification, context-aware sanitization and safe-text preservation.
- `src/Privacy/SensitiveDataRedactor.rs`: argument lexer and coherent key classification.
- `src/Normalize/EventNormalizer.rs`: map protected carriers, retain risk boolean.
- `src/Store/JsonFileStore.rs`: shared persisted-context validation and atomic rejection tests.
- `src/Agent/AgentRuntime.rs`: pre-archive validation and independent-channel regression.
- `tests/privacy_round3.rs`: reproduction and generated persistence/negative matrices.
- `R2-REMEDIATION-V3.md`: this evidence and limitations.

## Remaining limitations

Recognition is a bounded policy, not general DLP: unlabelled/encoded/encrypted credentials and unknown aliases are outside its guarantees. Suffix classification is deliberately conservative. The lexer does not evaluate shell expansion, all shell dialects or application-specific parameter grammar. Ambiguous document-looking malformed content may be rejected; ordinary text is always redacted before persistence. Unknown XML schemas remain independent fields unless inline relationships are recognized; arbitrary cross-field secret splitting is not supported. XML size/depth limits remain in force.

Whole-document rewrites and repeated sanitization retain existing CPU/RAM costs. Historical archives/backups are not rewritten; snapshot/CLI reads remain read-only. Rejected sources remain held pending remediation under existing channel policy. No live Windows Event Log/SCM or physical power-loss acceptance was performed. SCM exit-code masking and snapshot replay limitations remain documented backlog; no R3 claim is made.

## Git diff --stat

Final staged diff against the verified baseline (including this report):

```text
 R2-REMEDIATION-V3.md                 | 115
 src/Agent/AgentRuntime.rs            |  81
 src/Normalize/EventNormalizer.rs     |  26
 src/Privacy/SensitiveDataRedactor.rs | 203
 src/Privacy/TelemetryPrivacy.rs      | 249
 src/Store/JsonFileStore.rs           | 192
 tests/privacy_round3.rs              | 480
 7 files changed, 1188 insertions(+), 158 deletions(-)
```

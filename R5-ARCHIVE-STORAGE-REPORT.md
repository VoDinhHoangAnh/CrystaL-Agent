# R5 Category archive integrity and recovery

Date: 2026-11-29. Entry R4: `244c456a9ba6e0ddb5a03e0d709c3e5ba24a01fc`, clean tree; its complete sequential gate passed with 94 tests. R2 accepted baseline: `69a0f3c2a4e5e23379789701eedf03abb5d2aa4c`.

## Audit and reproduction

The prior archive only compared the last JSONL line; A, B, replay A produced 3 records. A regression reproduced that defect before implementation (0 passed, 1 failed, exit 1). A missing newline was previously repaired by blindly appending one, which could turn a partial record into an invalid historical JSONL row. There was no managed rotation/retention or cross-destination receipt scope. R1 append locks and fsync were present and are retained in the new protocol.

## Classification and compatibility

Exactly one category is selected, preserving prior routing priority:

| Evidence | File family |
|---|---|
| Authentication event codes 4624/4625/4648/4740/4768/4769/4771/4776, or TerminalServices channel | Auth.log |
| Sysmon channel/source, including Sysmon network Event 3 and DNS Event 22 | Sysmon.log |
| Other normalized network facts, including Security 5156 and TCP snapshots | Network.log |
| Process snapshots, Security process lifecycle, System service lifecycle, remaining endpoint evidence | Sysmon.log |

Provider/channel/ID validation is the R3 acquisition contract. Provider alone and events.yaml category labels do not override the historical archive routing algorithm. Legacy direct API records retain existing numeric-code routing; no silent reclassification or duplication across files was introduced. Sysmon.log is an endpoint category, not a claim that every record came from the Sysmon Event Log.

## Managed identity and dedup scope

Archive identity retains the length-prefixed tuple (agent_id, source, source_event_key); the bounded index stores UUIDv5 digests of that tuple. R3 source keys already include validated source identity and generation, while R4 snapshot keys are stable within a retained candidate. A, B, replay A, restarts, destination restoration and rotation share the same receipt set. The application never claims universal exactly-once delivery.

Runtime places one archive coordinator in `data_dir/archive-control`, independent of the log destinations. It must remain writable to acknowledge any append. Scope ownership files prevent two different coordinators from writing the same managed segment. The existing per-log lock and a coordinator-wide OS lock protect append/recovery/index operations. Direct FileLogArchive callers can supply with_control_dir explicitly; this is required for reliable failover when the default coordinator's directory is inaccessible. Preserve the coordinator with its archives when moving a deployment.

Index version 1 contains bounded sets of hashed identities and registered file paths, no raw event content or command lines. Existing managed JSONL files are imported once, with bounded streaming reads, validated identities and fsync before index acknowledgement. A newly restored unregistered segment is similarly imported once under lock. There is no full archive scan per event; the bounded JSON index is read/replaced per acknowledgement. Unsupported/corrupt/unreadable indexes and archive records fail closed. Inaccessible existing evidence is never treated as empty.

The scope is the configured managed files, intact coordinator and cooperating writers. External deletion, tampering, older binaries ignoring locks/ownership, or an offline legacy archive introduced outside the managed scope cannot be given a universal delivery guarantee. Do not delete index/scope files to force progress. An already durable receipt is evidence of the prior successful sync, not continuous proof against external file deletion.

## Durability and interrupted append

1. Runtime validates and sanitizes raw/normalized input. Archive independently sanitizes input and checks the final serialized record against its privacy policy before any journal I/O.
2. Acquire coordinator ownership, read bounded index, recover an outstanding journal, import required legacy segments and check dedup/capacity.
3. Probe the selected primary/fallback segment under its writer lock. If it is unavailable or below free-space reserve, try the next destination before publishing a pending transaction.
4. Write and sync a complete sanitized append journal to a temporary file; atomically publish append.pending. Its first line is fixed metadata (destination-list digest/index, category, segment, offset, identity hash); the second is the complete sanitized archive record.
5. Compare the existing tail to the exact pending prefix. Append only missing bytes, then sync the archive. A mismatching tail, changed destination list or unexpected length fails without truncating evidence.
6. Atomically sync/replace the index acknowledgement, then remove pending. Only after that may the caller commit state/checkpoint. A crash after archive acknowledgement but before state commit replays against the index without another JSONL row.

After partial append, a complete append whose sync was not acknowledged, or an interrupted index update, recovery rechecks/re-syncs the exact candidate. A durable index with leftover pending permits cleanup without a second append. Unknown historical partial tails have no provable complete candidate: they are preserved and rejected, never silently truncated or converted into a malformed complete line. Incomplete pre-publication journal preparations cannot have appended archive bytes; up to eight bounded `.partial` artifacts preserve them. Operators must inspect/export those artifacts if their cap is reached. New recovery artifacts contain only data sanitized before staging. Historical legacy archives are not rewritten.

An uncertain append after journal publication stays pinned to its original destination until recovery; it cannot safely switch to fallback and risk a duplicate. Failure when all destinations/coordinator are unavailable is explicit. Runtime retains unarchived state for replay, holds checkpoints and preserves R1 fatal JSON-writer poisoning.

## Capacity and retention

Defaults, documented in .env.example:

- PBRA_ARCHIVE_SEGMENT_BYTES=67108864 (64 MiB), configurable up to 1 GiB.
- PBRA_ARCHIVE_MAX_SEGMENTS=32 per category/destination, configurable 1–128.
- PBRA_ARCHIVE_MAX_IDENTITIES=200000 for the coordinator, configurable 1–200000.
- At most 16 destinations, 4 MiB per serialized record, 16 MiB serialized index, and eight bounded incomplete-preparation artifacts.

The first segment keeps Auth.log/Network.log/Sysmon.log; later segments use `.000001.log`, `.000002.log`, etc. Existing completed segments are not renamed or deleted. Legacy files over the configured bound require explicit migration/export; they are not silently trimmed. Receipt identities remain for the entire managed scope, so rotation cannot invalidate dedup.

Retention is **retain until explicit operator action, stop at capacity**. There is no automatic production archive deletion. Before capacity exhaustion, stop the writer, preserve/export the complete scope with its coordinator and state, and explicitly provision a new isolated scope/enrollment according to the operator's evidence-retention policy. A fresh scope starts a new dedup window; do not claim suppression against an unrelated exported scope. Whole-document state and index rewrites remain bounded but potentially expensive; incremental indexed storage is R9 work, not an unapproved database migration here.

## Regression evidence

New tests cover routing, A/B/replay A, generation separation, restart, cross-destination receipts, fallback/restored primary, actual Windows read-only-file write denial, free-space reserve failure, partial append, sync/ack interruption, index write failure, mismatched historical tails, corrupt index, legacy import, coordinator/scope locks, rotation and capacity limits, bounded preparation artifacts, privacy in journal/log bytes and runtime checkpoint replay. Existing R1 append-lock assertions now exercise the new journal core through their private helper; assertions are unchanged. All original integration test files remain unchanged.

Fault injection is thread-local and test-only. Injected stages represent an interrupted append, lack of sync acknowledgement, failure before index acknowledgement and interruption after it; they do not prove physical device power-loss behavior. Read-only-file denial is a Windows filesystem test, not an ACL policy modification. An intermediate unit run exposed Windows FlushFileBuffers requiring a writable handle for duplicate index acknowledgement; that was corrected without weakening tests.

Final sequential gate: check 0; test 0 (110 passed: 66 library + 44 integration); fmt 0; clippy -D warnings 0; release build 0 (49.05 seconds); diff --check 0. Tested source is the R5 working tree over the R4 SHA, committed unchanged after the gate. Its exact commit SHA is recorded in the integration report. Environment remains CARGO_BUILD_JOBS=1, CARGO_INCREMENTAL=0, CARGO_TARGET_DIR=D:\DACN\Agent\BuildCache\CrystaL-Codex. Cargo.lock/dependency versions are unchanged.

## Windows acceptance

On an isolated test deployment with synthetic inputs, confirm each routing row, replay interleaved events across restart, fail primary writes/free-space checks, restore primary, and inspect both destinations for duplicate identities. Exercise interruption at journal publication, partial append, archive sync, index replacement and state commit; compare checkpoint to the last required archive acknowledgement. Verify unknown/corrupt tails remain byte-identical and block further append. Use small capacity limits to cross rotation boundaries and verify capacity holds rather than deletions. Inspect category files, pending/staging/recovery artifacts, state temporary files and CLI output for synthetic canary leakage in both command-line collection modes. Test competing writers and read-only status/trace. Preserve all test evidence; do not clear Event Logs, alter audit policy or install a production service. Live R5/physical power-loss acceptance remains an operator task.

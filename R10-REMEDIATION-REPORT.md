# R10 runtime remediation

Scope: D1 and D2 only, starting at `b70ab28dd879bebc175622319ce1284d46172b90`
on `fix/rust-r10-runtime-stability`. The acceptance report (section 8) and
`R10-runtime-metrics.csv` were read from the adjacent `CrystaL-Rust-Review`
checkout. The live baseline is 10,744 commits in 3,600 seconds,
493,765,053,881 process write-I/O bytes and 45,761,389 state bytes.

## D1

XML framing no longer applies a hardcoded command-line policy. Each record is
strictly parsed and sanitized at runtime using the configured policy, before
normalization or any sink. Opted-out command-line values are removed before
embedded-text interpretation. In enabled command fields and named XML telemetry
fields, an unsafe/ambiguous text interpretation erases the complete field with
`[OMITTED: ambiguous telemetry text]`. Explicit structural XML/JSON carriers
still fail closed, including invalid entities, duplicate attributes and DTDs.
No new regex exceptions were added.

Collection preserves complete framed records before a malformed suffix; invalid
source metadata also returns its preceding valid prefix. Generation checks still
cover the entire query. Runtime commits that prefix and holds the source at its
last committed checkpoint. Rejection health contains source, error class and,
when available, a numeric rejected record ID; raw error text is never retained.
Undecodable UTF-16 cannot deliver a trusted prefix and rejects the query.

Representative synthetic fixtures cover cmd.exe, PowerShell, escaped JSON,
paths, secret canaries and incomplete embedded text in both collection modes.
The historical triggering Sysmon record has not been reproduced; no exact
reproduction is claimed. No production collector/policy configuration changed.

The prior pagination test's obsolete whole-batch-text-rejection scenario was
updated to reject an explicit malformed structural carrier after a valid prefix;
its identity, archive, privacy and restart assertions remain. Other prior tests
are retained. Focused validation and D2 measurements are recorded below after
implementation. The operator runs the full regression suite and release build.

## D2 implementation

The runtime batches state publication within each source turn. A transaction
admits at most 64 events and 8 MiB of sanitized raw/input data, with a five-second
admission budget. The next admission flushes a full/expired batch, and every
source-turn exit flushes the remainder. A single oversized event fails explicitly
and stops the writer; preceding admissible work is flushed first. Serialization,
archive acknowledgement, filesystem stalls and fsync can exceed the admission
budget; this is not a hard wall-clock storage deadline.

Event, checkpoint, cursor and health mutations publish in the same atomic state
replacement. Health updates no longer cause an additional full rewrite for each
event. Direct non-batched store APIs retain immediate persistence. The existing
state size limit, temporary-state recovery, monotonic recovery timestamp,
exclusive state lock and writer poisoning on persistence failure are retained.
Deferred saves check that the state and temporary publication carriers remain
usable regular files (or absent) before accepting further work. Known carrier
failures poison the writer immediately; other persistence failures remain fatal
when the transaction flushes. This preserves the prior fatal-storage regression.
Read-only snapshots continue to see only the previous or next committed document.

Archive preparation, archive data and index acknowledgements still use the
existing fsync protocol for every acknowledged event, before committed state/checkpoint publication.
Archive failures retain the existing explicitly unacknowledged pending evidence
(`archive_written=false`) while holding the checkpoint. They never increment
committed health or publish the candidate process graph.
One source turn holds the existing archive scope lock and reuses its validated
index. An error discards that cache immediately; a later attempt recovers from
durable index/journal evidence. Index persistence itself is deliberately retained
per event. There is no new storage format, dependency or database migration.

Channels are visited in deterministic round-robin order, one query of at most
64 records per turn. Due snapshots are checked between turns. Empty channels
cannot trigger an idle sleep while another channel has known backlog. Snapshot
deltas retain their queues and drain at most 64 records per source per tick,
with a 250 ms admission budget; unfinished deltas run on subsequent turns rather
than waiting another snapshot period. A held source retains its queue and cannot
be replaced by a newer snapshot. Existing collector-output and snapshot-array
capacity limits remain. Storage is still a bounded full-state JSON engine;
retained state and archive index costs still grow with history.

## Measurement method

Test-only counters record bytes passed to successful state, index, archive,
append-journal and ownership-metadata writes. These are logical file-write
bytes, not physical disk traffic, process I/O counters, filesystem metadata,
write-cache amplification or estimates based on file sizes. Timers separately
cover state serialization, state persistence, health calls, index persistence
and scheduling turns. Health timing includes nested persistence in singleton
mode; it must not be added to the other timers.

Fixed synthetic Sysmon XML includes valid metadata, a repeated process identity,
a 1 KiB textual field and a labelled secret canary. Privacy is enabled and
mandatory; all raw/analyzed/archive counts, final checkpoints and canary absence
are asserted. Incoming records are generated in chunks of 64; the full workload
is never queued in memory. No live sources or production policies are modified.
Benchmarks use the unoptimized test build on this Windows host, not a release
throughput claim. Initialization and final read-only verification are outside
the timed ingestion interval.
Focused verification also ran on this host during the larger workloads; timing
results are local preflight observations, not isolated performance certification.

The initial 500-event preflight wrote 45,544,514 bytes (91,089 B/event),
16.83 events/s, versus a directly measured singleton path of 1,180,359,598 bytes
(2,360,719 B/event), 4.29 events/s: **96.14% fewer logical write bytes**.
The singleton run was deliberately capped at 500 events. Its 1,000 state writes
confirm the old runtime's event-save plus health-save mechanism. Larger baseline
runs would repeat unnecessary quadratic writes and were not executed.

An initial one-second admission window produced only about 16 events per
transaction: 31 state writes for 500 events, 126 for 2,000. The 10,000-event
attempt on that superseded version was stopped, and is not claimed as a completed
measurement. `R10-benchmark-window-1s.csv` preserves its completed 500/2,000 rows.
The final five-second window was selected to approach the 64-record count cap
without changing the durable per-event archive protocol. Final workload results
are in `R10-benchmark-batch.csv`; the initial gate is preserved separately in
`R10-benchmark-preflight.csv` and the direct singleton baseline in
`R10-benchmark-singleton.csv`.

For larger workloads the CSV also gives a conservative baseline state-write
lower bound: `min_record_bytes * N * (N + 1)`, accounting for those two writes
per event. `min_record_bytes` is the smallest serialized raw-plus-analyzed pair
in the first chunk, minus 64 bytes for timestamp/identity spelling variation.
That bound excludes collection wrappers, entities, health, archive and journal
writes. It is a calculated comparison on the same fixtures, not an executed
large baseline. Actual new logical writes include all instrumented sinks.

Scheduling uses a 30 ms synthetic readiness probe at source-turn boundaries,
scaled down from the configured live interval so short workloads exercise it.
It measures dispatch delay under ingestion, not Windows snapshot-command duration
or live 30-second cadence. The CSV distinguishes p95 source-turn time, p95
state serialization/persistence time, and p95 batch age through durable state
acknowledgement. Singleton acknowledgement latency is measured per event.

The preflight passed before proceeding to the requested larger synthetic
workloads. No full soak, release build, push, merge or production change was run.

## Final workload measurements

Bytes use decimal units. Commit latency below is p95 batch age through durable
state acknowledgement; the per-event archive is acknowledged earlier.

| Events | Total logical bytes | Bytes/event | Events/s | p95 commit (ms) | Max scheduling delay (ms) | State writes | Reduction vs baseline lower bound |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 500 | 21,180,229 | 42,360 | 14.45 | 5,216.5 | 6,046.9 | 10 | 98.16% |
| 2,000 | 251,861,080 | 125,931 | 14.99 | 5,134.7 | 6,144.5 | 33 | 98.63% |
| 10,000 | 7,453,524,567 | 745,352 | 9.00 | 8,195.7 | 12,510.2 | 200 | 98.38% |

The final 500-event direct comparison is **98.21% less logical I/O** than the
measured 1,180,359,598-byte singleton run. Larger baseline comparisons use the
conservative calculated bound described above.

Separate cumulative profiles (milliseconds; overlapping health timing as noted):

| Events | State serialization | State persistence | Health calls | Index serialization/persistence | Standalone health state bytes | Index bytes |
|---:|---:|---:|---:|---:|---:|---:|
| 500 | 1,337.9 | 98.1 | 807.7 | 3,041.5 | 0 | 4,929,894 |
| 2,000 | 12,024.9 | 743.8 | 2,683.9 | 14,779.9 | 0 | 78,219,144 |
| 10,000 | 372,870.6 | 24,028.8 | 11,235.4 | 175,871.9 | 0 | 1,951,095,144 |

All three fixed-workload gates passed with **98.16–98.63% less logical write
I/O** against the conservative comparable baseline. The 10,000-event run reached
checkpoint 10,000 with 10,000 raw records, analyzed records and archive lines;
the final read-only reopening/count and canary checks passed. The largest benchmark
batch contained 64 events / 292,800 bytes. Every health update was coalesced into
a state transaction; health caused zero standalone state-write bytes.

Throughput still falls as retained history grows: 14.99 events/s at 2,000 versus
9.00 at 10,000 in this unoptimized preflight. State serialization and durable
archive-index replacement remain the principal measured scaling costs. These
results meet the requested logical-write reduction target; they do not certify
release/live backlog-drain performance or eliminate quadratic cost.

The CSV retains state-write duration and source-turn p95 separately from batch
acknowledgement latency. Scheduling tests/probes omit native Windows query and
snapshot subprocess time; the existing 120-second subprocess timeout and
filesystem stalls can still delay service. There is no hard real-time guarantee.

To repeat only the bounded synthetic workload on an isolated local test directory:

```powershell
$env:R10_SINGLETON = $null
$env:R10_WORKLOADS = '500,2000,10000'
$env:R10_BENCH_CSV = Join-Path (Get-Location) 'R10-benchmark-recheck.csv'
cargo test --locked --lib r10_fixed_workload_benchmark -- --ignored --nocapture
```

The benchmark fails its gate before proceeding to the next workload if reduction
falls below 90%. It never requests live telemetry. A direct singleton comparison
is guarded to permit only 500 events.

Batching reduces the write constant; it does not remove quadratic serialization
and index-rewrite cost as retained history grows. For materially larger histories,
recommend operator review of a durable incremental event/checkpoint journal with
periodic compaction and incremental archive receipts. That design was not
implemented here; any storage-engine migration needs a separately approved scope.

## Focused verification

Final focused regression checks: **150 tests passed**, no failures:

- R10 unit cases: 9; default-ignored benchmark selected separately.
- Prior AgentRuntime cases: 16, including fatal persistence, independent-source
  holds, source replay, archive retry and pagination.
- Prior storage cases: 45, including writer exclusion, concurrent read-only
  snapshots, capacity, fallback/restoration, incomplete append and temporary recovery.
- Prior collector cases: 14, including UTF-16 validation, source identity and gaps.
- Privacy integration cases: 50 across `privacy_final`, `privacy_live`,
  `privacy_pipeline`, `privacy_round3`, `privacy_v4` and `r10_privacy`.
- Detection/storage CLI cases: 16; the unrelated release analysis benchmark stayed ignored.

R10 crash checks use abrupt child-process exit at ten points: pending batch
before state publication, mid-batch after archive acknowledgement, partial state
write, synced temporary state, published state, completed batch return, partial archive append, archive
write before sync, archive sync before index acknowledgement, and durable index
before pending removal. Recovery/replay asserts aligned raw/analyzed counts,
checkpoints, unique archive identities and exact deterministic findings against
analysis of the same original fixtures. All surviving state, journal, temporary
and archive files are scanned for the canary before and after recovery.

Count, actual serialized byte and elapsed-budget boundaries are exercised without
timing sleeps. Immutable readers observe only the old or fully published batch.
Snapshot backlog tests prove bounded per-tick drain, at most two retained queues,
continued historical-source progress and no idle sleep caused by an independent
empty channel. The 8 MiB limit bounds new transaction data, not total resident
memory; retained state, bounded source output, snapshot inventories and the
bounded archive index remain separate memory consumers.

Final commands (the separate test target avoids replacing the running benchmark
executable on Windows):

```text
cargo test --locked --offline --lib --target-dir target/r10-focused -j 1 r10_ -- --nocapture
cargo test --locked --offline --lib --target-dir target/r10-focused -j 1 Agent::AgentRuntime -- --skip r10_ --nocapture
cargo test --locked --offline --lib --target-dir target/r10-focused -j 1 Store:: -- --skip r10_ --nocapture
cargo test --locked --offline --lib --target-dir target/r10-focused -j 1 Collector:: -- --skip r10_ --nocapture
cargo test --locked --test r10_privacy --test privacy_live --test privacy_v4 --test privacy_final --test privacy_round3 --test privacy_pipeline -- --nocapture
cargo test --locked --test storage_cli --test detection -- --nocapture
cargo fmt --all -- --check
cargo check --locked
cargo clippy --locked --all-targets -j 1 -- -D warnings
git diff --check
```

All prior test functions remain. The prior 169-pass full regression baseline was
not rerun in full; full-suite and release-build verification remain with the
operator as requested. No exact historical/live reproduction or live throughput
acceptance is claimed by this synthetic preflight.

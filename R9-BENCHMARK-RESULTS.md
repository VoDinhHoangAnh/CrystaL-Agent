# R9 benchmark results

The 500-event workload improved **3.79x**, from 7.42 to 28.07 events/second, exceeding the requested 2x target in this synthetic workload. Durability operations and archive acknowledgement remain unchanged. These measurements do not establish live Windows collection or R6/R7/SCM runtime acceptance.

## Provenance and method

- Before: R8 commit `1f963ba9af9ec437932b40ee95981c756c80175d`, before storage optimization. After: R9 commit `de0fb353b6e6a3c1344521c054a99620d3c78f03`.
- Windows NT 10.0.26200.0, eight logical processors visible; rustc 1.100.0 / cargo 1.100.0. Same local D: workspace/cache/storage, compiler and release settings for both passes. No storage-engine or dependency change.
- `CARGO_BUILD_JOBS=1`, `CARGO_INCREMENTAL=0`, `CARGO_TARGET_DIR=D:\DACN\Agent\BuildCache\CrystaL-Codex`; `cargo build --locked --release -j 1 --example ingestion_bench`.
- Harness: `examples/ingestion_bench.rs`; runner: `scripts/benchmark-r9.ps1`. Invoke the release example with `100`, `500` or `1000` plus a fresh directory. Runner commands were entered directly because the default shell disallowed script files; no execution policy was changed. Raw outputs: `R9-benchmark-before.txt` and `R9-benchmark-after.txt`.
- Each pass runs fresh isolated directories under `target/r9-benchmark`, one workload at a time. Events cycle process/network/authentication; UTC source time, source keys, addresses, account population and canary values are fixed. Typed normalized facts are supplied directly. Each event durably appends its category archive, commits raw/normalized state plus checkpoint, then saves collector health. This exercises the storage contract and two state writes per event; it excludes real collection, XML normalization, process-graph resolution and service hosting.
- Timed ingestion includes fixture construction, archive, event commit, health write and file-size probes; setup and recovery/query verification are outside ingestion time. Commit latency covers archive through health save, matching that storage sequence. Stage timings identify archive/event-state/health components.
- CPU uses GetProcessTimes (kernel + user seconds); peak working set uses K32GetProcessMemoryInfo. Both cover the entire benchmark process, including setup/recovery/query/canary checks. CPU is not a system utilization percentage. Recovery times JsonStore::open on the committed state; analysis time includes opening a read-only snapshot and reconstructing findings.
- State logical bytes written sum state-file lengths after each event and health write. Archive bytes include category and control/index artifacts. Physical disk writes, metadata writes, cache effects, archive write amplification and power-loss durability were not measured.
- One sample per size per pass; no statistical confidence interval. Before-1000 overlapped a focused development build/test for part of its run, so that wall-time comparison has additional scheduling/I/O noise. The target before-500 completed before that work, and all after workloads ran without concurrent tests/builds. OS/cache/antivirus effects remain possible in all samples.

Release example SHA-256:

| Before | After |
|---|---|
| `23cefee7391f7cd1960000754bb44a3fafa7f4c99476acb757e8c70d818c593b` | `4177e3b1ab7fc6efd60512f20d816c385f04c8e70bd3f7a45fe5bff1c633c7ad` |

The before example binary is preserved locally at `target/r9-benchmark/ingestion-before.exe`; synthetic data directories are retained locally and ignored by Git. Only benchmark examples were release-built; the operator's final application release build remains pending.

## Results

Each pair is before -> after. Sizes are bytes, time is seconds unless marked ms.

| Events | Ingestion time | Events/sec | Speedup | CPU seconds | Peak working set |
|---:|---:|---:|---:|---:|---:|
| 100 | 5.004 -> 3.048 | 19.98 -> 32.81 | 1.64x | 3.031 -> 1.031 | 8,896,512 -> 8,171,520 |
| 500 | 67.428 -> 17.810 | 7.42 -> 28.07 | 3.79x | 56.422 -> 7.813 | 17,584,128 -> 13,103,104 |
| 1000 | 245.354 -> 41.621 | 4.08 -> 24.03 | 5.89x | 219.859 -> 20.469 | 22,478,848 -> 19,120,128 |

| Events | Commit p50 ms | Commit p95 ms | Commit max ms | Recovery ms | Snapshot + analysis ms |
|---:|---:|---:|---:|---:|---:|
| 100 | 49.452 -> 29.693 | 67.605 -> 37.584 | 72.678 -> 49.809 | 29.882 -> 30.484 | 19.676 -> 19.748 |
| 500 | 125.855 -> 36.379 | 245.419 -> 41.121 | 311.582 -> 53.253 | 111.779 -> 102.718 | 98.191 -> 133.311 |
| 1000 | 242.768 -> 41.238 | 447.436 -> 53.778 | 700.132 -> 100.304 | 203.233 -> 200.320 | 206.342 -> 204.259 |

| Events | Archive time | Event-state time | Health-write time |
|---:|---:|---:|---:|
| 100 | 2.167 -> 2.177 | 1.426 -> 0.432 | 1.392 -> 0.418 |
| 500 | 10.861 -> 10.831 | 28.381 -> 3.534 | 28.062 -> 3.310 |
| 1000 | 22.922 -> 21.820 | 110.769 -> 10.059 | 111.347 -> 9.462 |

| Events | State bytes | Archive bytes (both) | Logical state bytes written | State write amplification |
|---:|---:|---:|---:|---:|
| 100 | 173,733 -> 111,286 | 93,110 | 17,618,065 -> 11,292,789 | 101.41x -> 101.48x |
| 500 | 866,713 -> 555,291 | 466,295 | 434,606,692 -> 278,451,688 | 501.44x -> 501.45x |
| 1000 | 1,733,526 -> 1,110,730 | 933,173 | 1,735,720,536 -> 1,112,138,918 | 1001.27x -> 1001.27x |

Amplification is logical state bytes written / final state bytes. Compact JSON reduces byte volume by about 36%; it does **not** change the asymptotic whole-document rewrite amplification. Initial empty-state writes and recovery privacy writes are not included in this counter. Each run verified exact analyzed-event count, reconstructed five findings and scanned all persisted files for the synthetic canary. No duplicate ingestion was used to inflate throughput.

## Interpretation and remaining limits

On before-500, event-state and health writes accounted for 56.44 of 67.43 seconds, making them the measured bottleneck. Re-transforming all previously sanitized state incurred repeated serialization, allocation, redaction and deserialization. R9 validates inserted records in their persisted context and trusts the private sanitized Document invariant established at open/recovery; compact serialization reduces state bytes. Existing boundary tests, a complete-document invariant test, crash/replay tests and focused privacy tests passed. No privacy or fsync step at an untrusted insertion boundary was removed.

After-500 spends 10.83 of 17.81 seconds in the archive, which is now the dominant stage. Receipt-index persistence, ownership validation and fsyncs remain intact. A receipt cache or batch commit was not justified for this change because its invalidation/recovery contract would add risk beyond the achieved target. Recovery and analysis still sanitize/read the complete committed state and do not show a material improvement; after-500 analysis was slower in its single sample.

Whole-state serialization and health writes remain O(retained state) per event. Throughput declines as state grows; these small synthetic measurements are not a sustainable production-rate guarantee. The 256 MiB state cap, 64 MiB/1 MiB collector-output caps, configurable per-channel batch size, bounded detection analysis and existing archive capacities fail closed rather than silently discard input. Slow storage or full archives hold checkpoints and expose degraded health. Historical source rollover and unobserved snapshot changes remain operational limitations. No SQLite migration, batching or weaker durability was introduced.

Pending: operator full Cargo regression and final application release build; all live R6/R7 network/RDP and SCM acceptance deferred to R10. No real authentication failures, service installation, production policy changes, push or merge were performed.

use super::{
    privacy_tests::{event, test_config},
    *,
};
use crate::Store::runtime_metrics;

#[test]
fn r10_empty_channel_cannot_insert_idle_sleep_while_another_has_backlog() {
    let mut work = BacklogWork::default();
    for _ in 0..1000 {
        work.observe("Sysmon", true);
        for channel in ["Security", "System", "LSM", "RCM"] {
            work.observe(channel, false);
        }
        assert!(work.active());
        assert_eq!(work.channels.len(), 1);
    }
    work.observe("Sysmon", false);
    assert!(!work.active());
}

#[test]
fn r10_snapshot_scheduling_under_sustained_backlog_is_bounded() {
    let cfg = test_config();
    let mut store = JsonStore::open_with_policy(&cfg.json_path, cfg.privacy_policy()).unwrap();
    let mut archive = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0)
        .with_privacy_policy(cfg.privacy_policy());
    let mut graph = ProcessGraph::default();
    let mut failures = ChannelFailures::default();
    let mut snapshots = SnapshotProgress::default();
    let mut records: Vec<_> = (1..=130)
        .map(|i| {
            let mut raw = event("snapshot.process", i);
            raw.snapshot = true;
            raw
        })
        .collect();
    records.push({
        let mut raw = event("snapshot.network", 1);
        raw.snapshot = true;
        raw
    });
    let mut fresh = Some(crate::Collector::snapshot::SnapshotBatch {
        records,
        next: Default::default(),
    });
    let mut previous_pending = 131;
    let stop = AtomicBool::new(false);
    let mut turns = 0;
    loop {
        // Simulate a source with continuous historical work before each due tick.
        process_records(
            &mut store,
            &mut graph,
            &mut archive,
            vec![event("Sysmon", turns + 1)],
            &cfg,
            &mut failures,
            &stop,
        )
        .unwrap();
        snapshots
            .tick(
                &mut store,
                &mut graph,
                &mut archive,
                fresh.take(),
                (&cfg, &stop),
                &mut failures,
            )
            .unwrap();
        let pending: usize = snapshots.pending.values().map(|p| p.records.len()).sum();
        assert!(pending < previous_pending);
        assert!(previous_pending - pending <= 2 * crate::Store::BATCH_COUNT);
        assert!(snapshots.pending.len() <= 2);
        assert_eq!(store.checkpoint("Sysmon"), turns + 1);
        if turns == 0 {
            assert!(pending > 0);
        }
        turns += 1;
        if pending == 0 {
            break;
        }
        previous_pending = pending;
        assert!(turns <= 131);
    }
    assert_eq!(store.health("snapshot.process").committed_events, 130);
    assert_eq!(store.health("snapshot.network").committed_events, 1);
    assert!(snapshots.pending.is_empty());
    drop(store);
    fs::remove_dir_all(cfg.data_dir).unwrap();
}

fn benchmark_event(i: i64) -> RawEnvelope {
    let xml = format!(
        "<Event><System><Provider Name=\"Microsoft-Windows-Sysmon\"/><EventID>1</EventID><EventRecordID>{i}</EventRecordID><TimeCreated SystemTime=\"2026-12-01T00:00:00Z\"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>benchmark-host</Computer></System><EventData><Data Name=\"ProcessGuid\">{{11111111-2222-3333-4444-555555555555}}</Data><Data Name=\"ProcessId\">42</Data><Data Name=\"Image\">C:\\Program Files\\synthetic.exe</Data><Data Name=\"CommandLine\">tool --token=R10_BENCH_CANARY --safe keep</Data><Data Name=\"Description\">{}</Data></EventData></Event>",
        "x".repeat(1024)
    );
    let mut raw = crate::Collector::source::envelope(
        xml,
        "Microsoft-Windows-Sysmon/Operational",
        &[1],
        "benchmark-generation",
        "benchmark-agent",
    )
    .unwrap();
    raw.observed_at = raw.event_time;
    raw
}

fn percentile(values: &mut [f64]) -> f64 {
    values.sort_by(f64::total_cmp);
    values[((values.len() * 95).div_ceil(100)).saturating_sub(1)]
}

#[test]
#[ignore = "bounded R10 local preflight; explicitly selected workloads only"]
fn r10_fixed_workload_benchmark() {
    let workloads = std::env::var("R10_WORKLOADS").unwrap_or_else(|_| "500".into());
    let output = std::env::var("R10_BENCH_CSV").expect("explicit evidence path required");
    let mut csv = String::from(
        "mode,events,total_logical_bytes,bytes_per_event,events_per_second,p95_turn_ms,p95_state_commit_ms,max_snapshot_delay_ms,state_bytes,health_state_bytes,index_bytes,archive_bytes,journal_bytes,metadata_bytes,state_serialization_ms,state_persistence_ms,health_ms,index_persistence_ms,state_writes,max_batch_count,max_batch_bytes,baseline_state_lower_bound,reduction_vs_lower_bound_pct,p95_batch_ack_ms\n",
    );
    for n in workloads.split(',').map(|s| s.parse::<usize>().unwrap()) {
        assert!([500, 2000, 10000].contains(&n));
        let singleton = std::env::var("R10_SINGLETON").is_ok();
        assert!(
            !singleton || n == 500,
            "baseline disk preflight limited to 500 events"
        );
        let mut cfg = test_config();
        cfg.queue_size = crate::Store::BATCH_COUNT;
        let mut store = JsonStore::open_with_policy(&cfg.json_path, cfg.privacy_policy()).unwrap();
        let mut archive = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0)
            .with_privacy_policy(cfg.privacy_policy());
        let mut graph = ProcessGraph::default();
        let mut failures = ChannelFailures::default();
        const SOURCE: &str = "Microsoft-Windows-Sysmon/Operational";
        store
            .save_health(CollectorHealth {
                collector_id: SOURCE.into(),
                events_seen: n as u64,
                ..Default::default()
            })
            .unwrap();
        runtime_metrics::take();
        let started = Instant::now();
        let interval = Duration::from_millis(30); // Scaled scheduling probe, no Windows snapshot command.
        let mut due = started + interval;
        let mut max_delay = Duration::ZERO;
        let mut transactions = Vec::new();
        let mut singleton_latencies = Vec::new();
        let mut min_record_bytes = 0;
        for first in (1..=n).step_by(crate::Store::BATCH_COUNT) {
            let last = (first + crate::Store::BATCH_COUNT - 1).min(n);
            let transaction = Instant::now();
            if singleton {
                for i in first..=last {
                    let commit_started = Instant::now();
                    ingest(
                        &mut store,
                        &mut graph,
                        &mut archive,
                        benchmark_event(i as i64),
                        &cfg,
                    )
                    .unwrap();
                    singleton_latencies.push(commit_started.elapsed().as_secs_f64() * 1000.0);
                }
            } else {
                // Allocation and normalization are included in throughput/latency.
                process_records(
                    &mut store,
                    &mut graph,
                    &mut archive,
                    (first..=last).map(|i| benchmark_event(i as i64)).collect(),
                    &cfg,
                    &mut failures,
                    &AtomicBool::new(false),
                )
                .unwrap();
            }
            transactions.push(transaction.elapsed().as_secs_f64() * 1000.0);
            let now = Instant::now();
            if now >= due {
                max_delay = max_delay.max(now - due);
                due = now + interval;
            }
            if first == 1 {
                let doc: serde_json::Value =
                    serde_json::from_slice(&fs::read(&cfg.json_path).unwrap()).unwrap();
                min_record_bytes = doc["raw_events"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .zip(doc["analyzed_events"].as_array().unwrap())
                    .map(|(raw, analyzed)| {
                        serde_json::to_vec(raw).unwrap().len()
                            + serde_json::to_vec(analyzed).unwrap().len()
                    })
                    .min()
                    .unwrap()
                    .saturating_sub(64);
            }
        }
        let elapsed = started.elapsed().as_secs_f64();
        let mut metrics = runtime_metrics::take();
        let total = metrics.state_bytes
            + metrics.index_bytes
            + metrics.archive_bytes
            + metrics.journal_bytes
            + metrics.metadata_bytes;
        // Previous live ingestion saved state at commit_event AND at save_health
        // for each event. Exclude all other baseline writes from this bound.
        let lower_bound = min_record_bytes as u64 * n as u64 * (n as u64 + 1);
        let reduction = 100.0 * (1.0 - total as f64 / lower_bound as f64);
        let p95_state = percentile(&mut metrics.flush_ms);
        let p95_transaction = percentile(&mut transactions);
        let p95_ack = if singleton {
            percentile(&mut singleton_latencies)
        } else {
            percentile(&mut metrics.batch_ack_ms)
        };
        assert_eq!(store.checkpoint(SOURCE), n as i64);
        assert_eq!(store.stats().raw_count, n);
        assert_eq!(store.stats().analyzed_count, n);
        assert_eq!(store.health(SOURCE).committed_events, n as u64);
        assert!(metrics.max_batch_count <= crate::Store::BATCH_COUNT);
        assert!(metrics.max_batch_bytes <= 8 * 1024 * 1024);
        let mode = if singleton { "singleton" } else { "batch" };
        let row = format!(
            "{mode},{n},{total},{:.2},{:.2},{p95_transaction:.3},{p95_state:.3},{:.3},{},{},{},{},{},{},{:.3},{:.3},{:.3},{:.3},{},{},{},{lower_bound},{reduction:.3},{p95_ack:.3}\n",
            total as f64 / n as f64,
            n as f64 / elapsed,
            max_delay.as_secs_f64() * 1000.0,
            metrics.state_bytes,
            metrics.health_state_bytes,
            metrics.index_bytes,
            metrics.archive_bytes,
            metrics.journal_bytes,
            metrics.metadata_bytes,
            metrics.state_serialization_ns as f64 / 1e6,
            metrics.state_persistence_ns as f64 / 1e6,
            metrics.health_ns as f64 / 1e6,
            metrics.index_ns as f64 / 1e6,
            metrics.state_writes,
            metrics.max_batch_count,
            metrics.max_batch_bytes
        );
        println!("R10 {row}");
        csv.push_str(&row);
        // Persist evidence before enforcing the acceptance gate.
        fs::write(&output, &csv).unwrap();
        let state = fs::read_to_string(&cfg.json_path).unwrap();
        assert!(!state.contains("R10_BENCH_CANARY"));
        assert_eq!(
            fs::read_to_string(cfg.log_dir.join("Sysmon.log"))
                .unwrap()
                .lines()
                .count(),
            n
        );
        drop(store);
        let snapshot =
            crate::Store::JsonSnapshot::open_with_policy(&cfg.json_path, cfg.privacy_policy())
                .unwrap();
        assert_eq!(snapshot.stats().raw_count, n);
        drop(snapshot);
        drop(archive);
        fs::remove_dir_all(cfg.data_dir).unwrap();
        if !singleton {
            assert!(
                reduction >= 90.0,
                "bounded batching misses logical I/O target: {reduction:.2}%"
            );
        }
    }
}

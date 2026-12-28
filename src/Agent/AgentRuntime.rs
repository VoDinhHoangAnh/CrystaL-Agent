use std::{
    collections::{HashMap, HashSet},
    error::Error,
    fs,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
#[cfg(all(test, windows))]
#[path = "R10RuntimeTests.rs"]
mod r10_runtime;

#[derive(Debug, PartialEq, Eq)]
enum IngestFailure {
    PrivacyValidation,
    Archive,
    Storage,
}

#[cfg(windows)]
#[derive(Default)]
struct BacklogWork {
    channels: HashSet<String>,
}
#[cfg(windows)]
impl BacklogWork {
    fn observe(&mut self, channel: &str, has_records: bool) {
        if has_records {
            self.channels.insert(channel.into());
        } else {
            self.channels.remove(channel);
        }
    }
    fn active(&self) -> bool {
        !self.channels.is_empty()
    }
}

#[derive(Default)]
struct ChannelFailures {
    // Event-log holds re-probe without skipping the checkpoint. Snapshot deltas
    // have no replay contract and remain held after permanent/repeated failures.
    entries: HashMap<String, (u8, Instant)>,
}
impl ChannelFailures {
    fn from_store(store: &JsonStore) -> Self {
        let mut failures = Self::default();
        // Snapshot deltas cannot replay from a checkpoint. Persist their hold across
        // restart until an operator has resolved the pending data and cleared health.
        for health in store.stats().collectors {
            if matches!(
                health.collector_id.as_str(),
                "snapshot.process" | "snapshot.network"
            ) && health.status == "degraded"
                && matches!(
                    health.reason.as_str(),
                    "privacy_validation" | "archive_error"
                )
            {
                failures
                    .entries
                    .insert(health.collector_id, (3, Instant::now()));
            }
        }
        failures
    }
    fn eligible(&self, source: &str) -> bool {
        self.entries.get(source).is_none_or(|(attempts, next)| {
            Instant::now() >= *next
                && (*attempts < 3
                    || (!source.starts_with("snapshot.")
                        && next.elapsed() >= Duration::from_secs(300)))
        })
    }
    fn reject(
        &mut self,
        store: &mut JsonStore,
        source: &str,
        reason: &str,
        permanent: bool,
    ) -> Result<(), String> {
        let previous = self.entries.get(source).map_or(0, |entry| entry.0);
        self.entries.insert(
            source.into(),
            (
                if permanent {
                    3
                } else {
                    previous.saturating_add(1)
                },
                Instant::now() + Duration::from_secs(30),
            ),
        );
        store.save_health(CollectorHealth {
            collector_id: source.into(),
            status: "degraded".into(),
            reason: reason.into(),
            events_seen: store.health(source).events_seen,
            last_error: Some("source held; checkpoint not advanced".into()),
            consecutive_failures: store.health(source).consecutive_failures.saturating_add(1),
            checkpoint_position: store.checkpoint(source),
            retry_at: if source.starts_with("snapshot.") && (permanent || previous >= 2) {
                None
            } else {
                Some(
                    chrono::Utc::now()
                        + chrono::Duration::seconds(if permanent || previous >= 2 {
                            330
                        } else {
                            30
                        }),
                )
            },
            ..store.health(source)
        })
    }
    fn recovered(&mut self, store: &mut JsonStore, source: &str) -> Result<(), String> {
        if self.entries.remove(source).is_some() {
            store.save_health(CollectorHealth {
                collector_id: source.into(),
                status: "healthy".into(),
                reason: "recovered".into(),
                events_seen: store.health(source).events_seen,
                last_error: None,
                retry_at: None,
                consecutive_failures: 0,
                last_success: Some(chrono::Utc::now()),
                ..store.health(source)
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
fn process_records(
    store: &mut JsonStore,
    graph: &mut ProcessGraph,
    archive: &mut FileLogArchive,
    records: Vec<RawEnvelope>,
    cfg: &Config,
    failures: &mut ChannelFailures,
    stop: &AtomicBool,
) -> Result<(), String> {
    store.begin_event_batch()?;
    archive.begin_batch();
    let result = process_records_inner(store, graph, None, archive, records, (cfg, stop, failures));
    archive.finish_batch();
    store.finish_event_batch()?;
    result
}

fn process_records_inner(
    store: &mut JsonStore,
    graph: &mut ProcessGraph,
    mut engine: Option<&mut Risk::BehaviorEngine>,
    archive: &mut FileLogArchive,
    records: Vec<RawEnvelope>,
    context: (&Config, &AtomicBool, &mut ChannelFailures),
) -> Result<(), String> {
    let (cfg, stop, failures) = context;
    let mut held = HashSet::new();
    let mut succeeded = HashSet::new();
    for raw in records {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let source = raw.source.clone();
        let record_id = raw
            .source_event_key
            .rsplit_once('|')
            .and_then(|(_, id)| id.parse::<i64>().ok());
        let snapshot = raw.snapshot;
        if held.contains(&source) || !failures.eligible(&source) {
            continue;
        }
        match ingest_with_engine(store, graph, engine.as_deref_mut(), archive, raw, cfg) {
            Ok(()) => {
                succeeded.insert(source);
            }
            Err(IngestFailure::PrivacyValidation) => {
                failures.reject(store, &source, "privacy_validation", true)?;
                let mut health = store.health(&source);
                health.rejected_record_id = record_id;
                store.save_health(health)?;
                held.insert(source);
            }
            Err(IngestFailure::Archive) => {
                // Snapshot deltas have no replay contract: hold the source until operator recovery.
                failures.reject(store, &source, "archive_error", snapshot)?;
                held.insert(source);
            }
            Err(IngestFailure::Storage) => {
                return Err("storage writer failed; agent stopped for recovery".into());
            }
        }
    }
    if !stop.load(Ordering::Relaxed) {
        for source in succeeded.difference(&held) {
            failures.recovered(store, source)?;
        }
    }
    Ok(())
}

#[cfg(windows)]
#[cfg(test)]
fn process_event_batches(
    store: &mut JsonStore,
    graph: &mut ProcessGraph,
    archive: &mut FileLogArchive,
    batches: Vec<crate::Collector::ChannelBatch>,
    cfg: &Config,
    failures: &mut ChannelFailures,
    stop: &AtomicBool,
) -> Result<(), String> {
    process_event_batches_with_engine(store, graph, None, archive, batches, cfg, failures, stop)
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn process_event_batches_with_engine(
    store: &mut JsonStore,
    graph: &mut ProcessGraph,
    mut engine: Option<&mut Risk::BehaviorEngine>,
    archive: &mut FileLogArchive,
    batches: Vec<crate::Collector::ChannelBatch>,
    cfg: &Config,
    failures: &mut ChannelFailures,
    stop: &AtomicBool,
) -> Result<(), String> {
    store.begin_event_batch()?;
    archive.begin_batch();
    for batch in batches {
        if !failures.eligible(&batch.channel) {
            continue;
        }
        let records = match batch.records {
            Err(crate::Collector::CollectionFailure::RejectedPrefix(prefix, error)) => {
                let mut health = store.health(&batch.channel);
                health.events_seen = health.events_seen.saturating_add(prefix.len() as u64);
                store.save_health(health)?;
                process_records_inner(
                    store,
                    graph,
                    engine.as_deref_mut(),
                    archive,
                    prefix,
                    (cfg, stop, failures),
                )?;
                failures.reject(store, &batch.channel, error.code(), false)?;
                continue;
            }
            records => records,
        };
        match records {
            Ok(records) => {
                let mut health = store.health(&batch.channel);
                health.events_seen = health.events_seen.saturating_add(records.len() as u64);
                store.save_health(health)?;
                process_records_inner(
                    store,
                    graph,
                    engine.as_deref_mut(),
                    archive,
                    records,
                    (cfg, stop, failures),
                )?;
                if !stop.load(Ordering::Relaxed) && failures.eligible(&batch.channel) {
                    failures.recovered(store, &batch.channel)?;
                    let mut health = store.health(&batch.channel);
                    health.status = "healthy".into();
                    health.reason = "query_succeeded".into();
                    health.last_success = Some(chrono::Utc::now());
                    health.last_error = None;
                    health.retry_at = None;
                    health.consecutive_failures = 0;
                    health.checkpoint_position = store.checkpoint(&batch.channel);
                    store.save_health(health)?;
                }
            }
            Err(error) => {
                let privacy = matches!(
                    error,
                    crate::Collector::CollectionFailure::PrivacyValidation
                );
                failures.reject(
                    store,
                    &batch.channel,
                    if privacy {
                        "privacy_validation"
                    } else if let crate::Collector::CollectionFailure::Source(error) = error {
                        error.code()
                    } else {
                        "collection_error"
                    },
                    privacy,
                )?;
            }
        }
    }
    archive.finish_batch();
    store.finish_event_batch()
}
use uuid::Uuid;

use crate::Repository::RepositoryReader;
use crate::{
    Config::Config,
    Model::{CollectorHealth, PersistInput, RawEnvelope},
    ProcessGraph::ProcessGraph,
    Risk,
    Store::{FileLogArchive, JsonStore},
};

pub fn run(cfg: Config) -> Result<(), Box<dyn Error>> {
    #[cfg(windows)]
    {
        run_until(cfg, Arc::new(AtomicBool::new(false))).map_err(Into::into)
    }
    #[cfg(not(windows))]
    {
        let _ = cfg;
        Err("live Windows collection is available only on Windows".into())
    }
}

pub fn run_until(cfg: Config, stop: Arc<AtomicBool>) -> Result<(), String> {
    fs::create_dir_all(&cfg.data_dir).map_err(|e| e.to_string())?;
    let mut store = JsonStore::open_with_policy(&cfg.json_path, cfg.privacy_policy())?;
    let mut log_archive = FileLogArchive::new(
        cfg.log_dir.clone(),
        cfg.fallback_log_dirs.clone(),
        cfg.log_min_free_bytes,
    )
    .with_privacy_policy(cfg.privacy_policy())
    .with_control_dir(cfg.data_dir.join("archive-control"))
    .with_configured_limits()?;
    let id_path = cfg.data_dir.join("agent-id");
    let agent_id = if id_path.is_file() {
        fs::read_to_string(&id_path)
            .map_err(|e| e.to_string())?
            .trim()
            .to_owned()
    } else {
        let id = Uuid::new_v4().to_string();
        fs::write(&id_path, format!("{id}\n")).map_err(|e| e.to_string())?;
        id
    };
    let host = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown".into());
    store.ensure_agent(&agent_id, &host)?;
    let mut graph = store.process_graph();
    let rule_pack = cfg.load_rule_pack()?;
    let mut engine = Risk::BehaviorEngine::new(rule_pack, std::process::id() as i64)?;
    engine.warm_reload(store.analyzed_inputs(), &graph);
    #[cfg(windows)]
    let mut snapshots = SnapshotProgress::default();
    let mut failures = ChannelFailures::from_store(&store);
    println!(
        "CrystaL Agent starting\nagent_id={agent_id} version={}\ndata_dir={}\njson_state={}\nlog_dir={}\nlog_fallbacks={}\npolicy=observe-only",
        crate::Model::AGENT_VERSION,
        cfg.data_dir.display(),
        cfg.json_path.display(),
        cfg.log_dir.display(),
        cfg.fallback_log_dirs
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(";")
    );
    let mut last_snapshot = std::time::Instant::now() - cfg.snapshot_every;
    #[cfg(windows)]
    let mut channel_turn = 0usize;
    #[cfg(windows)]
    let mut backlog = BacklogWork::default();
    let mut last_retention = std::time::Instant::now() - Duration::from_secs(86_400);
    while !stop.load(Ordering::Relaxed) {
        #[cfg(windows)]
        let mut more_work;
        #[cfg(not(windows))]
        let more_work = false;
        if last_retention.elapsed() >= Duration::from_secs(86_400) {
            store.retain(
                cfg.raw_retention_days,
                cfg.normalized_retention_days,
                cfg.resolved_retention_days,
            )?;
            last_retention = std::time::Instant::now();
        }
        #[cfg(windows)]
        {
            let batches = crate::Collector::collect_event_logs(
                &cfg,
                &store,
                &agent_id,
                &stop,
                &mut channel_turn,
                |channel| failures.eligible(channel),
            );
            for batch in &batches {
                backlog.observe(
                    &batch.channel,
                    matches!(&batch.records, Ok(records) if !records.is_empty()),
                );
            }
            process_event_batches_with_engine(
                &mut store,
                &mut graph,
                Some(&mut engine),
                &mut log_archive,
                batches,
                &cfg,
                &mut failures,
                &stop,
            )?;
            backlog
                .channels
                .retain(|channel| failures.eligible(channel));
            more_work = backlog.active();
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let snapshot_due = last_snapshot.elapsed() >= cfg.snapshot_every;
            if snapshot_due || !snapshots.pending.is_empty() {
                let fresh = if snapshot_due
                    && failures.eligible("snapshot")
                    && snapshots.needs_fresh(&failures)
                {
                    match crate::Collector::collect_snapshots(
                        &cfg,
                        &agent_id,
                        &stop,
                        &snapshots.state,
                    ) {
                        Ok(batch) => Some(batch),
                        Err(_) => {
                            failures.reject(&mut store, "snapshot", "collection_error", false)?;
                            None
                        }
                    }
                } else {
                    None
                };
                snapshots.tick_with_engine(
                    &mut store,
                    &mut graph,
                    Some(&mut engine),
                    &mut log_archive,
                    fresh,
                    (&cfg, &stop),
                    &mut failures,
                )?;
                if snapshot_due {
                    last_snapshot += cfg.snapshot_every;
                    // Keep the cadence when one turn is late; coalesce missed
                    // periods instead of issuing obsolete catch-up snapshots.
                    if last_snapshot.elapsed() >= cfg.snapshot_every {
                        last_snapshot = Instant::now();
                    }
                }
                more_work |= snapshots
                    .pending
                    .keys()
                    .any(|source| failures.eligible(source));
            }
        }
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if !more_work {
            thread::sleep(Duration::from_secs(2));
        }
    }
    Ok(())
}

#[cfg(windows)]
struct PendingSnapshot {
    records: std::collections::VecDeque<RawEnvelope>,
    next: crate::Collector::snapshot::SnapshotState,
}
#[cfg(windows)]
#[derive(Default)]
struct SnapshotProgress {
    state: crate::Collector::snapshot::SnapshotState,
    pending: HashMap<String, PendingSnapshot>,
}
#[cfg(windows)]
impl SnapshotProgress {
    fn needs_fresh(&self, failures: &ChannelFailures) -> bool {
        ["snapshot.process", "snapshot.network"]
            .iter()
            .any(|source| !self.pending.contains_key(*source) && failures.eligible(source))
    }
    #[cfg(test)]
    fn tick(
        &mut self,
        store: &mut JsonStore,
        graph: &mut ProcessGraph,
        archive: &mut FileLogArchive,
        fresh: Option<crate::Collector::snapshot::SnapshotBatch>,
        context: (&Config, &AtomicBool),
        failures: &mut ChannelFailures,
    ) -> Result<(), String> {
        self.tick_with_engine(store, graph, None, archive, fresh, context, failures)
    }
    #[allow(clippy::too_many_arguments)]
    fn tick_with_engine(
        &mut self,
        store: &mut JsonStore,
        graph: &mut ProcessGraph,
        engine: Option<&mut Risk::BehaviorEngine>,
        archive: &mut FileLogArchive,
        fresh: Option<crate::Collector::snapshot::SnapshotBatch>,
        context: (&Config, &AtomicBool),
        failures: &mut ChannelFailures,
    ) -> Result<(), String> {
        store.begin_event_batch()?;
        archive.begin_batch();
        let (cfg, stop) = context;
        let result = self.tick_inner(store, graph, engine, archive, fresh, (cfg, stop, failures));
        archive.finish_batch();
        store.finish_event_batch()?;
        result
    }
    fn tick_inner(
        &mut self,
        store: &mut JsonStore,
        graph: &mut ProcessGraph,
        mut engine: Option<&mut Risk::BehaviorEngine>,
        archive: &mut FileLogArchive,
        fresh: Option<crate::Collector::snapshot::SnapshotBatch>,
        context: (&Config, &AtomicBool, &mut ChannelFailures),
    ) -> Result<(), String> {
        let (cfg, stop, failures) = context;
        store.writable()?;
        if let Some(batch) = fresh {
            failures.recovered(store, "snapshot")?;
            for source in ["snapshot.process", "snapshot.network"] {
                if self.pending.contains_key(source) || !failures.eligible(source) {
                    continue;
                }
                let records: std::collections::VecDeque<_> = batch
                    .records
                    .iter()
                    .filter(|raw| raw.source == source)
                    .cloned()
                    .collect();
                let mut health = store.health(source);
                health.events_seen = health.events_seen.saturating_add(records.len() as u64);
                store.save_health(health)?;
                self.pending.insert(
                    source.into(),
                    PendingSnapshot {
                        records,
                        next: batch.next.clone(),
                    },
                );
            }
        }
        for source in ["snapshot.process", "snapshot.network"] {
            if stop.load(Ordering::Relaxed) || !failures.eligible(source) {
                continue;
            }
            let Some(pending) = self.pending.get_mut(source) else {
                continue;
            };
            let turn_started = Instant::now();
            for _ in 0..crate::Store::BATCH_COUNT {
                let Some(raw) = pending.records.front() else {
                    break;
                };
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                if turn_started.elapsed() >= Duration::from_millis(250) {
                    break;
                }
                match ingest_with_engine(
                    store,
                    graph,
                    engine.as_deref_mut(),
                    archive,
                    raw.clone(),
                    cfg,
                ) {
                    Ok(()) => {
                        pending.records.pop_front();
                    }
                    Err(IngestFailure::PrivacyValidation) => {
                        failures.reject(store, source, "privacy_validation", true)?;
                        break;
                    }
                    Err(IngestFailure::Archive) => {
                        failures.reject(store, source, "archive_error", false)?;
                        break;
                    }
                    Err(IngestFailure::Storage) => {
                        return Err("storage writer failed; agent stopped for recovery".into());
                    }
                }
            }
            if pending.records.is_empty() && !stop.load(Ordering::Relaxed) {
                self.state.commit_source(&pending.next, source);
                self.pending.remove(source);
                failures.entries.remove(source);
                let mut health = store.health(source);
                health.status = "healthy".into();
                health.reason = "complete_snapshot".into();
                health.last_success = Some(chrono::Utc::now());
                health.last_error = None;
                health.retry_at = None;
                health.consecutive_failures = 0;
                store.save_health(health)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
fn ingest(
    store: &mut JsonStore,
    graph: &mut ProcessGraph,
    log_archive: &mut FileLogArchive,
    raw: RawEnvelope,
    cfg: &Config,
) -> Result<(), IngestFailure> {
    ingest_with_engine(store, graph, None, log_archive, raw, cfg)
}

fn transient_cmdline_for_analysis(raw: &RawEnvelope) -> Option<String> {
    if let Some(xml) = raw.xml.as_deref()
        && let Ok((_, data)) = crate::Normalize::parse_event_xml(xml)
        && let Some(cmd) = data.get("CommandLine").filter(|s| !s.trim().is_empty())
    {
        return Some(crate::Privacy::redact(cmd).0);
    }
    raw.payload
        .as_ref()
        .and_then(|p| p.get("process"))
        .and_then(|p| p.get("command_line"))
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(|cmd| crate::Privacy::redact(cmd).0)
}

fn ingest_with_engine(
    store: &mut JsonStore,
    graph: &mut ProcessGraph,
    engine: Option<&mut Risk::BehaviorEngine>,
    log_archive: &mut FileLogArchive,
    raw: RawEnvelope,
    cfg: &Config,
) -> Result<(), IngestFailure> {
    store.writable().map_err(|_| IngestFailure::Storage)?;
    let transient_cmd = if !cfg.collect_command_line && engine.is_some() {
        transient_cmdline_for_analysis(&raw)
    } else {
        None
    };
    // Validate/sanitize every carrier before graph state, archive writes or checkpoints.
    let mut n =
        crate::Normalize::normalize(&raw, cfg).map_err(|_| IngestFailure::PrivacyValidation)?;
    let raw = store
        .validate_raw(&raw)
        .map_err(|_| IngestFailure::PrivacyValidation)?;
    let mut candidate_graph = graph.clone();
    let resolution = candidate_graph.observe(&n);
    if n.event_type.is_empty() {
        n.event_type = "event".into();
    }
    let (mut assessment, mut suspicious_mark, pending_delta) = if let Some(eng) = engine.as_deref()
    {
        let out =
            eng.evaluate_readonly(&n, transient_cmd.as_deref(), &candidate_graph, &resolution);
        (out.assessment, out.suspicious_mark, Some(out.delta))
    } else {
        (Risk::analyze(&n, &resolution.instance_id), None, None)
    };
    // When PBRA_COLLECT_CMDLINE=false, ensure zero verbatim command-line tokens
    // persist in findings or Suspicious.log.
    if !cfg.collect_command_line {
        for finding in &mut assessment.findings {
            finding.matched_flags.clear();
        }
        if let Some(mark) = suspicious_mark.as_mut() {
            for rule in &mut mark.matched_rules {
                rule.matched_flags.clear();
            }
        }
    }
    let track_process = assessment.track && !resolution.instance_id.is_empty();
    let ip_key = n
        .network
        .as_ref()
        .and_then(|v| v.remote_ip.clone())
        .filter(|ip| !ip.starts_with("127.") && ip != "::1")
        .unwrap_or_default();
    let track_ip = assessment.track && !ip_key.is_empty();
    let input = PersistInput {
        normalized: n,
        process_instance_id: resolution.instance_id,
        parent_process_instance_id: resolution.parent_id,
        assessment,
        track_process,
        track_ip,
        ip_key,
    };
    let input = store
        .validate_input(&input)
        .map_err(|_| IngestFailure::PrivacyValidation)?;
    let checkpoint = if !raw.snapshot {
        raw.source_event_key
            .rsplit_once('|')
            .and_then(|(channel, value)| {
                value.parse::<i64>().ok().map(|id| {
                    (
                        if raw.source_event_key.starts_with("v2:") {
                            raw.source.clone()
                        } else {
                            channel.to_owned()
                        },
                        id,
                    )
                })
            })
    } else {
        None
    };
    if let Some((channel, record_id)) = &checkpoint {
        store
            .validate_checkpoint(channel, *record_id)
            .map_err(|_| IngestFailure::PrivacyValidation)?;
    }
    let previously_archived = store.category_log_written(&raw);
    let archived = if previously_archived {
        true
    } else {
        crate::Repository::LogArchive::append(log_archive, &input).is_ok()
    };
    if archived && let Some(mark) = &suspicious_mark {
        let _ = crate::Repository::LogArchive::append_suspicious(log_archive, mark);
    }
    let checkpoint = if archived { checkpoint } else { None };
    let input_source = raw.source.clone();
    store
        .commit_event(raw, input, checkpoint, archived)
        .map_err(|_| IngestFailure::Storage)?;
    if archived {
        *graph = candidate_graph;
        if let (Some(eng), Some(delta)) = (engine, pending_delta) {
            eng.commit(delta);
        }
        let mut health = store.health(&input_source);
        health.committed_events = health
            .committed_events
            .saturating_add(u64::from(!previously_archived));
        health.checkpoint_position = store.checkpoint(&input_source);
        if store.has_health(&input_source) {
            store
                .save_health(health)
                .map_err(|_| IngestFailure::Storage)?;
        }
        Ok(())
    } else {
        Err(IngestFailure::Archive)
    }
}

pub fn status(cfg: &Config) -> Result<(), Box<dyn Error>> {
    let store = crate::Store::JsonSnapshot::open_with_policy(&cfg.json_path, cfg.privacy_policy())?;
    let s = store.stats();
    println!(
        "logs_dir={} fallback_dirs={} minimum_free_bytes={}",
        cfg.log_dir.display(),
        cfg.fallback_log_dirs
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(";"),
        cfg.log_min_free_bytes
    );
    println!(
        "json={} bytes={} raw={} normalized={} pending={} tracked={} last_event={}",
        cfg.json_path.display(),
        s.bytes,
        s.raw_count,
        s.analyzed_count,
        s.pending_count,
        s.tracked_count,
        s.last_event
            .map(|t| t.to_rfc3339())
            .unwrap_or_else(|| "none".into())
    );
    println!("liveness=unknown health_is_last_persisted_observation=true");
    for h in s.collectors {
        println!("{}", serde_json::to_string(&h)?);
    }
    Ok(())
}

#[cfg(test)]
mod privacy_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn cancelled_event_batch_leaves_checkpoint_for_retry() {
        let cfg = test_config();
        let mut store = JsonStore::open(&cfg.json_path).unwrap();
        let mut archive = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0);
        let mut graph = ProcessGraph::default();
        let mut failures = ChannelFailures::default();
        let stop = AtomicBool::new(true);
        for expected in [0, 1] {
            process_records(
                &mut store,
                &mut graph,
                &mut archive,
                vec![event("Sysmon", 1)],
                &cfg,
                &mut failures,
                &stop,
            )
            .unwrap();
            assert_eq!(store.checkpoint("Sysmon"), expected);
            stop.store(false, Ordering::Relaxed);
        }
        assert_eq!(
            fs::read_to_string(cfg.log_dir.join("Sysmon.log"))
                .unwrap()
                .lines()
                .count(),
            1
        );
        drop(store);
        fs::remove_dir_all(cfg.data_dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn cancelled_snapshot_tick_retains_pending_until_retry() {
        let cfg = test_config();
        let mut store = JsonStore::open(&cfg.json_path).unwrap();
        let mut archive = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0);
        let mut graph = ProcessGraph::default();
        let mut failures = ChannelFailures::default();
        let stop = AtomicBool::new(true);
        let mut progress = SnapshotProgress::default();
        let process = json!({"ProcessId":42,"CreationTime":"2026-11-29T00:00:00Z"});
        let fixture = json!({"processes":[process.clone()],"processes_after":[process],"tcp":[]});
        let fresh = progress
            .state
            .prepare(&fixture, "test", chrono::Utc::now(), false)
            .unwrap();
        progress
            .tick(
                &mut store,
                &mut graph,
                &mut archive,
                Some(fresh),
                (&cfg, &stop),
                &mut failures,
            )
            .unwrap();
        assert_eq!(progress.pending["snapshot.process"].records.len(), 1);
        assert_eq!(store.health("snapshot.process").committed_events, 0);
        stop.store(false, Ordering::Relaxed);
        progress
            .tick(
                &mut store,
                &mut graph,
                &mut archive,
                None,
                (&cfg, &stop),
                &mut failures,
            )
            .unwrap();
        assert!(progress.pending.is_empty());
        assert_eq!(store.health("snapshot.process").committed_events, 1);
        drop(store);
        fs::remove_dir_all(cfg.data_dir).unwrap();
    }

    #[test]
    fn r5_archive_ack_failure_holds_checkpoint_and_replay_is_single_record() {
        let cfg = test_config();
        let mut store = JsonStore::open_with_policy(&cfg.json_path, cfg.privacy_policy()).unwrap();
        let mut graph = ProcessGraph::default();
        let mut archive = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0)
            .with_privacy_policy(cfg.privacy_policy());
        crate::Store::inject_failure(3);
        assert_eq!(
            ingest(
                &mut store,
                &mut graph,
                &mut archive,
                event("Sysmon", 1),
                &cfg
            ),
            Err(IngestFailure::Archive)
        );
        assert_eq!(store.checkpoint("Sysmon"), 0);
        ingest(
            &mut store,
            &mut graph,
            &mut archive,
            event("Sysmon", 1),
            &cfg,
        )
        .unwrap();
        assert_eq!(store.checkpoint("Sysmon"), 1);
        assert_eq!(
            fs::read_to_string(cfg.log_dir.join("Sysmon.log"))
                .unwrap()
                .lines()
                .count(),
            1
        );
        drop(store);
        fs::remove_dir_all(cfg.data_dir).unwrap();
    }

    #[test]
    fn r5_crash_after_archive_ack_before_state_commit_replays_once() {
        let cfg = test_config();
        let mut store = JsonStore::open_with_policy(&cfg.json_path, cfg.privacy_policy()).unwrap();
        let mut graph = ProcessGraph::default();
        let mut archive = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0)
            .with_privacy_policy(cfg.privacy_policy());
        let mut temp = cfg.json_path.as_os_str().to_os_string();
        temp.push(".tmp");
        let temp = std::path::PathBuf::from(temp);
        fs::create_dir(&temp).unwrap();
        assert_eq!(
            ingest(
                &mut store,
                &mut graph,
                &mut archive,
                event("Sysmon", 1),
                &cfg
            ),
            Err(IngestFailure::Storage)
        );
        assert!(store.writable().is_err());
        drop(store);
        fs::remove_dir(&temp).unwrap();
        let mut store = JsonStore::open_with_policy(&cfg.json_path, cfg.privacy_policy()).unwrap();
        assert_eq!(store.checkpoint("Sysmon"), 0);
        let mut archive = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0)
            .with_privacy_policy(cfg.privacy_policy());
        ingest(
            &mut store,
            &mut graph,
            &mut archive,
            event("Sysmon", 1),
            &cfg,
        )
        .unwrap();
        assert_eq!(store.checkpoint("Sysmon"), 1);
        assert_eq!(
            fs::read_to_string(cfg.log_dir.join("Sysmon.log"))
                .unwrap()
                .lines()
                .count(),
            1
        );
        drop(store);
        fs::remove_dir_all(cfg.data_dir).unwrap();
    }

    #[test]
    #[cfg(windows)]
    fn targeted_r3_stopped_batch_is_not_healthy() {
        let cfg = test_config();
        let mut store = JsonStore::open(&cfg.json_path).unwrap();
        process_event_batches(
            &mut store,
            &mut ProcessGraph::default(),
            &mut FileLogArchive::new(cfg.log_dir.clone(), vec![], 0),
            vec![crate::Collector::ChannelBatch {
                channel: "Security".into(),
                records: Ok(vec![event("Security", 1)]),
            }],
            &cfg,
            &mut ChannelFailures::default(),
            &AtomicBool::new(true),
        )
        .unwrap();
        assert_ne!(store.health("Security").reason, "query_succeeded");
    }

    #[test]
    #[cfg(windows)]
    fn r3_batch_checkpoint_restart_and_replay() {
        let cfg = test_config();
        let mut store = JsonStore::open_with_policy(&cfg.json_path, cfg.privacy_policy()).unwrap();
        let mut graph = ProcessGraph::default();
        let mut archive = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0);
        let mut failures = ChannelFailures::default();
        let make = |record| {
            crate::Collector::source::envelope(format!("<Event><System><Provider Name=\"Microsoft-Windows-Security-Auditing\"/><EventID>4688</EventID><EventRecordID>{record}</EventRecordID><TimeCreated SystemTime=\"2026-11-29T00:00:00Z\"/><Channel>Security</Channel><Computer>synthetic</Computer></System></Event>"), "Security", &[4688], "generation-a", "synthetic-agent").unwrap()
        };
        for ids in [vec![1, 10], vec![10, 501]] {
            process_event_batches(
                &mut store,
                &mut graph,
                &mut archive,
                vec![crate::Collector::ChannelBatch {
                    channel: "Security".into(),
                    records: Ok(ids.into_iter().map(make).collect()),
                }],
                &cfg,
                &mut failures,
                &AtomicBool::new(false),
            )
            .unwrap();
        }
        assert_eq!(store.checkpoint("Security"), 501);
        assert_eq!(store.stats().raw_count, 3);
        assert_eq!(store.health("Security").committed_events, 3);
        assert_eq!(store.health("Security").status, "healthy");
        let cursor = store.source_anchor("Security").unwrap();
        drop(store);
        let store = JsonStore::open_with_policy(&cfg.json_path, cfg.privacy_policy()).unwrap();
        assert_eq!(store.source_anchor("Security").unwrap(), cursor);
        assert_eq!(store.checkpoint("Security"), 501);
        drop(store);
        fs::remove_dir_all(cfg.data_dir).unwrap();
    }

    #[test]
    #[cfg(windows)]
    fn live_utf16_failed_decode_holds_checkpoint() {
        let cfg = test_config();
        let mut store = JsonStore::open(&cfg.json_path).unwrap();
        store.save_checkpoint("Security", 7).unwrap();
        let mut graph = ProcessGraph::default();
        let mut archive = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0);
        let mut failures = ChannelFailures::default();
        let valid = "<Event><System><Provider Name=\"Microsoft-Windows-Security-Auditing\"/><EventID>4688</EventID><EventRecordID>8</EventRecordID><TimeCreated SystemTime=\"2026-11-29T00:00:00Z\"/><Channel>Security</Channel><Computer>synthetic</Computer></System></Event>";
        for suffix in [vec![0], vec![0x00, 0xd8], vec![0x00, 0xdc]] {
            let mut bytes: Vec<u8> = valid.encode_utf16().flat_map(u16::to_le_bytes).collect();
            bytes.extend(suffix);
            let records = crate::Collector::source::decode_xml_output(&bytes)
                .and_then(|events| {
                    events
                        .into_iter()
                        .map(|xml| {
                            crate::Collector::source::envelope(
                                xml,
                                "Security",
                                &[4688],
                                "g",
                                "host",
                            )
                        })
                        .collect()
                })
                .map_err(crate::Collector::CollectionFailure::Source);
            assert!(matches!(
                records,
                Err(crate::Collector::CollectionFailure::Source(
                    crate::Collector::source::SourceError::Query
                ))
            ));
            failures.entries.remove("Security");
            process_event_batches(
                &mut store,
                &mut graph,
                &mut archive,
                vec![crate::Collector::ChannelBatch {
                    channel: "Security".into(),
                    records,
                }],
                &cfg,
                &mut failures,
                &AtomicBool::new(false),
            )
            .unwrap();
            assert_eq!(store.checkpoint("Security"), 7);
            assert_eq!(store.stats().raw_count, 0);
            assert_eq!(store.stats().analyzed_count, 0);
            assert_eq!(store.health("Security").reason, "query_failed");
        }
        assert!(!cfg.log_dir.join("Sysmon.log").exists());
        drop(store);
        assert_eq!(
            JsonStore::open(&cfg.json_path)
                .unwrap()
                .checkpoint("Security"),
            7
        );
    }

    #[test]
    #[cfg(windows)]
    fn live_powershell_pagination_and_rejection_checkpoint() {
        use crate::Collector::source::{SourceError, decode_xml_output, envelope};
        const CHANNEL: &str = "Microsoft-Windows-Sysmon/Operational";
        const CANARY: &str = "LIVE_PAGINATION_SECRET";
        let cfg = test_config();
        let mut store = JsonStore::open_with_policy(&cfg.json_path, cfg.privacy_policy()).unwrap();
        let mut archive = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0)
            .with_privacy_policy(cfg.privacy_policy());
        let mut graph = ProcessGraph::default();
        let mut failures = ChannelFailures::default();
        let make_xml = |id: i64, command: &str| {
            let command = quick_xml::escape::escape(command);
            format!(
                "<Event><System><Provider Name=\"Microsoft-Windows-Sysmon\"/><EventID>1</EventID><EventRecordID>{id}</EventRecordID><TimeCreated SystemTime=\"2026-11-30T00:00:00Z\"/><Channel>{CHANNEL}</Channel><Computer>synthetic</Computer></System><EventData><Data Name=\"CommandLine\">{command}</Data><Data Name=\"ParentCommandLine\">{command}</Data></EventData></Event>"
            )
        };
        let decode = |xml: String| {
            let bytes: Vec<_> = xml.encode_utf16().flat_map(u16::to_le_bytes).collect();
            decode_xml_output(&bytes).and_then(|events| {
                events
                    .into_iter()
                    .map(|xml| {
                        envelope(xml, CHANNEL, &[1], "synthetic-generation", "synthetic-host")
                    })
                    .collect::<Result<Vec<_>, SourceError>>()
            })
        };
        for (first, last) in [(1, 500), (501, 502), (500, 502)] {
            let xml = (first..=last).map(|id| {
                let command = match id {
                    499 => "{ [System.IO.File]::Exists('safe.txt') }",
                    500 => "try { [Console]::OutputEncoding=[System.Text.Encoding]::UTF8 } catch {}",
                    501 => "{ \"safe\"; { $token='LIVE_PAGINATION_SECRET' } } --safe keep",
                    502 => "{ { [Some.Type]::Method() }; 'Bearer LIVE_PAGINATION_SECRET' } --safe keep",
                    _ => "tool --safe keep",
                };
                make_xml(id, command)
            }).collect::<String>();
            let records = decode(xml).unwrap();
            assert_eq!(records.len(), (last - first + 1) as usize);
            process_event_batches(
                &mut store,
                &mut graph,
                &mut archive,
                vec![crate::Collector::ChannelBatch {
                    channel: CHANNEL.into(),
                    records: Ok(records),
                }],
                &cfg,
                &mut failures,
                &AtomicBool::new(false),
            )
            .unwrap();
            assert_eq!(store.checkpoint(CHANNEL), last);
            drop(store);
            store = JsonStore::open_with_policy(&cfg.json_path, cfg.privacy_policy()).unwrap();
            graph = store.process_graph();
        }
        assert_eq!(store.stats().raw_count, 502);
        assert_eq!(store.stats().analyzed_count, 502);
        let log = fs::read_to_string(cfg.log_dir.join("Sysmon.log")).unwrap();
        let mut identities = HashSet::new();
        for line in log.lines() {
            let row: serde_json::Value = serde_json::from_str(line).unwrap();
            let n = &row["normalized"];
            assert!(identities.insert(n["event_id"].as_str().unwrap().to_owned()));
            assert_eq!(n["windows"]["channel"], CHANNEL);
            assert_eq!(n["windows"]["event_code"], 1);
        }
        assert_eq!(identities.len(), 502);
        assert!(!log.contains(CANARY));
        assert!(!fs::read_to_string(&cfg.json_path).unwrap().contains(CANARY));
        let mut rejected = decode(format!(
            "{}{}",
            make_xml(503, "tool --safe keep"),
            make_xml(504, "prefix {\"token\":")
        ))
        .unwrap();
        // Ambiguous command text now has an omission contract. An explicit
        // malformed structural carrier must still hold at the rejected record.
        rejected[1].payload = Some(json!("{bad structural carrier"));
        process_event_batches(
            &mut store,
            &mut graph,
            &mut archive,
            vec![crate::Collector::ChannelBatch {
                channel: CHANNEL.into(),
                records: Ok(rejected),
            }],
            &cfg,
            &mut failures,
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(store.checkpoint(CHANNEL), 503);
        assert_eq!(store.stats().raw_count, 503);
        assert_eq!(store.health(CHANNEL).reason, "privacy_validation");
        assert_eq!(
            fs::read_to_string(cfg.log_dir.join("Sysmon.log")).unwrap(),
            format!(
                "{log}{}\n",
                fs::read_to_string(cfg.log_dir.join("Sysmon.log"))
                    .unwrap()
                    .lines()
                    .last()
                    .unwrap()
            )
        );
    }

    #[test]
    fn r3_eventlog_hold_reprobes_but_snapshot_hold_does_not_skip() {
        let mut failures = ChannelFailures::default();
        let old = Instant::now() - Duration::from_secs(331);
        failures.entries.insert("Security".into(), (3, old));
        failures.entries.insert("snapshot.process".into(), (3, old));
        assert!(failures.eligible("Security"));
        assert!(!failures.eligible("snapshot.process"));
    }

    #[test]
    fn round3_depth_rejection_precedes_archive_and_contains_channel_failure() {
        for candidate in 0..3 {
            let cfg = test_config();
            let mut store =
                JsonStore::open_with_policy(&cfg.json_path, cfg.privacy_policy()).unwrap();
            let mut graph = ProcessGraph::default();
            let mut archive = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0)
                .with_privacy_policy(cfg.privacy_policy());
            let before = fs::read(&cfg.json_path).unwrap();
            let mut bad = event("bad", 1);
            if candidate == 0 {
                let mut value = json!("safe");
                for _ in 0..60 {
                    value = json!([value]);
                }
                bad.payload = Some(value);
            } else if candidate == 1 {
                // Fits RawEnvelope, exceeds the deeper normalized.source carrier.
                bad.source = format!("{}0{}", "[".repeat(58), "]".repeat(58));
                assert!(store.validate_raw(&bad).is_ok());
            } else {
                bad.source_event_key = "token|1".into();
            }
            assert!(matches!(
                ingest(&mut store, &mut graph, &mut archive, bad.clone(), &cfg),
                Err(IngestFailure::PrivacyValidation)
            ));
            assert!(fs::read(&cfg.json_path).unwrap() == before);
            assert!(!cfg.log_dir.exists(), "rejected event reached archive");
            assert_eq!(store.stats().raw_count, 0);
            assert_eq!(store.checkpoint("bad"), 0);
            let mut failures = ChannelFailures::default();
            let stop = AtomicBool::new(false);
            process_records(
                &mut store,
                &mut graph,
                &mut archive,
                vec![bad.clone(), bad, event("healthy", 9)],
                &cfg,
                &mut failures,
                &stop,
            )
            .unwrap();
            assert_eq!(store.stats().raw_count, 1);
            assert_eq!(store.checkpoint("bad"), 0);
            assert_eq!(store.checkpoint("healthy"), 9);
            assert!(store.writable().is_ok());
            drop(store);
            fs::remove_dir_all(cfg.data_dir).unwrap();
        }
    }

    pub(super) fn test_config() -> Config {
        let dir = std::env::temp_dir().join(format!("crystal-r2-isolation-{}", Uuid::new_v4()));
        Config {
            data_dir: dir.clone(),
            json_path: dir.join("pbra.json"),
            log_dir: dir.join("logs"),
            fallback_log_dirs: vec![],
            log_min_free_bytes: 0,
            events_file: Default::default(),
            event_groups: vec![],
            snapshot_every: Duration::from_secs(30),
            queue_size: 1,
            collect_command_line: true,
            redact_command_line: false,
            raw_retention_days: 14,
            normalized_retention_days: 30,
            resolved_retention_days: 90,
            track_medium: true,
        }
    }

    #[test]
    fn r10_mixed_batch_prefix_and_checkpoint_boundary() {
        for collect in [false, true] {
            let mut cfg = test_config();
            cfg.collect_command_line = collect;
            let mut store =
                JsonStore::open_with_policy(&cfg.json_path, cfg.privacy_policy()).unwrap();
            let mut archive = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0)
                .with_privacy_policy(cfg.privacy_policy());
            let mut graph = ProcessGraph::default();
            let mut failures = ChannelFailures::default();
            let mut records: Vec<_> = (1..=502).map(|i| event("Sysmon", i)).collect();
            records[500].payload = Some(json!("{malformed CANARY_R10"));
            records.push(event("Security", 9));
            process_records(
                &mut store,
                &mut graph,
                &mut archive,
                records,
                &cfg,
                &mut failures,
                &AtomicBool::new(false),
            )
            .unwrap();
            assert_eq!(store.checkpoint("Sysmon"), 500);
            assert_eq!(store.checkpoint("Security"), 9);
            assert_eq!(store.health("Sysmon").rejected_record_id, Some(501));
            assert_eq!(store.stats().raw_count, 501);
            assert!(
                !fs::read_to_string(&cfg.json_path)
                    .unwrap()
                    .contains("CANARY_R10")
            );
            drop(store);
            let reopened =
                JsonStore::open_with_policy(&cfg.json_path, cfg.privacy_policy()).unwrap();
            assert_eq!(reopened.checkpoint("Sysmon"), 500);
            drop(reopened);
            fs::remove_dir_all(cfg.data_dir).unwrap();
        }
    }
    #[test]
    #[cfg(windows)]
    fn targeted_r4_snapshot_privacy_isolation_and_counting() {
        let cfg = test_config();
        let mut store = JsonStore::open(&cfg.json_path).unwrap();
        let mut progress = SnapshotProgress::default();
        let mut graph = ProcessGraph::default();
        let mut archive = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0);
        let mut failures = ChannelFailures::default();
        let stop = AtomicBool::new(false);
        for tick in 0..3 {
            let fresh = if progress.needs_fresh(&failures) {
                let p = json!({"ProcessId":42,"CreationTime":"2026-11-29T00:00:00Z","CommandLine":"<Event>"});
                let v = json!({"processes":[p.clone()], "processes_after":[p], "tcp":[{"OwningProcess":42,"LocalAddress":"::1","LocalPort":100+tick,"RemoteAddress":"::1","RemotePort":80,"State":"Established"}]});
                {
                    let mut batch = progress
                        .state
                        .prepare(&v, "test", chrono::Utc::now(), true)
                        .unwrap();
                    for raw in &mut batch.records {
                        if raw.source == "snapshot.process" {
                            raw.xml = Some("<Event>".into());
                        }
                    }
                    Some(batch)
                }
            } else {
                None
            };
            progress
                .tick(
                    &mut store,
                    &mut graph,
                    &mut archive,
                    fresh,
                    (&cfg, &stop),
                    &mut failures,
                )
                .unwrap();
        }
        assert_eq!(store.health("snapshot.process").events_seen, 1);
        assert_eq!(store.health("snapshot.process").consecutive_failures, 1);
        assert!(store.health("snapshot.network").committed_events >= 3);
        let before = fs::read(&cfg.json_path).unwrap();
        progress
            .tick(
                &mut store,
                &mut graph,
                &mut archive,
                None,
                (&cfg, &stop),
                &mut failures,
            )
            .unwrap();
        assert_eq!(before, fs::read(&cfg.json_path).unwrap());
    }
    pub(super) fn event(source: &str, id: i64) -> RawEnvelope {
        RawEnvelope {
            event_id: format!("{source}-{id}"),
            agent_id: "test".into(),
            source: source.into(),
            source_event_key: format!("{source}|{id}"),
            payload: Some(json!({"process":{"pid":42,"command_line":"tool --version"}})),
            ..Default::default()
        }
    }

    #[test]
    #[cfg(windows)]
    fn targeted_r4_sysmon_trace_read_only() {
        let cfg = test_config();
        let mut store = JsonStore::open(&cfg.json_path).unwrap();
        let mut graph = ProcessGraph::default();
        let mut archive = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0);
        let guid = "ABCDEFAB-1111-2222-3333-444444444444";
        for (record, code) in [(1, 1), (2, 3), (3, 5)] {
            let xml = format!(
                r#"<Event><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>{code}</EventID><EventRecordID>{record}</EventRecordID><TimeCreated SystemTime="2026-11-29T00:00:0{record}Z"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>synthetic</Computer></System><EventData><Data Name="ProcessGuid">{{{guid}}}</Data><Data Name="ProcessId">42</Data><Data Name="Image">synthetic.exe</Data><Data Name="CommandLine">tool --password=SYNTHETIC_TRACE</Data><Data Name="Protocol">tcp</Data><Data Name="Initiated">true</Data><Data Name="SourceIp">fe80::1%12</Data><Data Name="DestinationIp">::1</Data></EventData></Event>"#
            );
            let raw = crate::Collector::source::envelope(
                xml,
                "Microsoft-Windows-Sysmon/Operational",
                &[1, 3, 5],
                "g",
                "h",
            )
            .unwrap();
            ingest(&mut store, &mut graph, &mut archive, raw, &cfg).unwrap();
        }
        let before = fs::read(&cfg.json_path).unwrap();
        let reader = crate::Store::JsonSnapshot::open(&cfg.json_path).unwrap();
        let first = reader.trace_process(&guid.to_lowercase()).unwrap();
        for selector in [
            format!("{{{guid}}}"),
            first.process_tree[0].process_instance_id.clone(),
        ] {
            let trace = reader.trace_process(&selector).unwrap();
            assert_eq!(trace.events.len(), 3);
            assert!(trace.process_tree[0].process.started_at.is_some());
            assert!(trace.process_tree[0].process.ended_at.is_some());
            assert_eq!(trace.tcp_flows[0].local_ip.as_deref(), Some("fe80::1%12"));
            assert!(
                !serde_json::to_string(&trace)
                    .unwrap()
                    .contains("SYNTHETIC_TRACE")
            );
        }
        assert_eq!(before, fs::read(&cfg.json_path).unwrap());
    }

    #[test]
    #[cfg(windows)]
    fn targeted_r4_snapshot_archive_retry_and_restart_hold() {
        let cfg = test_config();
        let mut store = JsonStore::open(&cfg.json_path).unwrap();
        let mut progress = SnapshotProgress::default();
        let mut graph = ProcessGraph::default();
        let mut failures = ChannelFailures::default();
        let stop = AtomicBool::new(false);
        let p = json!({"ProcessId":42,"CreationTime":"2026-11-29T00:00:00Z"});
        let v = json!({"processes":[p.clone()],"processes_after":[p],"tcp":[]});
        let fresh = progress
            .state
            .prepare(&v, "h", chrono::Utc::now(), false)
            .unwrap();
        let mut unavailable = FileLogArchive::new(cfg.log_dir.clone(), vec![], u64::MAX);
        progress
            .tick(
                &mut store,
                &mut graph,
                &mut unavailable,
                Some(fresh),
                (&cfg, &stop),
                &mut failures,
            )
            .unwrap();
        let before = fs::read(&cfg.json_path).unwrap();
        progress
            .tick(
                &mut store,
                &mut graph,
                &mut unavailable,
                None,
                (&cfg, &stop),
                &mut failures,
            )
            .unwrap();
        assert_eq!(before, fs::read(&cfg.json_path).unwrap());
        assert!(!ChannelFailures::from_store(&store).eligible("snapshot.process"));
        failures.entries.get_mut("snapshot.process").unwrap().1 =
            Instant::now() - Duration::from_secs(1);
        let mut available = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0);
        progress
            .tick(
                &mut store,
                &mut graph,
                &mut available,
                None,
                (&cfg, &stop),
                &mut failures,
            )
            .unwrap();
        assert_eq!(store.health("snapshot.process").events_seen, 1);
        assert_eq!(store.health("snapshot.process").committed_events, 1);
        assert!(progress.pending.is_empty());
        assert!(
            progress
                .state
                .prepare(&v, "h", chrono::Utc::now(), false)
                .unwrap()
                .records
                .is_empty()
        );
        let mut changed = v.clone();
        changed["processes"][0]["ProcessId"] = json!(43);
        changed["processes_after"][0]["ProcessId"] = json!(43);
        let mut fresh = Some(
            progress
                .state
                .prepare(&changed, "h", chrono::Utc::now(), false)
                .unwrap(),
        );
        for _ in 0..3 {
            if let Some(entry) = failures.entries.get_mut("snapshot.process") {
                entry.1 = Instant::now() - Duration::from_secs(1);
            }
            progress
                .tick(
                    &mut store,
                    &mut graph,
                    &mut unavailable,
                    fresh.take(),
                    (&cfg, &stop),
                    &mut failures,
                )
                .unwrap();
        }
        assert!(!failures.eligible("snapshot.process"));
        assert!(store.health("snapshot.process").retry_at.is_none());
        let before = fs::read(&cfg.json_path).unwrap();
        progress
            .tick(
                &mut store,
                &mut graph,
                &mut available,
                None,
                (&cfg, &stop),
                &mut failures,
            )
            .unwrap();
        assert_eq!(before, fs::read(&cfg.json_path).unwrap());
        fs::create_dir(cfg.json_path.with_extension("json.tmp")).unwrap();
        assert!(store.save_checkpoint("synthetic-poison", 1).is_err());
        assert!(
            progress
                .tick(
                    &mut store,
                    &mut graph,
                    &mut available,
                    None,
                    (&cfg, &stop),
                    &mut failures
                )
                .is_err()
        );
    }

    #[test]
    fn remediation_f04_privacy_holds_source_and_allows_independent_channels() {
        let cfg = test_config();
        let mut store = JsonStore::open_with_policy(&cfg.json_path, cfg.privacy_policy()).unwrap();
        let mut graph = ProcessGraph::default();
        let mut archive = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0)
            .with_privacy_policy(cfg.privacy_policy());
        let mut failures = ChannelFailures::default();
        let stop = AtomicBool::new(false);
        let mut bad = event("bad", 2);
        bad.xml = Some("<Event>uncommitted-fixture".into());
        let mut snapshot = event("snapshot.process", 1);
        snapshot.snapshot = true;
        snapshot.payload = Some(json!({"process":{"pid":"invalid"}}));
        let mut later_snapshot = event("snapshot.process", 2);
        later_snapshot.snapshot = true;
        let mut network = event("snapshot.network", 1);
        network.snapshot = true;
        let records = vec![
            event("bad", 1),
            bad.clone(),
            event("bad", 3),
            event("healthy", 7),
            snapshot,
            later_snapshot,
            network,
        ];
        process_records(
            &mut store,
            &mut graph,
            &mut archive,
            records,
            &cfg,
            &mut failures,
            &stop,
        )
        .unwrap();
        assert_eq!(store.checkpoint("bad"), 1);
        assert_eq!(store.checkpoint("healthy"), 7);
        assert_eq!(store.stats().raw_count, 3);
        assert!(!failures.eligible("bad"));
        assert!(!failures.eligible("snapshot.process"));
        assert!(!ChannelFailures::from_store(&store).eligible("snapshot.process"));
        let before = fs::read(&cfg.json_path).unwrap();
        for _ in 0..4 {
            process_records(
                &mut store,
                &mut graph,
                &mut archive,
                vec![bad.clone(), event("bad", 3)],
                &cfg,
                &mut failures,
                &stop,
            )
            .unwrap();
        }
        assert_eq!(
            fs::read(&cfg.json_path).unwrap(),
            before,
            "blocked source caused repeated health writes"
        );
        assert!(
            !String::from_utf8(before)
                .unwrap()
                .contains("uncommitted-fixture")
        );
        assert!(
            store
                .stats()
                .collectors
                .iter()
                .all(|health| health.reason == "privacy_validation")
        );
        drop(store);
        fs::remove_dir_all(cfg.data_dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn remediation_f04_collection_failure_does_not_discard_other_batches() {
        use crate::Collector::{ChannelBatch, CollectionFailure};
        let cfg = test_config();
        let mut store = JsonStore::open_with_policy(&cfg.json_path, cfg.privacy_policy()).unwrap();
        let mut graph = ProcessGraph::default();
        let mut archive = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0)
            .with_privacy_policy(cfg.privacy_policy());
        let mut failures = ChannelFailures::default();
        let batches = vec![
            ChannelBatch {
                channel: "before".into(),
                records: Ok(vec![event("before", 1)]),
            },
            ChannelBatch {
                channel: "malformed".into(),
                records: Err(CollectionFailure::PrivacyValidation),
            },
            ChannelBatch {
                channel: "denied".into(),
                records: Err(CollectionFailure::Collection),
            },
            ChannelBatch {
                channel: "after".into(),
                records: Ok(vec![event("after", 2)]),
            },
        ];
        process_event_batches(
            &mut store,
            &mut graph,
            &mut archive,
            batches,
            &cfg,
            &mut failures,
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(store.checkpoint("before"), 1);
        assert_eq!(store.checkpoint("after"), 2);
        assert_eq!(store.checkpoint("malformed"), 0);
        assert_eq!(store.checkpoint("denied"), 0);
        assert_eq!(store.stats().raw_count, 2);
        drop(store);
        fs::remove_dir_all(cfg.data_dir).unwrap();
    }

    #[test]
    fn remediation_f04_archive_retries_are_bounded_without_skipping() {
        let cfg = test_config();
        let mut store = JsonStore::open_with_policy(&cfg.json_path, cfg.privacy_policy()).unwrap();
        fs::write(&cfg.log_dir, b"block").unwrap();
        let mut graph = ProcessGraph::default();
        let mut archive = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0)
            .with_privacy_policy(cfg.privacy_policy());
        let mut failures = ChannelFailures::default();
        let stop = AtomicBool::new(false);
        for attempt in 1..=3 {
            process_records(
                &mut store,
                &mut graph,
                &mut archive,
                vec![event("Sysmon", 1), event("Sysmon", 2)],
                &cfg,
                &mut failures,
                &stop,
            )
            .unwrap();
            assert_eq!(store.checkpoint("Sysmon"), 0);
            assert_eq!(store.stats().raw_count, 1);
            assert_eq!(failures.entries["Sysmon"].0, attempt);
            assert!(!failures.eligible("Sysmon"));
            failures.entries.get_mut("Sysmon").unwrap().1 = Instant::now();
        }
        let before = fs::read(&cfg.json_path).unwrap();
        fs::remove_file(&cfg.log_dir).unwrap();
        process_records(
            &mut store,
            &mut graph,
            &mut archive,
            vec![event("Sysmon", 2)],
            &cfg,
            &mut failures,
            &stop,
        )
        .unwrap();
        assert_eq!(fs::read(&cfg.json_path).unwrap(), before);
        assert!(!cfg.log_dir.exists());
        // Operator restart resets the circuit; replay starts at the held checkpoint.
        let mut failures = ChannelFailures::default();
        process_records(
            &mut store,
            &mut graph,
            &mut archive,
            vec![event("Sysmon", 1), event("Sysmon", 2)],
            &cfg,
            &mut failures,
            &stop,
        )
        .unwrap();
        assert_eq!(store.checkpoint("Sysmon"), 2);
        assert_eq!(store.stats().raw_count, 2);
        drop(store);
        fs::remove_dir_all(cfg.data_dir).unwrap();
    }

    #[test]
    fn remediation_f04_poisoned_storage_is_fatal_before_any_more_archive_writes() {
        let cfg = test_config();
        let mut store = JsonStore::open_with_policy(&cfg.json_path, cfg.privacy_policy()).unwrap();
        let mut graph = ProcessGraph::default();
        let mut archive = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0)
            .with_privacy_policy(cfg.privacy_policy());
        fs::remove_file(&cfg.json_path).unwrap();
        fs::create_dir(&cfg.json_path).unwrap();
        let result = process_records(
            &mut store,
            &mut graph,
            &mut archive,
            vec![event("Sysmon", 1), event("healthy", 2)],
            &cfg,
            &mut ChannelFailures::default(),
            &AtomicBool::new(false),
        );
        assert!(result.is_err());
        assert_eq!(store.stats().raw_count, 1);
        let archive_before = fs::read(cfg.log_dir.join("Sysmon.log")).unwrap();
        assert_eq!(
            ingest(
                &mut store,
                &mut graph,
                &mut archive,
                event("Sysmon", 2),
                &cfg
            ),
            Err(IngestFailure::Storage)
        );
        assert_eq!(
            fs::read(cfg.log_dir.join("Sysmon.log")).unwrap(),
            archive_before
        );
        assert!(store.save_checkpoint("healthy", 2).is_err());
        drop(store);
        fs::remove_dir_all(cfg.data_dir).unwrap();
    }

    #[test]
    fn r2_ingest_holds_checkpoint_on_privacy_or_archive_failure_and_retries() {
        for collect_command_line in [false, true] {
            let dir = std::env::temp_dir().join(format!("crystal-r2-ingest-{}", Uuid::new_v4()));
            fs::create_dir_all(&dir).unwrap();
            let cfg = Config {
                data_dir: dir.clone(),
                json_path: dir.join("pbra.json"),
                log_dir: dir.join("logs"),
                fallback_log_dirs: vec![],
                log_min_free_bytes: 0,
                events_file: Default::default(),
                event_groups: vec![],
                snapshot_every: Duration::from_secs(30),
                queue_size: 1,
                collect_command_line,
                redact_command_line: false,
                raw_retention_days: 14,
                normalized_retention_days: 30,
                resolved_retention_days: 90,
                track_medium: true,
            };
            let mut store =
                JsonStore::open_with_policy(&cfg.json_path, cfg.privacy_policy()).unwrap();
            let mut graph = ProcessGraph::default();
            let mut archive = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0)
                .with_privacy_policy(cfg.privacy_policy());
            let mut raw = RawEnvelope {
                event_id: "synthetic-42".into(),
                agent_id: "test".into(),
                source: "Sysmon".into(),
                source_event_key: "Sysmon|42".into(),
                payload: Some(
                    json!({"process":{"pid":42,"command_line":"tool --password=R2_SYNTHETIC_SECRET"}}),
                ),
                ..Default::default()
            };
            let before = fs::read(&cfg.json_path).unwrap();
            raw.xml = Some("<Event>R2_SYNTHETIC_SECRET".into());
            let error =
                ingest(&mut store, &mut graph, &mut archive, raw.clone(), &cfg).unwrap_err();
            assert_eq!(error, IngestFailure::PrivacyValidation);
            assert_eq!(store.checkpoint("Sysmon"), 0);
            assert_eq!(fs::read(&cfg.json_path).unwrap(), before);
            assert!(!cfg.log_dir.exists());
            raw.xml = None;
            fs::write(&cfg.log_dir, b"block archive").unwrap();
            assert_eq!(
                ingest(&mut store, &mut graph, &mut archive, raw.clone(), &cfg),
                Err(IngestFailure::Archive)
            );
            assert_eq!(store.checkpoint("Sysmon"), 0);
            assert_eq!(store.stats().raw_count, 1);
            fs::remove_file(&cfg.log_dir).unwrap();
            assert_eq!(
                ingest(&mut store, &mut graph, &mut archive, raw, &cfg),
                Ok(())
            );
            assert_eq!(store.checkpoint("Sysmon"), 42);
            assert_eq!(store.stats().raw_count, 1);
            let state = fs::read_to_string(&cfg.json_path).unwrap();
            let log = fs::read_to_string(cfg.log_dir.join("Sysmon.log")).unwrap();
            assert!(!state.contains("R2_SYNTHETIC_SECRET"));
            assert!(!log.contains("R2_SYNTHETIC_SECRET"));
            if !collect_command_line {
                assert!(!state.contains("tool --"));
                assert!(!log.contains("tool --"));
            }
            drop(store);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn phase5_behavior_engine_writes_suspicious_log_sidecar_index_and_respects_privacy() {
        let dir = std::env::temp_dir().join(format!("crystal-phase5-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let mut cfg = test_config();
        cfg.data_dir = dir.clone();
        cfg.json_path = dir.join("pbra.json");
        cfg.log_dir = dir.join("logs");
        cfg.collect_command_line = false;

        let control_dir = dir.join("archive-control");
        let mut store = JsonStore::open_with_policy(&cfg.json_path, cfg.privacy_policy()).unwrap();
        let mut archive = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0)
            .with_privacy_policy(cfg.privacy_policy())
            .with_control_dir(control_dir.clone());
        let mut graph = ProcessGraph::default();
        let mut engine =
            Risk::BehaviorEngine::new(Risk::RulePack::embedded_default().unwrap(), 999_999)
                .unwrap();

        let xml_proc = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID><EventRecordID>501</EventRecordID><TimeCreated SystemTime="2026-12-11T01:00:00Z"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel></System><EventData><Data Name="UtcTime">2026-12-11 01:00:00.000</Data><Data Name="ProcessGuid">{22222222-2222-2222-2222-222222222222}</Data><Data Name="ProcessId">4820</Data><Data Name="ParentProcessId">1200</Data><Data Name="Image">C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Data><Data Name="ParentImage">C:\Windows\explorer.exe</Data><Data Name="CommandLine">p^o^w^e^r^s^h^e^l^l -w h -ec SQBFAFgA --password=P5_SECRET_TOKEN</Data></EventData></Event>"#;
        let raw = RawEnvelope {
            event_id: "ev-p5-501".into(),
            agent_id: "host-p5".into(),
            source: "Microsoft-Windows-Sysmon/Operational".into(),
            source_event_key: "Microsoft-Windows-Sysmon/Operational|501".into(),
            event_time: chrono::DateTime::parse_from_rfc3339("2026-12-11T01:00:00Z")
                .unwrap()
                .with_timezone(&chrono::Utc),
            observed_at: chrono::Utc::now(),
            schema_version: 1,
            kind: "winevent".into(),
            xml: Some(xml_proc.into()),
            ..Default::default()
        };

        ingest_with_engine(
            &mut store,
            &mut graph,
            Some(&mut engine),
            &mut archive,
            raw,
            &cfg,
        )
        .unwrap();

        // Verify Suspicious.log was written with score, pid/ppid, lineage, and ZERO secret/cmdline leaks.
        let susp_text = fs::read_to_string(cfg.log_dir.join("Suspicious.log")).unwrap();
        assert_eq!(susp_text.lines().count(), 1);
        assert!(!susp_text.contains("P5_SECRET_TOKEN"));
        assert!(!susp_text.contains("SQBFAFgA"));
        assert!(!susp_text.contains("score_scale"));

        let marks = crate::Store::read_suspicious_marks(
            std::slice::from_ref(&cfg.log_dir),
            cfg.privacy_policy(),
            4.0,
            10,
        )
        .unwrap();
        assert_eq!(marks.len(), 1);
        assert!(marks[0].suspicious_behavior_score >= 6.0);
        assert_eq!(marks[0].process.pid, 4820);
        assert_eq!(marks[0].process.ppid, 1200);
        assert!(!marks[0].lineage.is_empty());

        // Verify O(1) sidecar reverse index lookup works for the archived Sysmon event.
        let (hit, record) =
            crate::Store::lookup_archived_record(&control_dir, "ev-p5-501", cfg.privacy_policy())
                .unwrap()
                .expect("reverse.idx must resolve archived event");
        assert_eq!(hit.category, "Sysmon");
        assert_eq!(record["event_id"], "ev-p5-501");

        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }
}

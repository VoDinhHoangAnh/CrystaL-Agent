use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};
use uuid::Uuid;

use crate::{
    Model::{
        Checkpoint, CollectorHealth, EventDetail, Finding, PersistInput, ProcessNode, ProcessTrace,
        RawEnvelope, TcpFlow, TraceEvent, TrackedEntity,
    },
    Repository::{Repository, RepositoryReader, StoreStats},
};

#[derive(Clone, Serialize, Deserialize)]
struct RawRecord {
    envelope: RawEnvelope,
    #[serde(default)]
    processed: bool,
    #[serde(default)]
    archive_written: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    processed_at: Option<DateTime<Utc>>,
}
#[derive(Clone, Serialize, Deserialize)]
struct AgentRecord {
    id: String,
    host: String,
    os: String,
    version: String,
    enrolled_at: DateTime<Utc>,
    last_seen_at: DateTime<Utc>,
    status: String,
}
#[derive(Clone, Serialize, Deserialize)]
struct Transition {
    id: String,
    entity_id: String,
    from: String,
    to: String,
    actor: String,
    reason: String,
    at: DateTime<Utc>,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct AnalyzedRecord {
    pub data: PersistInput,
}

#[derive(Serialize, Deserialize)]
struct Document {
    #[serde(default = "schema_version")]
    schema_version: u32,
    #[serde(default)]
    updated_at: Option<DateTime<Utc>>,
    #[serde(default)]
    agents: Vec<AgentRecord>,
    #[serde(default)]
    raw_events: Vec<RawRecord>,
    #[serde(default)]
    analyzed_events: Vec<AnalyzedRecord>,
    #[serde(default)]
    checkpoints: HashMap<String, Checkpoint>,
    #[serde(default)]
    source_cursors: HashMap<String, (String, String)>,
    #[serde(default)]
    collectors: HashMap<String, CollectorHealth>,
    #[serde(default)]
    tracked_entities: Vec<TrackedEntity>,
    #[serde(default)]
    findings: HashMap<String, Vec<Finding>>,
    #[serde(default)]
    transitions: Vec<Transition>,
}
impl Default for Document {
    fn default() -> Self {
        Self {
            schema_version: 2,
            updated_at: Some(Utc::now()),
            agents: vec![],
            raw_events: vec![],
            analyzed_events: vec![],
            checkpoints: HashMap::new(),
            source_cursors: HashMap::new(),
            collectors: HashMap::new(),
            tracked_entities: vec![],
            findings: HashMap::new(),
            transitions: vec![],
        }
    }
}
fn schema_version() -> u32 {
    2
}

// Document -> collection -> record. RawEnvelope/PersistInput have one more
// wrapper member. Keep all candidate validation (including runtime preflight)
// here; boundary tests compare these rules to the actual serialized Document.
const RECORD_DEPTH: usize = 2;
const EVENT_DEPTH: usize = RECORD_DEPTH + 1;
// Fail closed before publishing oversized state. Retention remains an operator responsibility.
const MAX_STATE_BYTES: usize = 256 * 1024 * 1024;
pub(crate) const BATCH_COUNT: usize = 64;
pub(crate) const BATCH_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const BATCH_LATENCY: std::time::Duration = std::time::Duration::from_secs(5);

struct EventBatch {
    dirty: bool,
    count: usize,
    bytes: usize,
    started: std::time::Instant,
}
impl Default for EventBatch {
    fn default() -> Self {
        Self {
            dirty: false,
            count: 0,
            bytes: 0,
            started: std::time::Instant::now(),
        }
    }
}
#[cfg(test)]
thread_local! {
    static CRASH_STAGE: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
    static STATE_LIMIT: std::cell::Cell<usize> = const { std::cell::Cell::new(MAX_STATE_BYTES) };
}
#[cfg(test)]
fn crash_at(stage: u8) {
    if CRASH_STAGE.get() == stage {
        std::process::exit(91);
    }
}

fn serialize_state(doc: &Document, limit: usize) -> Result<Vec<u8>, String> {
    struct Bounded {
        data: Vec<u8>,
        limit: usize,
    }
    impl Write for Bounded {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > self.limit.saturating_sub(self.data.len()) {
                return Err(std::io::Error::other(
                    "state capacity reached; commit withheld",
                ));
            }
            self.data.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut output = Bounded {
        data: Vec::new(),
        limit,
    };
    serde_json::to_writer(&mut output, doc).map_err(|e| e.to_string())?;
    Ok(output.data)
}

fn raw_record_matches(record: &RawRecord, event: &RawEnvelope) -> bool {
    record.envelope.event_id == event.event_id
        || (record.envelope.agent_id == event.agent_id
            && record.envelope.source == event.source
            && record.envelope.source_event_key == event.source_event_key)
}

pub struct JsonStore {
    path: PathBuf,
    doc: Document,
    // Never unlink the lock file: doing so permits locking two different inodes.
    _writer_lock: Option<File>,
    failed: bool,
    privacy: crate::Privacy::PrivacyPolicy,
    batch: Option<EventBatch>,
}

/// Immutable committed snapshot; opening it never creates, deletes or repairs files.
pub struct JsonSnapshot {
    inner: JsonStore,
}
impl JsonSnapshot {
    pub fn authentication_findings(
        &self,
        config: &crate::Service::BruteForce::DetectionConfig,
    ) -> Result<crate::Service::BruteForce::DetectionAnalysis, String> {
        crate::Service::BruteForce::analyze(
            self.inner
                .doc
                .analyzed_events
                .iter()
                .map(|r| &r.data.normalized),
            config,
        )
    }
    pub fn rdp_sessions(&self) -> crate::Model::RdpAnalysis {
        self.inner.rdp_sessions()
    }
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        Self::open_with_policy(path, Default::default())
    }
    pub fn open_with_policy(
        path: impl AsRef<Path>,
        privacy: crate::Privacy::PrivacyPolicy,
    ) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        let doc = read_document(&path)?.ok_or("no readable committed state")?;
        let doc = privacy.sanitize(&doc)?;
        Ok(Self {
            inner: JsonStore {
                path,
                doc,
                _writer_lock: None,
                failed: false,
                privacy,
                batch: None,
            },
        })
    }
}
impl RepositoryReader for JsonSnapshot {
    fn trace_process(&self, selector: &str) -> Result<ProcessTrace, String> {
        self.inner.trace_process(selector)
    }
    fn trace_process_with_options(
        &self,
        selector: &str,
        with_raw: bool,
    ) -> Result<ProcessTrace, String> {
        self.inner.trace_process_with_options(selector, with_raw)
    }
    fn get_event(
        &self,
        event_id: &str,
        with_raw: bool,
        context_secs: i64,
    ) -> Result<Option<EventDetail>, String> {
        self.inner.get_event(event_id, with_raw, context_secs)
    }
    fn stats(&self) -> StoreStats {
        self.inner.stats()
    }
}
impl JsonStore {
    // Only the runtime opens this scope. No pending work escapes a collector
    // turn; all saves (including health) publish together after archive acks.
    pub(crate) fn begin_event_batch(&mut self) -> Result<(), String> {
        self.writable()?;
        if self.batch.is_some() {
            return Err("nested state batch".into());
        }
        self.batch = Some(EventBatch::default());
        Ok(())
    }
    pub(crate) fn flush_event_batch(&mut self) -> Result<(), String> {
        self.writable()?;
        #[cfg(test)]
        if let Some(batch) = &self.batch {
            super::runtime_metrics::update(|m| {
                m.max_batch_count = m.max_batch_count.max(batch.count);
                m.max_batch_bytes = m.max_batch_bytes.max(batch.bytes);
            });
        }
        if self.batch.as_ref().is_some_and(|batch| batch.dirty) {
            if let Err(error) = self.save_inner() {
                self.failed = true;
                return Err(error);
            }
            #[cfg(test)]
            if let Some(batch) = &self.batch
                && batch.count > 0
            {
                super::runtime_metrics::update(|m| {
                    m.batch_ack_ms
                        .push(batch.started.elapsed().as_secs_f64() * 1000.0)
                });
            }
        }
        if self.batch.is_some() {
            self.batch = Some(EventBatch::default());
        }
        Ok(())
    }
    pub(crate) fn finish_event_batch(&mut self) -> Result<(), String> {
        self.flush_event_batch()?;
        self.batch = None;
        Ok(())
    }
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        Self::open_with_policy(path, Default::default())
    }
    pub fn open_with_policy(
        path: impl AsRef<Path>,
        privacy: crate::Privacy::PrivacyPolicy,
    ) -> Result<Self, String> {
        let requested = path.as_ref();
        let parent = requested
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        let path = fs::canonicalize(parent)
            .map_err(|e| e.to_string())?
            .join(requested.file_name().ok_or("state path has no file name")?);
        let mut lock_name = path.as_os_str().to_os_string();
        lock_name.push(".lock");
        let writer_lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(PathBuf::from(lock_name))
            .map_err(|e| format!("open writer lock: {e}"))?;
        writer_lock
            .try_lock()
            .map_err(|e| format!("state writer already active or lock unavailable: {e}"))?;
        let tmp = temporary_path(&path);
        let main_doc = read_document(&path)?;
        let tmp_doc = read_document(&tmp)?;

        // Sau sự cố giữa lúc ghi, file tạm có thể chứa checkpoint mới hơn file chính.
        let (doc, recover_tmp) = match (main_doc, tmp_doc) {
            (Some(main), Some(temp)) if is_newer(&temp, &main) => (temp, true),
            (Some(main), _) => (main, false),
            (None, Some(temp)) => (temp, true),
            (None, None) if path.exists() || tmp.exists() => {
                return Err("không đọc được cả file trạng thái chính lẫn file tạm".into());
            }
            (None, None) => (Document::default(), false),
        };
        let mut doc = privacy.sanitize(&doc)?;
        doc.schema_version = schema_version();
        if recover_tmp {
            // Keep the recoverable R1 temporary state until a sanitized replacement is durable.
            let mut recovery_name = path.as_os_str().to_os_string();
            recovery_name.push(".privacy.tmp");
            let recovery = PathBuf::from(recovery_name);
            let limit = MAX_STATE_BYTES;
            #[cfg(test)]
            let limit = STATE_LIMIT.get().min(limit);
            let data = serialize_state(&doc, limit)?;
            let mut file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&recovery)
                .map_err(|e| e.to_string())?;
            file.write_all(&data).map_err(|e| e.to_string())?;
            file.sync_all().map_err(|e| e.to_string())?;
            drop(file);
            replace_file(&recovery, &path)?;
            fs::remove_file(&tmp).map_err(|e| e.to_string())?;
        } else if tmp.exists() {
            fs::remove_file(&tmp).map_err(|e| format!("không xóa được file tạm cũ: {e}"))?;
        }
        let mut store = Self {
            path,
            doc,
            _writer_lock: Some(writer_lock),
            failed: false,
            privacy,
            batch: None,
        };
        if !store.path.exists() {
            store.save()?;
        }
        Ok(store)
    }
    pub fn save_health(&mut self, health: CollectorHealth) -> Result<(), String> {
        #[cfg(test)]
        let _timer = super::runtime_metrics::HealthTimer::new();
        self.writable()?;
        let health = self.privacy.sanitize_at_depth(&health, RECORD_DEPTH)?;
        // The collector ID is also a map key in Document. Validate that context,
        // including typed deserialization, before inserting anything into RAM.
        let candidates = HashMap::from([(health.collector_id.clone(), health)]);
        let candidates = self.privacy.sanitize_at_depth(&candidates, 1)?;
        let health = candidates
            .into_values()
            .next()
            .ok_or("invalid collector health")?;
        if self
            .doc
            .collectors
            .get(&health.collector_id)
            .is_some_and(|current| {
                current.status == health.status
                    && current.reason == health.reason
                    && current.events_seen == health.events_seen
                    && current.last_error == health.last_error
                    && current.committed_events == health.committed_events
                    && current.consecutive_failures == health.consecutive_failures
                    && (current.last_success == health.last_success
                        || matches!((current.last_success, health.last_success), (Some(old), Some(new))
                            if new >= old && new - old < chrono::Duration::seconds(60)))
                    && current.retry_at == health.retry_at
                    && current.rejected_record_id == health.rejected_record_id
                    && current.checkpoint_position == health.checkpoint_position
            })
        {
            return Ok(());
        }
        self.doc
            .collectors
            .insert(health.collector_id.clone(), health);
        self.save()
    }
    pub fn save_checkpoint(&mut self, id: &str, record_id: i64) -> Result<(), String> {
        self.writable()?;
        self.validate_checkpoint(id, record_id)?;
        if record_id <= self.checkpoint(id) {
            return Ok(());
        }
        self.doc.checkpoints.insert(
            id.into(),
            Checkpoint {
                record_id,
                updated_at: Utc::now(),
            },
        );
        self.save()
    }
    pub fn checkpoint(&self, id: &str) -> i64 {
        self.doc
            .checkpoints
            .get(id)
            .map(|c| c.record_id)
            .unwrap_or(0)
    }
    pub(crate) fn health(&self, id: &str) -> CollectorHealth {
        self.doc
            .collectors
            .get(id)
            .cloned()
            .unwrap_or_else(|| CollectorHealth {
                collector_id: id.into(),
                ..Default::default()
            })
    }
    pub(crate) fn has_health(&self, id: &str) -> bool {
        self.doc.collectors.contains_key(id)
    }
    pub(crate) fn process_graph(&self) -> crate::ProcessGraph::ProcessGraph {
        let mut graph = crate::ProcessGraph::ProcessGraph::default();
        let archived: std::collections::HashSet<_> = self
            .doc
            .raw_events
            .iter()
            .filter(|r| r.archive_written)
            .map(|r| r.envelope.event_id.as_str())
            .collect();
        graph.hydrate(
            self.doc
                .analyzed_events
                .iter()
                .filter(|r| archived.contains(r.data.normalized.event_id.as_str()))
                .map(|r| &r.data),
        );
        graph
    }
    pub(crate) fn analyzed_inputs(&self) -> Vec<&PersistInput> {
        self.doc.analyzed_events.iter().map(|r| &r.data).collect()
    }
    #[cfg(windows)]
    pub(crate) fn source_anchor(&self, channel: &str) -> Option<(String, String)> {
        if let Some(cursor) = self.doc.source_cursors.get(channel) {
            return Some(cursor.clone());
        }
        let record = self.doc.raw_events.iter().find(|r| {
            r.envelope.source == channel
                && r.envelope
                    .source_event_key
                    .rsplit_once('|')
                    .is_some_and(|(_, id)| id.parse::<i64>().ok() == Some(self.checkpoint(channel)))
        })?;
        Some((
            String::new(),
            crate::Collector::source::metadata_identity(record.envelope.xml.as_deref()?).ok()?,
        ))
    }
    pub fn category_log_written(&self, event: &RawEnvelope) -> bool {
        self.doc
            .raw_events
            .iter()
            .find(|record| raw_record_matches(record, event))
            .is_some_and(|record| record.archive_written)
    }
    pub fn rdp_sessions(&self) -> crate::Model::RdpAnalysis {
        crate::Service::NetworkLogin::analyze_sessions(
            self.doc.analyzed_events.iter().map(|r| &r.data.normalized),
        )
    }
    pub fn commit_event(
        &mut self,
        raw: RawEnvelope,
        input: PersistInput,
        checkpoint: Option<(String, i64)>,
        archive_written: bool,
    ) -> Result<(), String> {
        self.writable()?;
        // Complete both transformations before mutating RAM or acknowledging a checkpoint.
        let raw = self.validate_raw(&raw)?;
        let input = self.validate_input(&input)?;
        if let Some((channel, record_id)) = &checkpoint {
            self.validate_checkpoint(channel, *record_id)?;
        }
        if checkpoint.is_some() && !archive_written {
            return Err(
                "event checkpoint requires a durable category archive acknowledgement".into(),
            );
        }
        if self.batch.is_some() {
            // Counting writer avoids allocating another serialized event copy.
            struct Size(usize);
            impl Write for Size {
                fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                    self.0 = self.0.saturating_add(bytes.len());
                    Ok(bytes.len())
                }
                fn flush(&mut self) -> std::io::Result<()> {
                    Ok(())
                }
            }
            let mut size = Size(0);
            serde_json::to_writer(&mut size, &(&raw, &input))
                .map_err(|_| "batch size validation failed")?;
            if self.batch.as_ref().is_some_and(|batch| {
                batch.count >= BATCH_COUNT
                    || batch.bytes.saturating_add(size.0) > BATCH_BYTES
                    || batch.started.elapsed() >= BATCH_LATENCY
            }) {
                self.flush_event_batch()?;
            }
            if size.0 > BATCH_BYTES {
                self.failed = true;
                return Err(
                    "event exceeds transactional batch byte capacity; source not acknowledged"
                        .into(),
                );
            }
            let batch = self.batch.as_mut().unwrap();
            batch.count += 1;
            batch.bytes += size.0;
        }
        let mut changed = self.insert_raw(raw.clone());
        if archive_written
            && let Some(record) = self
                .doc
                .raw_events
                .iter_mut()
                .find(|record| raw_record_matches(record, &raw))
            && !record.archive_written
        {
            record.archive_written = true;
            changed = true;
        }
        changed |= self.persist_record(input);
        if let Some((channel, record_id)) = checkpoint
            && record_id > self.checkpoint(&channel)
        {
            if let Some(payload) = &raw.payload
                && let (Some(generation), Some(fingerprint)) = (
                    payload.get("source_generation").and_then(|v| v.as_str()),
                    payload.get("source_fingerprint").and_then(|v| v.as_str()),
                )
            {
                self.doc
                    .source_cursors
                    .insert(channel.clone(), (generation.into(), fingerprint.into()));
            }
            self.doc.checkpoints.insert(
                channel,
                Checkpoint {
                    record_id,
                    updated_at: Utc::now(),
                },
            );
            changed = true;
        }
        if changed { self.save() } else { Ok(()) }
    }
    fn insert_raw(&mut self, raw: RawEnvelope) -> bool {
        if self
            .doc
            .raw_events
            .iter()
            .any(|record| raw_record_matches(record, &raw))
        {
            return false;
        }
        self.doc.raw_events.push(RawRecord {
            envelope: raw,
            processed: false,
            archive_written: false,
            processed_at: None,
        });
        true
    }
    pub(crate) fn validate_raw(&self, raw: &RawEnvelope) -> Result<RawEnvelope, String> {
        self.privacy.sanitize_at_depth(raw, EVENT_DEPTH)
    }
    pub(crate) fn validate_input(&self, input: &PersistInput) -> Result<PersistInput, String> {
        self.privacy.sanitize_at_depth(input, EVENT_DEPTH)
    }
    pub(crate) fn validate_checkpoint(&self, channel: &str, record_id: i64) -> Result<(), String> {
        let candidate = HashMap::from([(
            channel.to_owned(),
            Checkpoint {
                record_id,
                updated_at: Utc::now(),
            },
        )]);
        let safe = self.privacy.sanitize_at_depth(&candidate, 1)?;
        if !safe.contains_key(channel) {
            return Err("privacy: checkpoint identity could not be preserved".into());
        }
        Ok(())
    }
    fn persist_record(&mut self, input: PersistInput) -> bool {
        let key = (
            &input.normalized.agent_id,
            &input.normalized.source,
            &input.normalized.source_event_key,
        );
        if self.doc.analyzed_events.iter().any(|record| {
            record.data.normalized.agent_id == *key.0
                && record.data.normalized.source == *key.1
                && record.data.normalized.source_event_key == *key.2
        }) {
            return false;
        }
        if let Some(raw) = self
            .doc
            .raw_events
            .iter_mut()
            .find(|record| record.envelope.event_id == input.normalized.event_id)
        {
            raw.processed = true;
            raw.processed_at = Some(Utc::now());
        }
        let now = if input.normalized.event_time == DateTime::<Utc>::MIN_UTC {
            input.normalized.observed_at
        } else {
            input.normalized.event_time
        };
        if input.track_process && !input.process_instance_id.is_empty() {
            self.upsert_entity(&input, "process", &input.process_instance_id, now);
        }
        if input.track_ip && !input.ip_key.is_empty() {
            self.upsert_entity(&input, "ip", &input.ip_key, now);
        }
        self.doc
            .analyzed_events
            .push(AnalyzedRecord { data: input });
        true
    }
    pub fn ensure_agent(&mut self, id: &str, host: &str) -> Result<(), String> {
        self.writable()?;
        let now = Utc::now();
        let candidate = self.privacy.sanitize_at_depth(
            &AgentRecord {
                id: id.into(),
                host: host.into(),
                os: std::env::consts::OS.into(),
                version: crate::Model::AGENT_VERSION.into(),
                enrolled_at: now,
                last_seen_at: now,
                status: "running".into(),
            },
            RECORD_DEPTH,
        )?;
        if let Some(a) = self.doc.agents.iter_mut().find(|a| a.id == candidate.id) {
            a.last_seen_at = now;
            a.status = "running".into();
        } else {
            self.doc.agents.push(candidate);
        }
        self.save()
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    fn save(&mut self) -> Result<(), String> {
        self.writable()?;
        if self.batch.is_some() {
            // Batching delays replacement, not an already observable storage
            // failure. Detect unusable publication carriers before accepting
            // another archive write. No telemetry is written by this probe.
            for path in [&self.path, &temporary_path(&self.path)] {
                match fs::metadata(path) {
                    Ok(metadata) if metadata.is_file() => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    _ => {
                        self.failed = true;
                        return Err(
                            "state publication carrier unavailable; writer stopped for recovery"
                                .into(),
                        );
                    }
                }
            }
        }
        if let Some(batch) = &mut self.batch {
            batch.dirty = true;
            return Ok(());
        }
        let result = self.save_inner();
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    pub(crate) fn writable(&self) -> Result<(), String> {
        if self.failed || self._writer_lock.is_none() {
            Err("writer unavailable after failed commit; drop and reopen to recover".into())
        } else {
            Ok(())
        }
    }
    fn save_inner(&mut self) -> Result<(), String> {
        // Invariant: private Document is sanitized on open (including recovery).
        // Every insertion validates at its persisted depth: raw/input at EVENT_DEPTH,
        // health/checkpoints in map context, agents/transitions at RECORD_DEPTH.
        // Entity/cursor updates only copy validated strings or generated constants.
        // Retention only removes records. Never re-transform all prior events here.
        // Recovery ordering must survive a wall-clock correction backwards.
        let next = self
            .doc
            .updated_at
            .map(|previous| {
                previous
                    .checked_add_signed(chrono::Duration::nanoseconds(1))
                    .ok_or("state timestamp cannot advance")
            })
            .transpose()?;
        self.doc.updated_at = Some(Utc::now().max(next.unwrap_or(DateTime::<Utc>::MIN_UTC)));
        let tmp = temporary_path(&self.path);
        let limit = MAX_STATE_BYTES;
        #[cfg(test)]
        let limit = STATE_LIMIT.get().min(limit);
        #[cfg(test)]
        let serialization = std::time::Instant::now();
        let data = serialize_state(&self.doc, limit)?;
        #[cfg(test)]
        super::runtime_metrics::update(|m| {
            m.state_serialization_ns += serialization.elapsed().as_nanos()
        });
        #[cfg(test)]
        let persistence = std::time::Instant::now();
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)
            .map_err(|e| e.to_string())?;
        #[cfg(test)]
        if CRASH_STAGE.get() == 2 {
            file.write_all(&data[..data.len() / 2]).unwrap();
            std::process::exit(91);
        }
        file.write_all(&data).map_err(|e| e.to_string())?;
        #[cfg(test)]
        super::runtime_metrics::update(|m| {
            m.state_bytes += data.len() as u64;
            m.state_writes += 1;
        });
        file.sync_all().map_err(|e| e.to_string())?;
        #[cfg(test)]
        crash_at(3);
        drop(file);
        replace_file(&tmp, &self.path)?;
        #[cfg(test)]
        super::runtime_metrics::update(|m| {
            m.state_persistence_ns += persistence.elapsed().as_nanos();
            m.flush_ms
                .push(serialization.elapsed().as_secs_f64() * 1000.0);
        });
        #[cfg(test)]
        crash_at(4);
        Ok(())
    }
}

fn temporary_path(path: &Path) -> PathBuf {
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".tmp");
    PathBuf::from(tmp)
}

fn read_document(path: &Path) -> Result<Option<Document>, String> {
    if fs::metadata(path).is_ok_and(|m| m.len() > MAX_STATE_BYTES as u64) {
        return Err("state capacity exceeded; evidence preserved".into());
    }
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };
    let doc: Option<Document> = serde_json::from_slice(&bytes).ok();
    if doc
        .as_ref()
        .is_some_and(|doc| !matches!(doc.schema_version, 1 | 2))
    {
        return Err(format!("unsupported state schema at {}", path.display()));
    }
    Ok(doc)
}

#[cfg(test)]
#[path = "R10RuntimeTests.rs"]
mod r10_runtime;
#[cfg(test)]
#[path = "R9RecoveryTests.rs"]
mod r9_recovery;

fn is_newer(candidate: &Document, current: &Document) -> bool {
    candidate.updated_at > current.updated_at
}

#[cfg(not(windows))]
pub(crate) fn replace_file(from: &Path, to: &Path) -> Result<(), String> {
    fs::rename(from, to).map_err(|e| e.to_string())
}

#[cfg(windows)]
pub(crate) fn replace_file(from: &Path, to: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    let from: Vec<u16> = from.as_os_str().encode_wide().chain(Some(0)).collect();
    let to: Vec<u16> = to.as_os_str().encode_wide().chain(Some(0)).collect();
    // Giữ thao tác thay file nguyên tử trên Windows và yêu cầu hệ điều hành flush metadata.
    // Windows may deny replacement while a short-lived reader or antivirus has
    // the destination open. Keep the synced temporary state intact on failure.
    for attempt in 0..100 {
        let ok = unsafe {
            MoveFileExW(
                from.as_ptr(),
                to.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if !matches!(error.raw_os_error(), Some(5 | 32 | 33)) || attempt == 99 {
            return Err(error.to_string());
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    unreachable!()
}

impl Repository for JsonStore {
    fn close_case(&mut self, id: &str, reason: &str) -> Result<(), String> {
        self.close_case_inner(id, reason)
    }
    fn append_raw(&mut self, raw: RawEnvelope) -> Result<(), String> {
        self.writable()?;
        let raw = self.validate_raw(&raw)?;
        if self.insert_raw(raw) {
            self.save()
        } else {
            Ok(())
        }
    }
    fn persist(&mut self, input: PersistInput) -> Result<(), String> {
        self.writable()?;
        let input = self.validate_input(&input)?;
        if self.persist_record(input) {
            self.save()
        } else {
            Ok(())
        }
    }
}

fn canonical_guid(value: &str) -> Option<Uuid> {
    Uuid::parse_str(value.trim().trim_matches(['{', '}']))
        .ok()
        .filter(|id| !id.is_nil())
}
fn merge_process_node(nodes: &mut HashMap<String, ProcessNode>, row: &PersistInput) {
    let Some(incoming) = &row.normalized.process else {
        return;
    };
    let node = nodes
        .entry(row.process_instance_id.clone())
        .or_insert_with(|| {
            let mut process = incoming.clone();
            process.ended_at = None;
            ProcessNode {
                process_instance_id: row.process_instance_id.clone(),
                parent_process_instance_id: row.parent_process_instance_id.clone(),
                process,
            }
        });
    let current = &mut node.process;
    if current.pid != incoming.pid {
        return;
    }
    let old_guid = current.process_guid.as_deref().and_then(canonical_guid);
    let new_guid = incoming.process_guid.as_deref().and_then(canonical_guid);
    if old_guid.is_some() && new_guid != old_guid {
        return;
    }
    if current
        .started_at
        .zip(incoming.started_at)
        .is_some_and(|(a, b)| a != b)
    {
        return;
    }
    if incoming.action.as_deref() == Some("terminate") {
        if let Some(end) = incoming.ended_at
            && current.started_at.is_none_or(|start| end >= start)
        {
            current.ended_at = Some(current.ended_at.map_or(end, |old| old.min(end)));
        }
        return;
    }
    macro_rules! fill { ($($field:ident),*) => { $(if current.$field.is_none() { current.$field = incoming.$field.clone(); })* }; }
    fill!(
        process_guid,
        parent_process_guid,
        image_path,
        image_name,
        command_line,
        user,
        started_at,
        action,
        sha256,
        parent_image
    );
    if current.ppid == 0 {
        current.ppid = incoming.ppid;
    }
    if node.parent_process_instance_id.is_empty() {
        node.parent_process_instance_id = row.parent_process_instance_id.clone();
    }
}

impl RepositoryReader for JsonStore {
    fn stats(&self) -> StoreStats {
        self.stats_inner()
    }
    fn trace_process(&self, selector: &str) -> Result<ProcessTrace, String> {
        self.trace_process_inner(selector, false)
    }
    fn trace_process_with_options(
        &self,
        selector: &str,
        with_raw: bool,
    ) -> Result<ProcessTrace, String> {
        self.trace_process_inner(selector, with_raw)
    }
    fn get_event(
        &self,
        event_id: &str,
        with_raw: bool,
        context_secs: i64,
    ) -> Result<Option<EventDetail>, String> {
        let analyzed = self
            .doc
            .analyzed_events
            .iter()
            .find(|r| r.data.normalized.event_id == event_id);
        let raw_record = self
            .doc
            .raw_events
            .iter()
            .find(|r| r.envelope.event_id == event_id)
            .map(|r| r.envelope.clone());
        if analyzed.is_none() && raw_record.is_none() {
            return Ok(None);
        }
        let raw_status = if raw_record.is_some() {
            "FOUND".to_owned()
        } else {
            "EXPIRED_BY_RETENTION".to_owned()
        };
        let mut context_events = Vec::new();
        if let Some(target) = analyzed
            && context_secs > 0
        {
            let target_time = target.data.normalized.event_time;
            let target_proc = &target.data.process_instance_id;
            let target_logon = target
                .data
                .normalized
                .process
                .as_ref()
                .and_then(|p| p.logon_id.as_deref());
            for rec in &self.doc.analyzed_events {
                let row = &rec.data;
                if row.normalized.event_id == event_id {
                    continue;
                }
                if (row.normalized.event_time - target_time)
                    .num_seconds()
                    .abs()
                    > context_secs
                {
                    continue;
                }
                let same_proc = !target_proc.is_empty() && row.process_instance_id == *target_proc;
                let same_logon = target_logon.is_some()
                    && row
                        .normalized
                        .process
                        .as_ref()
                        .and_then(|p| p.logon_id.as_deref())
                        == target_logon;
                if same_proc || same_logon {
                    context_events.push(self.build_trace_event(row, false));
                }
            }
            context_events.sort_by_key(|e| e.event_time);
        }
        Ok(Some(EventDetail {
            event_id: event_id.to_owned(),
            process_instance_id: analyzed
                .map(|r| r.data.process_instance_id.clone())
                .unwrap_or_default(),
            normalized: analyzed.map(|r| r.data.normalized.clone()),
            assessment: analyzed.map(|r| r.data.assessment.clone()),
            archive_record: None,
            raw_status,
            raw: if with_raw { raw_record } else { None },
            context_events,
        }))
    }
}

impl JsonStore {
    fn build_trace_event(&self, row: &PersistInput, with_raw: bool) -> TraceEvent {
        let n = &row.normalized;
        let (raw_status, raw) = if with_raw {
            match self
                .doc
                .raw_events
                .iter()
                .find(|r| r.envelope.event_id == n.event_id)
            {
                Some(r) => (Some("FOUND".into()), Some(r.envelope.clone())),
                None => (Some("EXPIRED_BY_RETENTION".into()), None),
            }
        } else {
            (None, None)
        };
        TraceEvent {
            event_id: n.event_id.clone(),
            event_type: n.event_type.clone(),
            source: n.source.clone(),
            event_time: n.event_time,
            process: n.process.clone(),
            network: n.network.clone(),
            dns: n.dns.clone(),
            service: n.service.clone(),
            risk_score: row.assessment.score,
            suspicious_behavior_score: Some(
                ((row.assessment.score as f64) / 10.0 * 10.0).round() / 10.0,
            ),
            severity: row.assessment.severity.clone(),
            findings: row.assessment.findings.clone(),
            raw_status,
            raw,
        }
    }

    fn trace_process_inner(&self, selector: &str, with_raw: bool) -> Result<ProcessTrace, String> {
        let is_service_selector = selector.starts_with("service:");
        if !is_service_selector
            && selector.parse::<i64>().is_err()
            && uuid::Uuid::parse_str(selector.trim_matches(['{', '}'])).is_err()
        {
            return Err(
                "invalid process selector; expected PID, GUID, or process_instance_id".into(),
            );
        }
        let mut trace = ProcessTrace {
            selector: selector.into(),
            ..Default::default()
        };
        let pid = selector.parse::<i64>().ok();
        let selector_guid = canonical_guid(selector);
        let mut parent_map = HashMap::new();
        let mut included = HashMap::<String, bool>::new();
        let mut nodes = HashMap::<String, ProcessNode>::new();
        let mut seeds = Vec::new();
        for rec in &self.doc.analyzed_events {
            let row = &rec.data;
            if !row.process_instance_id.is_empty() && !row.parent_process_instance_id.is_empty() {
                parent_map.insert(
                    row.process_instance_id.clone(),
                    row.parent_process_instance_id.clone(),
                );
            }
            let instance_exact = !row.process_instance_id.is_empty()
                && (row.process_instance_id == selector
                    || selector_guid
                        .is_some_and(|g| canonical_guid(&row.process_instance_id) == Some(g)));
            let proc_matches = row.normalized.process.as_ref().is_some_and(|p| {
                p.process_guid
                    .as_deref()
                    .is_some_and(|g| selector_guid.is_some_and(|id| canonical_guid(g) == Some(id)))
                    || pid.is_some_and(|v| v == p.pid)
            });
            if instance_exact || proc_matches {
                included.insert(row.process_instance_id.clone(), true);
                seeds.push(row.process_instance_id.clone());
            }
        }
        if seeds.is_empty() {
            return Err("no process records found for selector".into());
        }
        for seed in seeds {
            let mut cursor = parent_map.get(&seed).cloned();
            while let Some(id) = cursor {
                if included.contains_key(&id) {
                    break;
                }
                included.insert(id.clone(), true);
                cursor = parent_map.get(&id).cloned();
            }
        }
        loop {
            let mut changed = false;
            for (child, parent) in &parent_map {
                if included.contains_key(parent) && !included.contains_key(child) {
                    included.insert(child.clone(), true);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let mut flows: HashMap<String, usize> = HashMap::new();
        for rec in &self.doc.analyzed_events {
            let row = &rec.data;
            if !included.contains_key(&row.process_instance_id) {
                continue;
            }
            let n = &row.normalized;
            let ev = self.build_trace_event(row, with_raw);
            trace.events.push(ev.clone());
            if let Some(nw) = &n.network
                && nw.protocol.eq_ignore_ascii_case("tcp")
            {
                let key = format!(
                    "{}:{}|{}:{}",
                    nw.local_ip.as_deref().unwrap_or(""),
                    nw.local_port,
                    nw.remote_ip.as_deref().unwrap_or(""),
                    nw.remote_port
                );
                let idx = *flows.entry(key).or_insert_with(|| {
                    let idx = trace.tcp_flows.len();
                    trace.tcp_flows.push(TcpFlow {
                        protocol: nw.protocol.clone(),
                        local_ip: nw.local_ip.clone(),
                        local_port: nw.local_port,
                        remote_ip: nw.remote_ip.clone(),
                        remote_port: nw.remote_port,
                        events: vec![],
                    });
                    idx
                });
                trace.tcp_flows[idx].events.push(ev);
            }
        }
        let mut evidence: Vec<_> = self
            .doc
            .analyzed_events
            .iter()
            .map(|r| &r.data)
            .filter(|r| included.contains_key(&r.process_instance_id))
            .collect();
        evidence.sort_by_key(|r| {
            (
                r.normalized
                    .process
                    .as_ref()
                    .and_then(|p| p.action.as_deref())
                    != Some("create"),
                r.normalized.event_time,
            )
        });
        for row in evidence {
            merge_process_node(&mut nodes, row);
        }
        trace.process_tree = nodes.into_values().collect();
        trace.process_tree.sort_by_key(|n| n.process.started_at);
        trace.events.sort_by_key(|e| e.event_time);
        for f in &mut trace.tcp_flows {
            f.events.sort_by_key(|e| e.event_time);
        }
        self.privacy.sanitize(&trace)
    }
}
impl JsonStore {
    fn close_case_inner(&mut self, id: &str, reason: &str) -> Result<(), String> {
        self.writable()?;
        let entity = self
            .doc
            .tracked_entities
            .iter_mut()
            .find(|e| e.entity_id == id)
            .ok_or("case not found")?;
        let from = entity.status.clone();
        let transition = self.privacy.sanitize_at_depth(
            &Transition {
                id: Uuid::new_v4().to_string(),
                entity_id: id.into(),
                from,
                to: "resolved".into(),
                actor: "operator".into(),
                reason: reason.into(),
                at: Utc::now(),
            },
            RECORD_DEPTH,
        )?;
        entity.status = "resolved".into();
        self.doc.transitions.push(transition);
        self.save()
    }
}
impl JsonStore {
    fn stats_inner(&self) -> StoreStats {
        let bytes = fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        let tracked: Vec<_> = self
            .doc
            .tracked_entities
            .iter()
            .filter(|e| e.status == "open" || e.status == "watching")
            .cloned()
            .collect();
        StoreStats {
            raw_count: self.doc.raw_events.len(),
            analyzed_count: self.doc.analyzed_events.len(),
            pending_count: self.doc.raw_events.iter().filter(|r| !r.processed).count(),
            tracked_count: tracked.len(),
            last_event: self
                .doc
                .analyzed_events
                .iter()
                .map(|e| e.data.normalized.event_time)
                .max(),
            bytes,
            collectors: self.doc.collectors.values().cloned().collect(),
            tracked,
        }
    }
}

impl JsonStore {
    fn upsert_entity(&mut self, input: &PersistInput, kind: &str, key: &str, now: DateTime<Utc>) {
        let name = Uuid::new_v5(
            &Uuid::NAMESPACE_OID,
            format!("{}|{}|{}", input.normalized.agent_id, kind, key).as_bytes(),
        )
        .to_string();
        let status = if input.assessment.score >= 70 {
            "watching"
        } else {
            "open"
        };
        if let Some(entity) = self
            .doc
            .tracked_entities
            .iter_mut()
            .find(|e| e.entity_id == name)
        {
            entity.last_seen = now;
            if input.assessment.score >= entity.score {
                entity.score = input.assessment.score;
                entity.severity = input.assessment.severity.clone();
            }
            if entity.status == "resolved" {
                entity.status = status.into()
            }
            entity.findings.extend(input.assessment.findings.clone());
        } else {
            self.doc.tracked_entities.push(TrackedEntity {
                entity_id: name,
                agent_id: input.normalized.agent_id.clone(),
                entity_type: kind.into(),
                entity_key: key.into(),
                status: status.into(),
                severity: input.assessment.severity.clone(),
                score: input.assessment.score,
                first_seen: now,
                last_seen: now,
                findings: input.assessment.findings.clone(),
            });
        }
    }
    pub fn retain(
        &mut self,
        raw_days: i64,
        norm_days: i64,
        resolved_days: i64,
    ) -> Result<(), String> {
        self.writable()?;
        let now = Utc::now();
        let raw_cut = now - chrono::Duration::days(raw_days);
        let norm_cut = now - chrono::Duration::days(norm_days);
        let res_cut = now - chrono::Duration::days(resolved_days);
        let old_counts = (
            self.doc.raw_events.len(),
            self.doc.analyzed_events.len(),
            self.doc.tracked_entities.len(),
        );
        self.doc
            .raw_events
            .retain(|r| !r.processed || r.envelope.observed_at >= raw_cut);
        self.doc
            .analyzed_events
            .retain(|r| r.data.normalized.event_time >= norm_cut);
        self.doc.tracked_entities.retain(|e| {
            !(matches!(e.status.as_str(), "resolved" | "false_positive") && e.last_seen < res_cut)
        });
        let new_counts = (
            self.doc.raw_events.len(),
            self.doc.analyzed_events.len(),
            self.doc.tracked_entities.len(),
        );
        if old_counts != new_counts {
            self.save()
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round3_f09_effective_document_boundaries_are_atomic() {
        // Below/at/above LIMIT=64, using the real Document as the oracle.
        for operation in 0..5 {
            let boundary = match operation {
                1 | 3 => 58,
                _ => 59,
            };
            for nesting in (boundary - 1)..=(boundary + 1) {
                let path = test_path();
                let mut store = JsonStore::open(&path).unwrap();
                store.ensure_agent("existing", "host").unwrap();
                store.save_checkpoint("Sysmon", 7).unwrap();
                let before = serde_json::to_vec(&store.doc).unwrap();
                let disk = fs::read(&path).unwrap();
                let mut payload = serde_json::json!("safe");
                for _ in 0..nesting {
                    payload = serde_json::json!([payload]);
                }
                let embedded = format!("{}0{}", "[".repeat(nesting), "]".repeat(nesting));
                let raw = RawEnvelope {
                    event_id: "new".into(),
                    agent_id: "existing".into(),
                    source_event_key: "Sysmon|8".into(),
                    payload: Some(payload),
                    ..Default::default()
                };
                let input = PersistInput {
                    process_instance_id: embedded.clone(),
                    track_process: true,
                    ..Default::default()
                };
                let health = CollectorHealth {
                    collector_id: "healthy".into(),
                    reason: embedded,
                    ..Default::default()
                };
                let candidate = match operation {
                    0 | 2 => Document {
                        raw_events: vec![RawRecord {
                            envelope: raw.clone(),
                            processed: false,
                            archive_written: false,
                            processed_at: None,
                        }],
                        ..Default::default()
                    },
                    1 | 3 => Document {
                        analyzed_events: vec![AnalyzedRecord {
                            data: input.clone(),
                        }],
                        ..Default::default()
                    },
                    _ => Document {
                        collectors: HashMap::from([("healthy".into(), health.clone())]),
                        ..Default::default()
                    },
                };
                let expected = store.privacy.sanitize(&candidate).is_ok();
                assert_eq!(
                    expected,
                    nesting <= boundary,
                    "fixture missed effective boundary"
                );
                let result = match operation {
                    0 => store.append_raw(raw),
                    1 => store.persist(input),
                    2 => store.commit_event(
                        raw,
                        PersistInput::default(),
                        Some(("Sysmon".into(), 8)),
                        true,
                    ),
                    3 => store.commit_event(
                        RawEnvelope::default(),
                        input,
                        Some(("Sysmon".into(), 8)),
                        true,
                    ),
                    _ => store.save_health(health),
                };
                assert_eq!(result.is_ok(), expected, "candidate and Document disagree");
                if !expected {
                    assert!(
                        serde_json::to_vec(&store.doc).unwrap() == before,
                        "RAM mutated"
                    );
                    assert!(fs::read(&path).unwrap() == disk, "disk mutated");
                    assert_eq!(store.checkpoint("Sysmon"), 7);
                    assert!(!temporary_path(&path).exists());
                    assert!(!path.with_extension("json.privacy.tmp").exists());
                    assert!(!store.failed, "validation poisoned writer");
                }
                store.save_checkpoint("independent", 1).unwrap();
                drop(store);
                assert!(JsonSnapshot::open(&path).is_ok());
                fs::remove_dir_all(path.parent().unwrap()).unwrap();
            }
        }
    }

    #[test]
    fn round3_dynamic_map_context_rejects_before_mutation() {
        let path = test_path();
        let mut store = JsonStore::open(&path).unwrap();
        for id in ["token", "CommandLine", "token=synthetic"] {
            for operation in 0..3 {
                let before = serde_json::to_vec(&store.doc).unwrap();
                let disk = fs::read(&path).unwrap();
                let result = match operation {
                    0 => store.save_health(CollectorHealth {
                        collector_id: id.into(),
                        ..Default::default()
                    }),
                    1 => store.save_checkpoint(id, 1),
                    _ => store.commit_event(
                        RawEnvelope::default(),
                        PersistInput::default(),
                        Some((id.into(), 1)),
                        true,
                    ),
                };
                // A redacted health identifier is safe and may be stored. Keys
                // with secret/command semantics and changed checkpoint IDs reject.
                if operation == 0 && id == "token=synthetic" {
                    assert!(result.is_ok());
                    continue;
                }
                assert!(result.is_err());
                assert!(serde_json::to_vec(&store.doc).unwrap() == before);
                assert!(fs::read(&path).unwrap() == disk);
                assert!(!store.failed);
                assert!(!temporary_path(&path).exists());
            }
        }
        store.save_checkpoint("healthy", 1).unwrap();
        drop(store);
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    fn test_path() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("crystal-r1-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir.join("pbra.json")
    }

    #[test]
    fn targeted_r4_trace_merges_creation_and_guid_selectors() {
        use crate::Model::{NetworkFacts, Normalized, ProcessFacts};
        let path = test_path();
        let mut store = JsonStore::open(&path).unwrap();
        let guid = "ABCDEFAB-1111-2222-3333-444444444444";
        let instance = Uuid::new_v4().to_string();
        let start = Utc::now();
        for (offset, action) in [(0, "create"), (1, "network"), (2, "terminate")] {
            let time = start + chrono::Duration::seconds(offset);
            let p = ProcessFacts {
                pid: 42,
                process_guid: Some(format!("{{{guid}}}")),
                action: Some(action.into()),
                started_at: (offset == 0).then_some(start),
                ended_at: (offset == 2).then_some(time),
                image_path: (offset == 0).then(|| "synthetic.exe".into()),
                ..Default::default()
            };
            store.doc.analyzed_events.push(AnalyzedRecord {
                data: PersistInput {
                    process_instance_id: instance.clone(),
                    normalized: Normalized {
                        event_id: offset.to_string(),
                        event_time: time,
                        process: Some(p),
                        network: (offset == 1).then(|| NetworkFacts {
                            protocol: "tcp".into(),
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            });
        }
        store.save().unwrap();
        let before = fs::read(&path).unwrap();
        for selector in [guid.to_lowercase(), format!("{{{guid}}}"), instance] {
            let trace = store.trace_process(&selector).unwrap();
            assert_eq!(trace.process_tree.len(), 1);
            assert_eq!(trace.process_tree[0].process.started_at, Some(start));
            assert_eq!(
                trace.process_tree[0].process.image_path.as_deref(),
                Some("synthetic.exe")
            );
            assert_eq!(
                trace.process_tree[0].process.ended_at,
                Some(start + chrono::Duration::seconds(2))
            );
            assert_eq!(trace.tcp_flows.len(), 1);
        }
        assert_eq!(fs::read(&path).unwrap(), before);
        for record in &mut store.doc.analyzed_events {
            record
                .data
                .normalized
                .process
                .as_mut()
                .unwrap()
                .process_guid = Some("not-a-guid".into());
        }
        assert!(store.trace_process("999").is_err());
    }

    #[test]
    fn targeted_r3_idle_heartbeat_and_transitions() {
        let path = test_path();
        let mut store = JsonStore::open(&path).unwrap();
        let mut health = CollectorHealth {
            collector_id: "Security".into(),
            status: "healthy".into(),
            reason: "query_succeeded".into(),
            last_success: Some(Utc::now()),
            ..Default::default()
        };
        store.save_health(health.clone()).unwrap();
        let before = fs::read(&path).unwrap();
        health.last_success = health
            .last_success
            .map(|t| t + chrono::Duration::seconds(2));
        store.save_health(health.clone()).unwrap();
        assert_eq!(before, fs::read(&path).unwrap());
        health.last_success = health
            .last_success
            .map(|t| t + chrono::Duration::seconds(60));
        store.save_health(health.clone()).unwrap();
        assert_ne!(before, fs::read(&path).unwrap());
        health.status = "degraded".into();
        store.save_health(health.clone()).unwrap();
        assert_eq!(store.health("Security").status, "degraded");
        health.status = "healthy".into();
        health.committed_events = 1;
        store.save_health(health).unwrap();
        assert_eq!(store.health("Security").committed_events, 1);
    }

    #[test]
    fn remediation_f05_all_entity_state_is_unchanged_before_validation() {
        let path = test_path();
        let mut store = JsonStore::open(&path).unwrap();
        store.ensure_agent("existing", "host").unwrap();
        store.doc.tracked_entities.push(TrackedEntity {
            entity_id: "case".into(),
            status: "open".into(),
            ..Default::default()
        });
        store.save().unwrap();
        let mut rejected = 0;
        for reason in std::iter::once("{\"token\":\"broken".to_owned())
            .chain((55..66).map(|depth| format!("{}0{}", "[".repeat(depth), "]".repeat(depth))))
        {
            for operation in 0..3 {
                let before = serde_json::to_vec(&store.doc).unwrap();
                let disk = fs::read(&path).unwrap();
                let result = match operation {
                    0 => store.ensure_agent("new", &reason),
                    1 => store.ensure_agent("existing", &reason),
                    _ => store.close_case_inner("case", &reason),
                };
                if result.is_err() {
                    rejected += 1;
                    assert!(!store.failed, "validation poisoned writer");
                    assert!(
                        serde_json::to_vec(&store.doc).unwrap() == before,
                        "validation mutated RAM"
                    );
                    assert!(fs::read(&path).unwrap() == disk, "validation mutated disk");
                }
            }
        }
        assert!(rejected >= 3);
        store.save_checkpoint("healthy", 1).unwrap();
        drop(store);
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn unsupported_schema_is_preserved() {
        let path = test_path();
        let bytes = br#"{"schema_version":999,"future_data":[1]}"#;
        fs::write(&path, bytes).unwrap();
        assert!(JsonStore::open(&path).is_err());
        assert!(JsonSnapshot::open(&path).is_err());
        assert_eq!(fs::read(path).unwrap(), bytes);
    }

    #[test]
    fn different_state_names_have_independent_temporary_files() {
        let path = test_path();
        let other = path.with_extension("backup");
        assert_ne!(temporary_path(&path), temporary_path(&other));
        let mut first = JsonStore::open(&path).unwrap();
        let mut second = JsonStore::open(&other).unwrap();
        first.save_checkpoint("System", 42).unwrap();
        second.save_checkpoint("System", 99).unwrap();
        assert_eq!(
            JsonSnapshot::open(path).unwrap().inner.checkpoint("System"),
            42
        );
        assert_eq!(
            JsonSnapshot::open(other)
                .unwrap()
                .inner
                .checkpoint("System"),
            99
        );
    }

    #[test]
    fn commit_timestamp_increases_when_clock_goes_backwards() {
        let path = test_path();
        let mut writer = JsonStore::open(&path).unwrap();
        let future = Utc::now() + chrono::Duration::days(1);
        writer.doc.updated_at = Some(future);
        writer.save_checkpoint("System", 42).unwrap();
        assert!(writer.doc.updated_at.unwrap() > future);
    }

    #[test]
    fn writer_exclusion_and_release_preserve_checkpoint() {
        let path = test_path();
        let mut writer = JsonStore::open(&path).unwrap();
        writer.save_checkpoint("Security", 42).unwrap();
        assert!(JsonStore::open(&path).is_err());
        assert!(JsonStore::open(path.parent().unwrap().join(".").join("pbra.json")).is_err());
        let reader = JsonSnapshot::open(&path).unwrap();
        assert_eq!(reader.inner.checkpoint("Security"), 42);
        writer.save_checkpoint("Security", 43).unwrap();
        assert_eq!(reader.inner.checkpoint("Security"), 42); // stable snapshot
        drop(writer);
        let mut reopened = JsonStore::open(&path).unwrap();
        assert_eq!(reopened.checkpoint("Security"), 43);
        reopened.save_checkpoint("Security", 1).unwrap();
        assert_eq!(reopened.checkpoint("Security"), 43);
    }

    #[test]
    fn readers_never_recover_delete_or_create_files() {
        let path = test_path();
        assert!(JsonSnapshot::open(&path).is_err());
        assert!(!path.exists());
        assert!(!path.with_extension("json.lock").exists());
        let mut writer = JsonStore::open(&path).unwrap();
        writer.save_checkpoint("System", 10).unwrap();
        let main = fs::read(&path).unwrap();
        let temporary = temporary_path(&path);
        fs::write(&temporary, b"incomplete").unwrap();
        let reader = JsonSnapshot::open(&path).unwrap();
        reader.stats();
        assert!(reader.trace_process("missing").is_err());
        assert_eq!(fs::read(&path).unwrap(), main);
        assert_eq!(fs::read(&temporary).unwrap(), b"incomplete");
    }

    #[test]
    fn corrupt_state_is_not_replaced_with_empty_storage() {
        let path = test_path();
        fs::write(&path, b"corrupt main").unwrap();
        fs::write(temporary_path(&path), b"corrupt temp").unwrap();
        assert!(JsonStore::open(&path).is_err());
        assert!(JsonSnapshot::open(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"corrupt main");
        assert_eq!(fs::read(temporary_path(&path)).unwrap(), b"corrupt temp");
        // Failed open must release the writer lock.
        fs::write(&path, serde_json::to_vec(&Document::default()).unwrap()).unwrap();
        assert!(JsonStore::open(&path).is_ok());
    }

    #[test]
    fn io_error_is_not_treated_as_missing_state() {
        let path = test_path();
        fs::create_dir(&path).unwrap();
        fs::write(
            temporary_path(&path),
            serde_json::to_vec(&Document::default()).unwrap(),
        )
        .unwrap();
        assert!(JsonStore::open(&path).is_err());
        assert!(path.is_dir());
        assert!(temporary_path(&path).is_file());
    }

    #[test]
    fn failed_commit_requires_reopen_before_retry() {
        let path = test_path();
        let mut writer = JsonStore::open(&path).unwrap();
        fs::create_dir(temporary_path(&path)).unwrap();
        assert!(writer.save_checkpoint("System", 10).is_err());
        fs::remove_dir(temporary_path(&path)).unwrap();
        assert!(writer.save_checkpoint("System", 10).is_err());
        assert!(
            writer
                .commit_event(Default::default(), Default::default(), None, false)
                .is_err()
        );
        drop(writer);
        assert_eq!(JsonStore::open(&path).unwrap().checkpoint("System"), 0);
    }

    #[test]
    fn valid_main_discards_incomplete_or_stale_temporary_state() {
        let path = test_path();
        let mut writer = JsonStore::open(&path).unwrap();
        writer.save_checkpoint("System", 42).unwrap();
        drop(writer);
        for bytes in [
            b"incomplete".to_vec(),
            serde_json::to_vec(&Document {
                updated_at: None,
                ..Document::default()
            })
            .unwrap(),
        ] {
            fs::write(temporary_path(&path), bytes).unwrap();
            let reopened = JsonStore::open(&path).unwrap();
            assert_eq!(reopened.checkpoint("System"), 42);
            assert!(!temporary_path(&path).exists());
        }
    }

    #[test]
    fn temporary_only_state_is_recovered_by_writer_only() {
        let path = test_path();
        let doc = Document {
            checkpoints: HashMap::from([(
                "System".into(),
                Checkpoint {
                    record_id: 42,
                    updated_at: Utc::now(),
                },
            )]),
            ..Document::default()
        };
        fs::write(temporary_path(&path), serde_json::to_vec(&doc).unwrap()).unwrap();
        assert!(JsonSnapshot::open(&path).is_err());
        assert!(!path.exists());
        assert_eq!(JsonStore::open(&path).unwrap().checkpoint("System"), 42);
    }

    #[test]
    fn concurrent_snapshots_preserve_all_committed_events() {
        let path = test_path();
        let mut writer = JsonStore::open(&path).unwrap();
        let reader_path = path.clone();
        let reader = std::thread::spawn(move || {
            for _ in 0..50 {
                let s = JsonSnapshot::open(&reader_path).unwrap().stats();
                assert_eq!(s.raw_count, s.analyzed_count);
            }
        });
        for id in 1..=25 {
            let raw = RawEnvelope {
                event_id: id.to_string(),
                agent_id: "test".into(),
                source: "System".into(),
                source_event_key: format!("System|{id}"),
                ..Default::default()
            };
            let input = PersistInput {
                normalized: crate::Model::Normalized {
                    event_id: raw.event_id.clone(),
                    agent_id: raw.agent_id.clone(),
                    source: raw.source.clone(),
                    source_event_key: raw.source_event_key.clone(),
                    ..Default::default()
                },
                ..Default::default()
            };
            writer
                .commit_event(raw, input, Some(("System".into(), id)), true)
                .unwrap();
        }
        reader.join().unwrap();
        drop(writer);
        let reopened = JsonStore::open(path).unwrap();
        assert_eq!(reopened.stats().raw_count, 25);
        assert_eq!(reopened.stats().analyzed_count, 25);
        assert_eq!(reopened.checkpoint("System"), 25);
    }

    #[test]
    fn child_writer_probe() {
        let Some(path) = std::env::var_os("CRYSTAL_TEST_WRITER_PATH") else {
            return;
        };
        if std::env::var_os("CRYSTAL_TEST_ABORT").is_some() {
            let _writer = JsonStore::open(path).unwrap();
            std::process::exit(0); // bypass Drop, like a terminated service
        }
        assert!(JsonStore::open(path).is_err());
    }

    #[test]
    fn cross_process_exclusion_and_exit_release() {
        let path = test_path();
        let writer = JsonStore::open(&path).unwrap();
        let child = || {
            let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
            cmd.args(["--exact", "Store::JsonFileStore::tests::child_writer_probe"])
                .env("CRYSTAL_TEST_WRITER_PATH", &path);
            cmd
        };
        assert!(child().status().unwrap().success());
        drop(writer);
        assert!(
            child()
                .env("CRYSTAL_TEST_ABORT", "1")
                .status()
                .unwrap()
                .success()
        );
        assert!(JsonStore::open(&path).is_ok());
    }

    #[test]
    fn recovers_newer_valid_temporary_state() {
        let dir = std::env::temp_dir().join(format!("crystal-store-recovery-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pbra.json");

        let mut store = JsonStore::open(&path).unwrap();
        store.save_checkpoint("System", 100).unwrap();
        let recovered = Document {
            updated_at: Some(Utc::now() + chrono::Duration::seconds(10)),
            checkpoints: HashMap::from([(
                "System".to_owned(),
                Checkpoint {
                    record_id: 101,
                    updated_at: Utc::now(),
                },
            )]),
            ..Document::default()
        };
        fs::write(
            temporary_path(&path),
            serde_json::to_vec(&recovered).unwrap(),
        )
        .unwrap();
        drop(store);

        let reopened = JsonStore::open(&path).unwrap();
        assert_eq!(reopened.checkpoint("System"), 101);
        assert!(!temporary_path(&path).exists());
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn repeated_archived_snapshot_does_not_add_another_record() {
        let dir = std::env::temp_dir().join(format!("crystal-snapshot-dedupe-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pbra.json");
        let mut store = JsonStore::open(&path).unwrap();
        let event_time = Utc::now();
        let raw = RawEnvelope {
            event_id: "snapshot-1".into(),
            agent_id: "agent-test".into(),
            source: "snapshot.network".into(),
            source_event_key: "snapshot|tcp|pid-22".into(),
            event_time,
            observed_at: event_time,
            kind: "network".into(),
            snapshot: true,
            ..Default::default()
        };
        let input = PersistInput {
            normalized: crate::Model::Normalized {
                event_id: raw.event_id.clone(),
                agent_id: raw.agent_id.clone(),
                event_type: raw.kind.clone(),
                source: raw.source.clone(),
                source_event_key: raw.source_event_key.clone(),
                event_time,
                observed_at: event_time,
                ..Default::default()
            },
            ..Default::default()
        };
        store
            .commit_event(raw.clone(), input.clone(), None, true)
            .unwrap();
        assert!(store.category_log_written(&raw));

        let mut replay = raw.clone();
        replay.event_id = "snapshot-replayed".into();
        store.commit_event(replay, input, None, true).unwrap();

        let stats = store.stats();
        assert_eq!(stats.raw_count, 1);
        assert_eq!(stats.analyzed_count, 1);
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }
}

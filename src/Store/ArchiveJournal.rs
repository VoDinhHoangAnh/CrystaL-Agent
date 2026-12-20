//! Bounded archive acknowledgement journal. No archive data is acknowledged from RAM.
use crate::Privacy::PrivacyPolicy;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

const MAX_LINE: u64 = 4 * 1024 * 1024;
const MAX_INDEX_BYTES: u64 = 16 * 1024 * 1024;
const IO_ERROR: &str = "archive I/O failed; acknowledgement withheld";
#[derive(Debug)]
enum OwnershipError {
    Conflict,
    Uncertain,
    // Ownership was confirmed absent under the segment lock; publication failed.
    DestinationWrite,
}
impl From<OwnershipError> for String {
    fn from(error: OwnershipError) -> Self {
        match error {
            OwnershipError::Conflict => "archive belongs to a different managed scope",
            OwnershipError::Uncertain => {
                "archive scope ownership uncertain; acknowledgement withheld"
            }
            OwnershipError::DestinationWrite => "archive scope publication failed",
        }
        .into()
    }
}
#[cfg(test)]
thread_local! { static FAULT: std::cell::Cell<u8> = const { std::cell::Cell::new(0) }; }
#[cfg(test)]
pub(crate) fn inject_failure(stage: u8) {
    FAULT.set(stage);
}
#[cfg(test)]
thread_local! { static CRASH: std::cell::Cell<u8> = const { std::cell::Cell::new(0) }; }
#[cfg(test)]
pub(crate) fn inject_crash(stage: u8) {
    CRASH.set(stage);
}
#[cfg(test)]
fn crash_at(stage: u8) {
    if CRASH.get() == stage {
        std::process::exit(91);
    }
}
fn fault(stage: u8) -> bool {
    #[cfg(test)]
    {
        FAULT.with(|value| {
            if value.get() == stage {
                value.set(0);
                true
            } else {
                false
            }
        })
    }
    #[cfg(not(test))]
    {
        let _ = stage;
        false
    }
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub segment_bytes: u64,
    pub segments: u32,
    pub records: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            segment_bytes: 64 * 1024 * 1024,
            segments: 32,
            records: 200_000,
        }
    }
}
pub struct ArchiveJournal {
    pub directory: PathBuf,
    pub limits: Limits,
}
#[derive(Default, Serialize, Deserialize)]
struct Index {
    version: u32,
    initialized: bool,
    keys: BTreeSet<String>,
    #[serde(default)]
    files: BTreeSet<String>,
}
// A runtime turn holds the existing scope lock while reusing its validated
// index. Every acknowledgement still persists the index separately.
pub(crate) struct Session {
    _scope: File,
    fingerprint: String,
    destinations: Vec<PathBuf>,
    index: Index,
}
#[derive(Serialize, Deserialize)]
struct Pending {
    version: u32,
    destinations: String,
    destination: usize,
    category: String,
    segment: u32,
    offset: u64,
    key: String,
}

pub(crate) fn lock(path: &Path) -> Result<File, String> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)
        .map_err(|_| IO_ERROR)?;
    file.try_lock()
        .map_err(|_| "archive writer already active")?;
    Ok(file)
}
fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut p = path.as_os_str().to_os_string();
    p.push(suffix);
    PathBuf::from(p)
}
fn digest(bytes: &[u8]) -> String {
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, bytes).to_string()
}
fn file_name(category: &str, segment: u32) -> String {
    if segment == 0 {
        format!("{category}.log")
    } else {
        format!("{category}.{segment:06}.log")
    }
}
fn read_bounded(path: &Path, limit: u64) -> Result<Option<Vec<u8>>, String> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(IO_ERROR.into()),
    };
    if file.metadata().map_err(|_| IO_ERROR)?.len() > limit {
        return Err("archive resource limit exceeded".into());
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| IO_ERROR)?;
    if bytes.len() as u64 > limit {
        return Err("archive resource limit exceeded".into());
    }
    Ok(Some(bytes))
}
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let temp = suffixed(path, ".tmp");
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&temp)
        .map_err(|_| IO_ERROR)?;
    file.write_all(bytes).map_err(|_| IO_ERROR)?;
    #[cfg(test)]
    super::runtime_metrics::update(|m| match path.file_name().and_then(|s| s.to_str()) {
        Some("index.json") => m.index_bytes += bytes.len() as u64,
        Some("append.pending") => m.journal_bytes += bytes.len() as u64,
        _ => m.metadata_bytes += bytes.len() as u64,
    });
    file.sync_all().map_err(|_| IO_ERROR)?;
    drop(file);
    super::JsonFileStore::replace_file(&temp, path).map_err(|_| IO_ERROR.into())
}
fn save_index(path: &Path, index: &Index) -> Result<(), String> {
    #[cfg(test)]
    let started = std::time::Instant::now();
    let bytes = serde_json::to_vec(index).map_err(|_| "archive index serialization failed")?;
    if bytes.len() as u64 > MAX_INDEX_BYTES {
        return Err("archive index capacity reached".into());
    }
    let result = atomic_write(path, &bytes);
    #[cfg(test)]
    super::runtime_metrics::update(|m| m.index_ns += started.elapsed().as_nanos());
    result
}
fn key_from_line(line: &[u8]) -> Result<String, String> {
    let value: serde_json::Value =
        serde_json::from_slice(line).map_err(|_| "corrupt archive record; evidence preserved")?;
    if let Some(key) = value.get("dedupe_key").and_then(|v| v.as_str()) {
        return Ok(digest(key.as_bytes()));
    }
    let n = value.get("normalized").ok_or("archive identity missing")?;
    let field = |key| {
        n.get(key)
            .and_then(|v| v.as_str())
            .ok_or("archive identity missing")
    };
    Ok(digest(
        super::CategoryLogStore::dedupe_key(
            field("agent_id")?,
            field("source")?,
            field("source_event_key")?,
        )
        .as_bytes(),
    ))
}
fn scan(path: &Path, limit: usize, keys: &mut BTreeSet<String>) -> Result<(), String> {
    let file = File::open(path).map_err(|_| IO_ERROR)?;
    // Take bounds each record allocation, including malformed files with no newline.
    let mut reader = BufReader::new(file);
    loop {
        let mut line = Vec::new();
        let count = (&mut reader)
            .take(MAX_LINE + 1)
            .read_until(b'\n', &mut line)
            .map_err(|_| IO_ERROR)?;
        if count == 0 {
            break;
        }
        if count as u64 > MAX_LINE {
            return Err("archive record capacity exceeded".into());
        }
        if !line.ends_with(b"\n") {
            return Err("incomplete archive without append journal; evidence preserved".into());
        }
        keys.insert(key_from_line(&line)?);
        if keys.len() > limit {
            return Err("archive dedup capacity reached".into());
        }
    }
    // Historical import validates existing evidence. It does not acknowledge a
    // new append or pending transaction; those still require archive sync_all.
    Ok(())
}
impl ArchiveJournal {
    fn valid_limits(&self) -> bool {
        self.limits.segment_bytes > 0
            && self.limits.segment_bytes <= 1024 * 1024 * 1024
            && (1..=128).contains(&self.limits.segments)
            && (1..=200_000).contains(&self.limits.records)
    }
    fn own(&self, path: &Path) -> Result<(), OwnershipError> {
        let owner = suffixed(path, ".scope");
        let scope = digest(
            fs::canonicalize(&self.directory)
                .map_err(|_| OwnershipError::Uncertain)?
                .to_string_lossy()
                .as_bytes(),
        );
        match read_bounded(&owner, 128).map_err(|_| OwnershipError::Uncertain)? {
            Some(bytes) if bytes == scope.as_bytes() => {}
            Some(bytes) => {
                return Err(
                    if std::str::from_utf8(&bytes)
                        .ok()
                        .and_then(|s| uuid::Uuid::parse_str(s).ok())
                        .is_some()
                    {
                        OwnershipError::Conflict
                    } else {
                        OwnershipError::Uncertain
                    },
                );
            }
            None => {
                if atomic_write(&owner, scope.as_bytes()).is_err() {
                    // Failure after possible publication is not safe for failover.
                    return Err(match read_bounded(&owner, 128) {
                        Ok(None) => OwnershipError::DestinationWrite,
                        _ => OwnershipError::Uncertain,
                    });
                }
            }
        }
        Ok(())
    }
    fn bootstrap(&self, destinations: &[PathBuf], index: &mut Index) -> Result<bool, String> {
        let mut changed = !index.initialized;
        for directory in destinations {
            let metadata = match directory.metadata() {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return Err(IO_ERROR.into()),
            };
            if !metadata.is_dir() {
                continue;
            } // A file at the configured directory cannot contain archives.
            for entry in fs::read_dir(directory).map_err(|_| IO_ERROR)? {
                let entry = entry.map_err(|_| IO_ERROR)?;
                let name = entry.file_name();
                let name = name.to_string_lossy();
                let managed =
                    ["Auth", "Network", "Sysmon", "Suspicious"]
                        .iter()
                        .find_map(|category| {
                            if name == format!("{category}.log") {
                                Some((*category, 0))
                            } else {
                                name.strip_prefix(&format!("{category}."))
                                    .and_then(|s| s.strip_suffix(".log"))
                                    .and_then(|s| s.parse::<u32>().ok())
                                    .map(|n| (*category, n))
                            }
                        });
                let Some((_, segment)) = managed else {
                    continue;
                };
                if segment >= self.limits.segments {
                    return Err("archive segment capacity exceeded".into());
                }
                let path = entry.path();
                let identity = digest(path.to_string_lossy().as_bytes());
                if index.files.contains(&identity) {
                    continue;
                }
                if entry.metadata().map_err(|_| IO_ERROR)?.len() > self.limits.segment_bytes {
                    return Err(
                        "legacy archive exceeds managed size; preserve and migrate explicitly"
                            .into(),
                    );
                }
                let _guard = lock(&suffixed(&path, ".lock"))?;
                self.own(&path)?;
                scan(&path, self.limits.records, &mut index.keys)?;
                index.files.insert(identity);
                changed = true;
            }
        }
        index.initialized = true;
        Ok(changed)
    }
    fn recover(
        &self,
        destinations: &[PathBuf],
        fingerprint: &str,
        index: &mut Index,
        privacy: PrivacyPolicy,
    ) -> Result<(), String> {
        let pending_path = self.directory.join("append.pending");
        let Some(bytes) = read_bounded(&pending_path, MAX_LINE + 4096)? else {
            return Ok(());
        };
        let split = bytes
            .iter()
            .position(|b| *b == b'\n')
            .ok_or("invalid append journal; evidence preserved")?;
        let pending: Pending = serde_json::from_slice(&bytes[..split])
            .map_err(|_| "invalid append journal; evidence preserved")?;
        let line = &bytes[split + 1..];
        if pending.version != 1
            || pending.destinations != fingerprint
            || pending.destination >= destinations.len()
            || !["Auth", "Network", "Sysmon", "Suspicious"].contains(&pending.category.as_str())
            || pending.segment >= self.limits.segments
            || line.len() as u64 > MAX_LINE
            || !line.ends_with(b"\n")
            || key_from_line(line)? != pending.key
        {
            return Err("append journal contract mismatch; evidence preserved".into());
        }
        let value: serde_json::Value =
            serde_json::from_slice(line).map_err(|_| "invalid append journal")?;
        if privacy.sanitize(&value)? != value {
            return Err("append journal violates privacy policy; evidence preserved".into());
        }
        if index.keys.contains(&pending.key) {
            // The durable index is written only after archive fsync, and before pending removal.
            fs::remove_file(pending_path).map_err(|_| IO_ERROR)?;
            return Ok(());
        }
        if index.keys.len() >= self.limits.records {
            return Err("archive dedup capacity reached during recovery".into());
        }
        let path =
            destinations[pending.destination].join(file_name(&pending.category, pending.segment));
        let _guard = lock(&suffixed(&path, ".lock"))?;
        self.own(&path)?;
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|_| IO_ERROR)?;
        let len = file.metadata().map_err(|_| IO_ERROR)?.len();
        if len < pending.offset || len > pending.offset.saturating_add(line.len() as u64) {
            return Err("archive changed during interrupted append; evidence preserved".into());
        }
        file.seek(SeekFrom::Start(pending.offset))
            .map_err(|_| IO_ERROR)?;
        let mut tail = vec![0; (len - pending.offset) as usize];
        file.read_exact(&mut tail).map_err(|_| IO_ERROR)?;
        if tail != line[..tail.len()] {
            return Err("archive tail does not match journal; evidence preserved".into());
        }
        #[cfg(test)]
        if CRASH.get() == 1 {
            file.write_all(&line[tail.len()..tail.len() + (line.len() - tail.len()) / 2])
                .unwrap();
            std::process::exit(91);
        }
        if fault(1) {
            file.write_all(&line[tail.len()..tail.len() + (line.len() - tail.len()) / 2])
                .map_err(|_| IO_ERROR)?;
            return Err("injected partial append failure".into());
        }
        file.write_all(&line[tail.len()..]).map_err(|_| IO_ERROR)?;
        #[cfg(test)]
        super::runtime_metrics::update(|m| m.archive_bytes += (line.len() - tail.len()) as u64);
        #[cfg(test)]
        crash_at(2);
        if fault(2) {
            return Err("injected sync failure".into());
        }
        file.sync_all().map_err(|_| IO_ERROR)?;
        #[cfg(test)]
        crash_at(3);
        if fault(3) {
            return Err("injected acknowledgement failure".into());
        }
        index.keys.insert(pending.key);
        save_index(&self.directory.join("index.json"), index)?;
        #[cfg(test)]
        crash_at(4);
        if fault(4) {
            return Err("injected post-ack interruption".into());
        }
        fs::remove_file(pending_path).map_err(|_| IO_ERROR)?;
        self.record_reverse_index(&value, &pending.category, &path, pending.offset, line.len());
        Ok(())
    }

    fn record_reverse_index(
        &self,
        value: &serde_json::Value,
        category: &str,
        path: &Path,
        offset: u64,
        len: usize,
    ) {
        let id = value
            .get("event_id")
            .or_else(|| value.get("mark_id"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());
        let Some(id) = id else {
            return;
        };
        let proc_id = value
            .get("process_instance_id")
            .or_else(|| value.get("root_process_instance_id"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let safe_id = id.replace(['\t', '\r', '\n'], " ");
        let safe_proc = proc_id.replace(['\t', '\r', '\n'], " ");
        let safe_path = path.to_string_lossy().replace(['\t', '\r', '\n'], " ");
        let idx_path = self.directory.join("reverse.idx");
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(idx_path) {
            let _ = writeln!(
                f,
                "{safe_id}\t{category}\t{safe_path}\t{offset}\t{len}\t{safe_proc}"
            );
        }
    }
    pub fn append(
        &self,
        destinations: &[PathBuf],
        category: &str,
        line: &[u8],
        reserve: u64,
        privacy: PrivacyPolicy,
    ) -> Result<(), String> {
        self.append_cached(destinations, category, line, reserve, privacy, &mut None)
    }

    pub(crate) fn append_cached(
        &self,
        destinations: &[PathBuf],
        category: &str,
        line: &[u8],
        reserve: u64,
        privacy: PrivacyPolicy,
        session: &mut Option<Session>,
    ) -> Result<(), String> {
        let result =
            self.append_with_session(destinations, category, line, reserve, privacy, session);
        if result.is_err() {
            // Never reuse an in-memory receipt after failed durable publication.
            *session = None;
        }
        result
    }

    fn append_with_session(
        &self,
        destinations: &[PathBuf],
        category: &str,
        line: &[u8],
        reserve: u64,
        privacy: PrivacyPolicy,
        session: &mut Option<Session>,
    ) -> Result<(), String> {
        if destinations.is_empty()
            || destinations.len() > 16
            || !self.valid_limits()
            || line.len() as u64 > MAX_LINE
            || line.len() as u64 > self.limits.segment_bytes
        {
            return Err("archive capacity or policy limit".into());
        }
        let key = key_from_line(line)?;
        let value: serde_json::Value =
            serde_json::from_slice(line).map_err(|_| "invalid archive record")?;
        if privacy.sanitize(&value)? != value {
            return Err("archive record violates privacy policy".into());
        }
        fs::create_dir_all(&self.directory).map_err(|_| IO_ERROR)?;
        if session
            .as_ref()
            .is_some_and(|s| s.destinations != destinations)
        {
            return Err("archive destinations changed during batch".into());
        }
        let index_path = self.directory.join("index.json");
        if session.is_none() {
            let scope = lock(&self.directory.join("writer.lock"))?;
            let fingerprint = digest(
                &serde_json::to_vec(destinations).map_err(|_| "invalid archive destinations")?,
            );
            let index = match read_bounded(&index_path, MAX_INDEX_BYTES)? {
                Some(bytes) => serde_json::from_slice::<Index>(&bytes)
                    .map_err(|_| "invalid archive index; evidence preserved")?,
                None => Index {
                    version: 1,
                    ..Default::default()
                },
            };
            if index.version != 1
                || index.keys.len() > self.limits.records
                || index.files.len() > 16 * 3 * 128
                || index.keys.iter().any(|k| uuid::Uuid::parse_str(k).is_err())
            {
                return Err("unsupported archive index or capacity".into());
            }
            *session = Some(Session {
                _scope: scope,
                fingerprint,
                destinations: destinations.to_vec(),
                index,
            });
        }
        let Session {
            index, fingerprint, ..
        } = session.as_mut().unwrap();
        self.recover(destinations, fingerprint, index, privacy)?;
        // Discover every available unregistered segment before receipt lookup or
        // rotation. A full/sparse older segment may contain the replayed identity.
        if self.bootstrap(destinations, index)? {
            save_index(&index_path, index)?;
        }
        if index.keys.contains(&key) {
            OpenOptions::new()
                .write(true)
                .open(index_path)
                .and_then(|f| f.sync_all())
                .map_err(|_| IO_ERROR)?;
            return Ok(());
        }
        if index.keys.len() >= self.limits.records {
            return Err(
                "archive dedup capacity reached; explicit retention action required".into(),
            );
        }
        // An incomplete preparation cannot have written archive bytes: pending is
        // published only after its temporary file has been synced. Preserve it.
        let staging = self.directory.join("append.pending.tmp");
        if staging.exists() {
            read_bounded(&staging, MAX_LINE + 4096)?;
            let slots = (0..8).map(|i| {
                self.directory
                    .join(format!("prepare-incomplete-{i}.partial"))
            });
            let recovery = slots
                .into_iter()
                .find(|p| !p.exists())
                .ok_or("archive recovery artifact capacity reached")?;
            fs::rename(&staging, recovery).map_err(|_| IO_ERROR)?;
        }
        for (destination, directory) in destinations.iter().enumerate() {
            if fs::create_dir_all(directory).is_err() {
                continue;
            }
            if reserve > 0
                && super::CategoryLogStore::available_bytes(directory)
                    .is_none_or(|free| free < reserve.saturating_add(line.len() as u64))
            {
                continue;
            }
            let mut segment = 0;
            for i in 1..self.limits.segments {
                if directory
                    .join(file_name(category, i))
                    .try_exists()
                    .map_err(|_| IO_ERROR)?
                {
                    segment = i;
                }
            }
            let mut path = directory.join(file_name(category, segment));
            let size = match path.metadata() {
                Ok(m) => m.len(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
                Err(_) => continue,
            };
            if size.saturating_add(line.len() as u64) > self.limits.segment_bytes {
                segment += 1;
                if segment >= self.limits.segments {
                    continue;
                }
                path = directory.join(file_name(category, segment));
            }
            let guard = match lock(&suffixed(&path, ".lock")) {
                Ok(g) => g,
                Err(_) => continue,
            };
            match self.own(&path) {
                Ok(()) => {}
                Err(OwnershipError::DestinationWrite) => continue,
                Err(error) => return Err(error.into()),
            }
            let file_identity = digest(path.to_string_lossy().as_bytes());
            if !index.files.contains(&file_identity) {
                if path.try_exists().map_err(|_| IO_ERROR)? {
                    if path.metadata().map_err(|_| IO_ERROR)?.len() > self.limits.segment_bytes {
                        return Err("restored archive exceeds managed capacity".into());
                    }
                    scan(&path, self.limits.records, &mut index.keys)?;
                }
                index.files.insert(file_identity);
                save_index(&index_path, index)?;
                if index.keys.contains(&key) {
                    return Ok(());
                }
            }
            // Probe destination before publishing pending; once pending exists,
            // an uncertain append must be recovered before changing destinations.
            let mut file = match OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&path)
            {
                Ok(f) => f,
                Err(_) => continue,
            };
            let offset = file.metadata().map_err(|_| IO_ERROR)?.len();
            if offset > 0 {
                file.seek(SeekFrom::End(-1)).map_err(|_| IO_ERROR)?;
                let mut last = [0];
                file.read_exact(&mut last).map_err(|_| IO_ERROR)?;
                if last[0] != b'\n' {
                    return Err(
                        "incomplete archive without matching pending journal; evidence preserved"
                            .into(),
                    );
                }
            }
            drop(file);
            let pending = Pending {
                version: 1,
                destinations: fingerprint.clone(),
                destination,
                category: category.into(),
                segment,
                offset,
                key: key.clone(),
            };
            let mut bytes =
                serde_json::to_vec(&pending).map_err(|_| "append journal serialization failed")?;
            bytes.push(b'\n');
            bytes.extend_from_slice(line);
            atomic_write(&self.directory.join("append.pending"), &bytes)?;
            drop(guard);
            return self.recover(destinations, fingerprint, index, privacy);
        }
        Err("all archive destinations unavailable or at capacity; acknowledgement withheld".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn legacy_line(id: &str) -> Vec<u8> {
        let mut line = serde_json::to_vec(
            &serde_json::json!({"normalized":input(id).normalized, "padding":"x".repeat(2000)}),
        )
        .unwrap();
        line.push(b'\n');
        line
    }
    #[test]
    fn targeted_r5_restored_full_sparse_segments() {
        for segments in [vec![0], vec![0, 2, 5]] {
            let root = new_root();
            fs::create_dir(root.join("offline")).unwrap();
            let bytes = legacy_line("A");
            for segment in &segments {
                fs::write(
                    root.join("offline").join(file_name("Sysmon", *segment)),
                    legacy_line(&format!("{}", (b'A' + *segment as u8) as char)),
                )
                .unwrap();
            }
            fs::write(root.join("logs"), b"offline").unwrap();
            archive(&root)
                .with_limits(bytes.len() as u64, 8, 30)
                .append(&input("B"))
                .unwrap();
            fs::remove_file(root.join("logs")).unwrap();
            fs::rename(root.join("offline"), root.join("logs")).unwrap();
            for segment in &segments {
                let id = format!("{}", (b'A' + *segment as u8) as char);
                archive(&root)
                    .with_limits(bytes.len() as u64, 8, 30)
                    .append(&input(&id))
                    .unwrap();
            }
            assert_eq!(count(&root), segments.len() + 1);
            archive(&root)
                .with_limits(bytes.len() as u64, 8, 30)
                .append(&input("A"))
                .unwrap();
            assert_eq!(count(&root), segments.len() + 1);
        }
    }
    #[test]
    fn targeted_r5_scope_write_failure_can_fallback() {
        let root = new_root();
        fs::create_dir_all(root.join("logs/Sysmon.log.scope.tmp")).unwrap();
        archive(&root).append(&input("A")).unwrap();
        assert_eq!(count(&root), 1);
        assert!(root.join("fallback/Sysmon.log").exists());
        for owner in ["corrupt".to_owned(), uuid::Uuid::new_v4().to_string()] {
            fs::write(root.join("logs/Sysmon.log.scope"), owner).unwrap();
            assert!(archive(&root).append(&input("B")).is_err());
            assert_eq!(count(&root), 1);
        }
    }
    #[test]
    #[cfg(windows)]
    fn targeted_r5_read_only_legacy_bootstrap() {
        let root = new_root();
        fs::create_dir(root.join("logs")).unwrap();
        let path = root.join("logs/Sysmon.log");
        fs::write(&path, legacy_line("A")).unwrap();
        let original = fs::metadata(&path).unwrap().permissions();
        let mut readonly = original.clone();
        readonly.set_readonly(true);
        fs::set_permissions(&path, readonly).unwrap();
        let result = (|| {
            archive(&root).append(&input("A"))?;
            archive(&root).append(&input("B"))?;
            archive(&root).append(&input("A"))?;
            Ok::<_, String>(())
        })();
        fs::set_permissions(&path, original).unwrap();
        result.unwrap();
        assert_eq!(count(&root), 2);
        assert!(root.join("fallback/Sysmon.log").exists());
    }
    #[test]
    #[cfg(windows)]
    fn targeted_r5_unreadable_history_and_pending_stay_closed() {
        use std::os::windows::fs::OpenOptionsExt;
        let root = new_root();
        fs::create_dir(root.join("logs")).unwrap();
        let path = root.join("logs/Sysmon.log");
        fs::write(&path, legacy_line("A")).unwrap();
        let exclusive = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        assert!(archive(&root).append(&input("B")).is_err());
        drop(exclusive);
        assert_eq!(count(&root), 1);
        archive(&root).append(&input("A")).unwrap();
        inject_failure(2);
        assert!(archive(&root).append(&input("B")).is_err());
        let original = fs::metadata(&path).unwrap().permissions();
        let mut readonly = original.clone();
        readonly.set_readonly(true);
        fs::set_permissions(&path, readonly).unwrap();
        let result = archive(&root).append(&input("B"));
        fs::set_permissions(&path, original).unwrap();
        assert!(result.is_err());
        assert!(root.join("control/append.pending").exists());
        assert!(!root.join("fallback/Sysmon.log").exists());
        archive(&root).append(&input("B")).unwrap();
        assert_eq!(count(&root), 2);
    }

    #[test]
    fn index_write_failure_does_not_ack_and_reopens_safely() {
        let root = new_root();
        archive(&root).append(&input("A")).unwrap();
        fs::create_dir(root.join("control/index.json.tmp")).unwrap();
        assert!(archive(&root).append(&input("B")).is_err());
        assert!(root.join("control/append.pending").exists());
        fs::remove_dir(root.join("control/index.json.tmp")).unwrap();
        archive(&root).append(&input("B")).unwrap();
        assert_eq!(count(&root), 2);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn mismatching_partial_append_is_preserved_and_rejected() {
        let root = new_root();
        inject_failure(1);
        assert!(archive(&root).append(&input("A")).is_err());
        let path = root.join("logs/Sysmon.log");
        let mut bytes = fs::read(&path).unwrap();
        bytes[0] = b'!';
        fs::write(&path, &bytes).unwrap();
        assert!(archive(&root).append(&input("A")).is_err());
        assert_eq!(fs::read(path).unwrap(), bytes);
        assert!(root.join("control/append.pending").exists());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn incomplete_preparation_is_bounded_and_preserved() {
        let root = new_root();
        archive(&root).append(&input("A")).unwrap();
        let partial = b"{\"safe\":\"[REDACTED]\"";
        fs::write(root.join("control/append.pending.tmp"), partial).unwrap();
        archive(&root).append(&input("B")).unwrap();
        assert_eq!(
            fs::read(root.join("control/prepare-incomplete-0.partial")).unwrap(),
            partial
        );
        assert_eq!(count(&root), 2);
        fs::remove_dir_all(root).unwrap();
    }
    use crate::{
        Model::{Normalized, PersistInput, ProcessFacts},
        Repository::LogArchive,
        Store::FileLogArchive,
    };
    fn new_root() -> PathBuf {
        let p = std::env::temp_dir().join(format!("crystal-r5-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&p).unwrap();
        p
    }
    fn archive(root: &Path) -> FileLogArchive {
        FileLogArchive::new(root.join("logs"), vec![root.join("fallback")], 0)
            .with_control_dir(root.join("control"))
    }
    fn input(id: &str) -> PersistInput {
        PersistInput {
            normalized: Normalized {
                agent_id: "synthetic".into(),
                source: "System".into(),
                source_event_key: id.into(),
                event_id: id.into(),
                ..Default::default()
            },
            ..Default::default()
        }
    }
    #[test]
    fn r10_cached_index_keeps_writer_lock_and_discards_failed_receipts() {
        let root = new_root();
        let mut first = archive(&root);
        first.begin_batch();
        first.append(&input("one")).unwrap();
        assert!(archive(&root).append(&input("two")).is_err());
        inject_failure(3);
        assert!(first.append(&input("two")).is_err());
        first.append(&input("two")).unwrap();
        assert_eq!(count(&root), 2);
        first.finish_batch();
        archive(&root).append(&input("three")).unwrap();
        assert_eq!(count(&root), 3);
        fs::remove_dir_all(root).unwrap();
    }
    fn count(root: &Path) -> usize {
        ["logs", "fallback"]
            .iter()
            .map(|dir| {
                fs::read_dir(root.join(dir))
                    .ok()
                    .into_iter()
                    .flatten()
                    .filter_map(Result::ok)
                    .filter(|e| e.path().extension().is_some_and(|x| x == "log"))
                    .map(|e| {
                        let text = fs::read_to_string(e.path()).unwrap();
                        for line in text.lines() {
                            serde_json::from_str::<serde_json::Value>(line).unwrap();
                        }
                        text.lines().count()
                    })
                    .sum::<usize>()
            })
            .sum()
    }
    #[test]
    fn replay_restart_and_generation_changes() {
        let root = new_root();
        let mut a = archive(&root);
        for id in ["generation-a:A", "generation-a:B", "generation-a:A"] {
            a.append(&input(id)).unwrap();
        }
        drop(a);
        let mut a = archive(&root);
        a.append(&input("generation-a:A")).unwrap();
        a.append(&input("generation-b:A")).unwrap();
        assert_eq!(count(&root), 3);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn fallback_and_primary_restoration_share_receipts() {
        let root = new_root();
        fs::write(root.join("logs"), b"unavailable directory").unwrap();
        archive(&root).append(&input("A")).unwrap();
        fs::remove_file(root.join("logs")).unwrap();
        fs::create_dir(root.join("logs")).unwrap();
        let mut a = archive(&root);
        a.append(&input("A")).unwrap();
        a.append(&input("B")).unwrap();
        assert_eq!(count(&root), 2);
        assert!(root.join("fallback/Sysmon.log").exists());
        assert!(root.join("logs/Sysmon.log").exists());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn interrupted_append_sync_and_ack_recover_without_duplicate_or_secret() {
        for stage in 1..=4 {
            let root = new_root();
            let mut event = input("A");
            event.normalized.process = Some(ProcessFacts {
                command_line: Some("tool --password R5_SYNTHETIC_CANARY --safe keep".into()),
                ..Default::default()
            });
            let mut a = archive(&root).with_privacy_policy(PrivacyPolicy {
                collect_command_line: true,
            });
            inject_failure(stage);
            assert!(a.append(&event).is_err());
            let pending = fs::read(root.join("control/append.pending")).unwrap();
            assert!(!String::from_utf8_lossy(&pending).contains("R5_SYNTHETIC_CANARY"));
            drop(a);
            archive(&root)
                .with_privacy_policy(PrivacyPolicy {
                    collect_command_line: true,
                })
                .append(&event)
                .unwrap();
            assert_eq!(count(&root), 1);
            assert!(!root.join("control/append.pending").exists());
            assert!(
                !fs::read_to_string(root.join("logs/Sysmon.log"))
                    .unwrap()
                    .contains("R5_SYNTHETIC_CANARY")
            );
            fs::remove_dir_all(root).unwrap();
        }
    }
    #[test]
    fn corrupt_history_and_index_are_not_empty_storage() {
        let root = new_root();
        fs::create_dir(root.join("logs")).unwrap();
        let corrupt = b"{\"dedupe_key\":\"incomplete";
        fs::write(root.join("logs/Sysmon.log"), corrupt).unwrap();
        assert!(archive(&root).append(&input("A")).is_err());
        assert_eq!(fs::read(root.join("logs/Sysmon.log")).unwrap(), corrupt);
        fs::remove_dir_all(root).unwrap();
        let root = new_root();
        archive(&root).append(&input("A")).unwrap();
        fs::write(root.join("control/index.json"), b"corrupt").unwrap();
        assert!(archive(&root).append(&input("B")).is_err());
        assert_eq!(count(&root), 1);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn rotation_and_retention_caps_preserve_old_evidence() {
        let root = new_root();
        archive(&root).append(&input("A")).unwrap();
        let original = fs::read(root.join("logs/Sysmon.log")).unwrap();
        let bytes = original.len() as u64 + 1;
        let mut a = FileLogArchive::new(root.join("logs"), vec![], 0)
            .with_control_dir(root.join("control"))
            .with_limits(bytes, 2, 10);
        a.append(&input("B")).unwrap();
        a.append(&input("A")).unwrap();
        assert!(a.append(&input("C")).is_err());
        assert_eq!(count(&root), 2);
        assert_eq!(fs::read(root.join("logs/Sysmon.log")).unwrap(), original);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn resource_and_free_space_limits_fail_without_ack() {
        let root = new_root();
        let mut a = archive(&root).with_limits(4096, 2, 1);
        a.append(&input("A")).unwrap();
        assert!(a.append(&input("B")).is_err());
        assert_eq!(count(&root), 1);
        fs::remove_dir_all(root).unwrap();
        let root = new_root();
        let mut a = FileLogArchive::new(root.join("logs"), vec![], u64::MAX)
            .with_control_dir(root.join("control"));
        assert!(a.append(&input("A")).is_err());
        assert_eq!(count(&root), 0);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn coordinator_lock_and_scope_exclusion() {
        let root = new_root();
        fs::create_dir(root.join("control")).unwrap();
        let guard = lock(&root.join("control/writer.lock")).unwrap();
        assert!(archive(&root).append(&input("A")).is_err());
        drop(guard);
        archive(&root).append(&input("A")).unwrap();
        let mut other = FileLogArchive::new(root.join("logs"), vec![], 0)
            .with_control_dir(root.join("other-control"));
        assert!(other.append(&input("B")).is_err());
        assert_eq!(count(&root), 1);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn legacy_bootstrap_and_interleaved_replay() {
        let root = new_root();
        fs::create_dir(root.join("logs")).unwrap();
        let mut bytes = Vec::new();
        for id in ["A", "B"] {
            let value = serde_json::json!({"normalized":input(id).normalized});
            bytes.extend(serde_json::to_vec(&value).unwrap());
            bytes.push(b'\n');
        }
        fs::write(root.join("logs/Sysmon.log"), &bytes).unwrap();
        archive(&root).append(&input("A")).unwrap();
        assert_eq!(count(&root), 2);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    #[cfg(windows)]
    fn denied_primary_write_uses_fallback_and_can_restore() {
        let root = new_root();
        archive(&root).append(&input("A")).unwrap();
        let path = root.join("logs/Sysmon.log");
        let original = fs::metadata(&path).unwrap().permissions();
        let mut denied = original.clone();
        denied.set_readonly(true);
        fs::set_permissions(&path, denied).unwrap();
        let result = archive(&root).append(&input("B"));
        fs::set_permissions(&path, original).unwrap();
        result.unwrap();
        archive(&root).append(&input("B")).unwrap();
        archive(&root).append(&input("C")).unwrap();
        assert_eq!(count(&root), 3);
        fs::remove_dir_all(root).unwrap();
    }
}

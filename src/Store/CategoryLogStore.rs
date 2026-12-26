#[cfg(test)]
use std::fs::{self, OpenOptions};
use std::{
    fs::File,
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

use serde::Serialize;

use crate::{
    Model::{Assessment, Normalized, PersistInput, SuspiciousMark},
    Repository::LogArchive,
};

pub struct FileLogArchive {
    primary_dir: PathBuf,
    fallback_dirs: Vec<PathBuf>,
    minimum_free_bytes: u64,
    privacy: crate::Privacy::PrivacyPolicy,
    journal: super::ArchiveJournal::ArchiveJournal,
    session: Option<super::ArchiveJournal::Session>,
    batching: bool,
}

#[derive(Serialize)]
struct LogRecord<'a> {
    category: &'static str,
    dedupe_key: String,
    event_time: chrono::DateTime<chrono::Utc>,
    observed_at: chrono::DateTime<chrono::Utc>,
    event_type: &'a str,
    source: &'a str,
    event_id: &'a str,
    process_instance_id: &'a str,
    normalized: &'a Normalized,
    assessment: &'a Assessment,
}

impl FileLogArchive {
    pub(crate) fn begin_batch(&mut self) {
        self.batching = true;
    }
    pub(crate) fn finish_batch(&mut self) {
        self.session = None;
        self.batching = false;
    }
    pub fn new(primary_dir: PathBuf, fallback_dirs: Vec<PathBuf>, minimum_free_bytes: u64) -> Self {
        let absolute = std::path::absolute(&primary_dir).unwrap_or_else(|_| primary_dir.clone());
        let control = if primary_dir.is_file() {
            fallback_dirs
                .first()
                .cloned()
                .unwrap_or_else(|| absolute.parent().unwrap_or(Path::new(".")).to_path_buf())
        } else {
            primary_dir.clone()
        };
        let directory = control.join(format!(
            ".archive-{}",
            uuid::Uuid::new_v5(
                &uuid::Uuid::NAMESPACE_OID,
                absolute.to_string_lossy().as_bytes()
            )
        ));
        Self {
            journal: super::ArchiveJournal::ArchiveJournal {
                directory,
                limits: Default::default(),
            },
            primary_dir,
            fallback_dirs,
            minimum_free_bytes,
            privacy: Default::default(),
            session: None,
            batching: false,
        }
    }

    pub fn with_privacy_policy(mut self, policy: crate::Privacy::PrivacyPolicy) -> Self {
        self.privacy = policy;
        self
    }

    pub fn with_control_dir(mut self, directory: PathBuf) -> Self {
        self.journal.directory = directory;
        self
    }
    pub fn with_limits(mut self, segment_bytes: u64, segments: u32, records: usize) -> Self {
        self.journal.limits = super::ArchiveJournal::Limits {
            segment_bytes,
            segments,
            records,
        };
        self
    }
    pub fn with_configured_limits(mut self) -> Result<Self, String> {
        fn setting(name: &str, default: u64) -> Result<u64, String> {
            match std::env::var(name) {
                Ok(value) => value
                    .parse()
                    .map_err(|_| "invalid archive capacity setting".into()),
                Err(std::env::VarError::NotPresent) => Ok(default),
                Err(_) => Err("invalid archive capacity setting".into()),
            }
        }
        let bytes = setting("PBRA_ARCHIVE_SEGMENT_BYTES", 64 * 1024 * 1024)?;
        let segments = setting("PBRA_ARCHIVE_MAX_SEGMENTS", 32)?;
        let records = setting("PBRA_ARCHIVE_MAX_IDENTITIES", 200_000)?;
        if bytes == 0
            || bytes > 1024 * 1024 * 1024
            || !(1..=128).contains(&segments)
            || !(1..=200_000).contains(&records)
        {
            return Err("archive capacity setting out of bounds".into());
        }
        self.journal.limits = super::ArchiveJournal::Limits {
            segment_bytes: bytes,
            segments: segments as u32,
            records: records as usize,
        };
        Ok(self)
    }
    fn destinations(&self) -> Vec<&Path> {
        let mut paths = Vec::with_capacity(1 + self.fallback_dirs.len());
        paths.push(self.primary_dir.as_path());
        for path in &self.fallback_dirs {
            if !paths.iter().any(|existing| existing == &path.as_path()) {
                paths.push(path.as_path());
            }
        }
        paths
    }
}

impl LogArchive for FileLogArchive {
    fn append(&mut self, input: &PersistInput) -> Result<(), String> {
        let input = self.privacy.sanitize(input)?;
        let category = category_for(&input.normalized);
        let dedupe_key = dedupe_key(
            &input.normalized.agent_id,
            &input.normalized.source,
            &input.normalized.source_event_key,
        );
        let record = LogRecord {
            category,
            dedupe_key: dedupe_key.clone(),
            event_time: input.normalized.event_time,
            observed_at: input.normalized.observed_at,
            event_type: &input.normalized.event_type,
            source: &input.normalized.source,
            event_id: &input.normalized.event_id,
            process_instance_id: &input.process_instance_id,
            normalized: &input.normalized,
            assessment: &input.assessment,
        };
        let mut line = serde_json::to_vec(&record).map_err(|error| error.to_string())?;
        line.push(b'\n');
        let destinations = self
            .destinations()
            .into_iter()
            .map(|p| std::path::absolute(p).map_err(|_| "invalid archive path"))
            .collect::<Result<Vec<_>, _>>()?;
        if !self.batching {
            return self.journal.append(
                &destinations,
                category,
                &line,
                self.minimum_free_bytes,
                self.privacy,
            );
        }
        self.journal.append_cached(
            &destinations,
            category,
            &line,
            self.minimum_free_bytes,
            self.privacy,
            &mut self.session,
        )
    }

    fn append_suspicious(&mut self, mark: &SuspiciousMark) -> Result<(), String> {
        let mark = self.privacy.sanitize(mark)?;
        let mut line = serde_json::to_vec(&mark).map_err(|error| error.to_string())?;
        line.push(b'\n');
        let destinations = self
            .destinations()
            .into_iter()
            .map(|p| std::path::absolute(p).map_err(|_| "invalid archive path"))
            .collect::<Result<Vec<_>, _>>()?;
        if !self.batching {
            return self.journal.append(
                &destinations,
                "Suspicious",
                &line,
                self.minimum_free_bytes,
                self.privacy,
            );
        }
        self.journal.append_cached(
            &destinations,
            "Suspicious",
            &line,
            self.minimum_free_bytes,
            self.privacy,
            &mut self.session,
        )
    }
}

#[derive(Clone, Debug)]
pub struct ReverseIndexHit {
    pub event_id: String,
    pub category: String,
    pub file_path: PathBuf,
    pub offset: u64,
    pub len: usize,
    pub process_instance_id: String,
}

/// Looks up an archived event or suspicious mark in `O(1)` disk seek using
/// `archive-control/reverse.idx`. Returns the parsed JSON line after privacy sanitization.
pub fn lookup_archived_record(
    control_dir: &Path,
    event_id: &str,
    privacy: crate::Privacy::PrivacyPolicy,
) -> Result<Option<(ReverseIndexHit, serde_json::Value)>, String> {
    let idx_path = control_dir.join("reverse.idx");
    let file = match File::open(&idx_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let mut matched: Option<ReverseIndexHit> = None;
    for line in BufReader::new(file).lines() {
        let line = line.map_err(|e| e.to_string())?;
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 5 || parts[0] != event_id {
            continue;
        }
        let Ok(offset) = parts[3].parse::<u64>() else {
            continue;
        };
        let Ok(len) = parts[4].parse::<usize>() else {
            continue;
        };
        if len == 0 || len > 4 * 1024 * 1024 {
            continue;
        }
        matched = Some(ReverseIndexHit {
            event_id: parts[0].to_owned(),
            category: parts[1].to_owned(),
            file_path: PathBuf::from(parts[2]),
            offset,
            len,
            process_instance_id: parts.get(5).copied().unwrap_or("").to_owned(),
        });
    }
    let Some(hit) = matched else {
        return Ok(None);
    };
    let mut seg = File::open(&hit.file_path).map_err(|e| e.to_string())?;
    seg.seek(SeekFrom::Start(hit.offset))
        .map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; hit.len];
    seg.read_exact(&mut buf).map_err(|e| e.to_string())?;
    let value: serde_json::Value =
        serde_json::from_slice(&buf).map_err(|e| format!("corrupt archived JSON line: {e}"))?;
    let safe = privacy.sanitize(&value)?;
    Ok(Some((hit, safe)))
}

/// Reads recent `SuspiciousMark` entries across `Suspicious.log` and rotated segments.
pub fn read_suspicious_marks(
    log_dirs: &[PathBuf],
    privacy: crate::Privacy::PrivacyPolicy,
    min_score: f64,
    limit: usize,
) -> Result<Vec<SuspiciousMark>, String> {
    let mut marks = Vec::new();
    for dir in log_dirs {
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.to_string()),
        };
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name().and_then(|n| n.to_str()).is_some_and(|name| {
                    name == "Suspicious.log"
                        || (name.starts_with("Suspicious.") && name.ends_with(".log"))
                })
            })
            .collect();
        files.sort();
        for path in files {
            let file = File::open(&path).map_err(|e| e.to_string())?;
            for line in BufReader::new(file).lines() {
                let line = line.map_err(|e| e.to_string())?;
                if line.trim().is_empty() {
                    continue;
                }
                let Ok(mark) = serde_json::from_str::<SuspiciousMark>(&line) else {
                    continue;
                };
                if mark.suspicious_behavior_score < min_score {
                    continue;
                }
                let safe = privacy.sanitize(&mark)?;
                marks.push(safe);
            }
        }
    }
    marks.sort_by_key(|mark| std::cmp::Reverse(mark.event_time));
    if limit > 0 && marks.len() > limit {
        marks.truncate(limit);
    }
    Ok(marks)
}

#[cfg(test)]
fn append_line(path: &Path, line: &[u8], key: &str) -> Result<(), String> {
    let value: serde_json::Value = serde_json::from_slice(line).map_err(|_| "invalid record")?;
    if value.get("dedupe_key").and_then(|v| v.as_str()) != Some(key) {
        return Err("identity mismatch".into());
    }
    let directory =
        std::path::absolute(path.parent().ok_or("missing parent")?).map_err(|_| "invalid path")?;
    super::ArchiveJournal::ArchiveJournal {
        directory: directory.join(".test-control"),
        limits: Default::default(),
    }
    .append(&[directory], "Sysmon", line, 0, Default::default())
}

pub(super) fn dedupe_key(agent_id: &str, source: &str, source_event_key: &str) -> String {
    format!(
        "{}:{}{}:{}{}:{}",
        agent_id.len(),
        agent_id,
        source.len(),
        source,
        source_event_key.len(),
        source_event_key
    )
}

fn category_for(event: &Normalized) -> &'static str {
    if event.authentication.is_some() || event.rdp.is_some() {
        return "Auth";
    }
    let event_code = event.windows.as_ref().map(|facts| facts.event_code);
    if event_code
        .is_some_and(|code| matches!(code, 4624 | 4625 | 4648 | 4740 | 4768 | 4769 | 4771 | 4776))
        || event.windows.as_ref().is_some_and(|facts| {
            facts
                .channel
                .to_ascii_lowercase()
                .contains("terminalservices")
        })
    {
        return "Auth";
    }

    if event
        .windows
        .as_ref()
        .is_some_and(|facts| facts.channel.to_ascii_lowercase().contains("sysmon"))
        || event.source.to_ascii_lowercase().contains("sysmon")
    {
        return "Sysmon";
    }

    if event.network.is_some() || event_code.is_some_and(|code| matches!(code, 5156..=5158)) {
        return "Network";
    }
    // Process, System và các nguồn còn lại được gom vào nhóm endpoint Sysmon.
    "Sysmon"
}

#[cfg(windows)]
pub(super) fn available_bytes(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut available = 0u64;
    // Chỉ đọc dung lượng còn trống trên volume chứa thư mục log.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut available,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(available)
}

#[cfg(not(windows))]
fn available_bytes(_path: &Path) -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Repository::LogArchive;

    #[test]
    fn r5_category_routing_is_single_and_backward_compatible() {
        for (source, channel, id, network, expected) in [
            ("Security", "Security", 4624, false, "Auth"),
            (
                "Microsoft-Windows-Sysmon/Operational",
                "Microsoft-Windows-Sysmon/Operational",
                3,
                true,
                "Sysmon",
            ),
            ("Security", "Security", 5156, true, "Network"),
            ("snapshot.process", "", 0, false, "Sysmon"),
            ("snapshot.network", "", 0, true, "Network"),
            ("System", "System", 7045, false, "Sysmon"),
        ] {
            let event = Normalized {
                source: source.into(),
                windows: Some(crate::Model::WindowsFacts {
                    channel: channel.into(),
                    event_code: id,
                    ..Default::default()
                }),
                network: network.then(Default::default),
                ..Default::default()
            };
            assert_eq!(category_for(&event), expected);
        }
    }

    #[test]
    fn r5_interleaved_replay_does_not_duplicate() {
        let directory =
            std::env::temp_dir().join(format!("crystal-r5-replay-{}", uuid::Uuid::new_v4()));
        let mut archive = FileLogArchive::new(directory.clone(), vec![], 0);
        for id in ["A", "B", "A"] {
            let input = PersistInput {
                normalized: Normalized {
                    agent_id: "synthetic".into(),
                    source: "System".into(),
                    source_event_key: id.into(),
                    event_id: id.into(),
                    ..Default::default()
                },
                ..Default::default()
            };
            archive.append(&input).unwrap();
        }
        assert_eq!(
            fs::read_to_string(directory.join("Sysmon.log"))
                .unwrap()
                .lines()
                .count(),
            2
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn archive_lock_prevents_interleaved_writes_and_releases() {
        let directory =
            std::env::temp_dir().join(format!("crystal-archive-lock-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("Sysmon.log");
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(directory.join("Sysmon.log.lock"))
            .unwrap();
        lock.try_lock().unwrap();
        assert!(append_line(&path, b"{\"dedupe_key\":\"one\"}\n", "one").is_err());
        assert!(!path.exists());
        drop(lock);
        append_line(&path, b"{\"dedupe_key\":\"one\"}\n", "one").unwrap();
        append_line(&path, b"{\"dedupe_key\":\"one\"}\n", "one").unwrap();
        assert_eq!(fs::read_to_string(path).unwrap().lines().count(), 1);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn appending_same_event_twice_writes_one_line() {
        let directory =
            std::env::temp_dir().join(format!("crystal-category-log-{}", uuid::Uuid::new_v4()));
        let mut archive = FileLogArchive::new(directory.clone(), vec![], 0);
        let mut event = PersistInput::default();
        event.normalized.agent_id = "agent-test".into();
        event.normalized.source = "Security".into();
        event.normalized.source_event_key = "Security|record-42".into();
        event.normalized.event_id = "event-test-42".into();
        event.normalized.event_type = "winevent".into();
        event.normalized.event_time = chrono::Utc::now();
        event.normalized.observed_at = event.normalized.event_time;

        archive.append(&event).unwrap();
        archive.append(&event).unwrap();

        let contents = fs::read_to_string(directory.join("Sysmon.log")).unwrap();
        assert_eq!(contents.lines().count(), 1);
        fs::remove_dir_all(directory).unwrap();
    }
}

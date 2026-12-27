mod qfe;
mod registry;

pub use qfe::QfeMetrics;

use chrono::{SecondsFormat, Utc};
use serde::Serialize;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::windows::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use uuid::Uuid;
use windows_sys::Win32::{
    Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash},
    Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, MOVEFILE_WRITE_THROUGH, MoveFileExW},
};

const MAGIC: &[u8] = b"CRYSTAL-INVENTORY/1\n";
const MAX_BYTES: usize = 16 * 1024 * 1024;
const RECORD_LIMIT: u32 = 2048;
const COLLECT_BUDGET: Duration = Duration::from_secs(15);

#[derive(Debug, Serialize)]
struct Snapshot {
    schema_version: u8,
    agent_id: String,
    snapshot_id: Uuid,
    started_at: String,
    ended_at: String,
    complete: bool,
    sources: Vec<Source>,
    os: Os,
    software: Vec<Software>,
    updates: Vec<Update>,
    unresolved: Vec<Unresolved>,
}

#[derive(Debug, Default, Serialize)]
struct Os {
    edition: Option<String>,
    display_version: Option<String>,
    major: Option<u32>,
    minor: Option<u32>,
    build: Option<u32>,
    ubr: Option<u32>,
    architecture: Option<&'static str>,
}

#[derive(Debug, Serialize)]
struct Source {
    id: &'static str,
    user_context: Option<String>,
    status: &'static str,
    enumeration: Option<&'static str>,
    errors: std::collections::BTreeMap<&'static str, u32>,
}

impl Source {
    fn new(id: &'static str, user_context: Option<String>) -> Self {
        Self {
            id,
            user_context,
            status: "complete",
            enumeration: id.starts_with("registry_").then_some("complete"),
            errors: Default::default(),
        }
    }

    fn error(&mut self, code: &'static str) {
        *self.errors.entry(code).or_default() += 1;
        self.status = "partial";
    }

    fn failed(&mut self, code: &'static str) {
        self.error(code);
        self.status = "failed";
    }
}

#[derive(Debug, Serialize)]
struct Unresolved {
    source: &'static str,
    user_context: Option<String>,
    locator_id: String,
    slot_id: String,
    reason: &'static str,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
struct Software {
    source: &'static str,
    user_context: Option<String>,
    scope: &'static str,
    registry_view: &'static str,
    locator_id: String,
    slot_id: String,
    package_id: String,
    product_id: Option<String>,
    name: String,
    publisher: Option<String>,
    raw_version: Option<String>,
    normalized_version: Option<String>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
struct Update {
    source: &'static str,
    kb: String,
    classification: &'static str,
}

fn safe_text(value: &str) -> bool {
    static SENSITIVE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r"(?i)[\p{Cc}\p{Cf}]|(?:password|passwd|pwd|token|secret|api[_-]?key|authorization|credential|license(?:[ _-]?key)?|product[ _-]?key)\s*[=:]|\bbearer\s+|[a-z]:\\|[/\\]{2}|[^\s@]+@[^\s@]+\.[^\s@]+|\bS-\d-\d+(?:-\d+){2,}\b|\b(?:[A-Z0-9]{5}-){4}[A-Z0-9]{5}\b",
        )
        .expect("static inventory metadata pattern")
    });
    !value.is_empty()
        && value.len() <= 256
        && !value.trim().is_empty()
        && !SENSITIVE.is_match(value)
}

fn normalized_version(value: &str) -> Option<String> {
    let parts: Vec<_> = value.split('.').collect();
    if !(2..=4).contains(&parts.len()) {
        return None;
    }
    parts
        .into_iter()
        .map(|part| {
            if part.is_empty() || part.len() > 10 || !part.bytes().all(|byte| byte.is_ascii_digit())
            {
                return None;
            }
            part.parse::<u32>().ok().map(|number| number.to_string())
        })
        .collect::<Option<Vec<_>>>()
        .map(|parts| parts.join("."))
}

fn sha256(bytes: &[u8]) -> io::Result<String> {
    let size =
        u32::try_from(bytes.len()).map_err(|_| io::Error::other("inventory input too large"))?;
    let mut digest = [0; 32];
    // SAFETY: built-in SHA-256 handle, valid input and fixed-size output buffers.
    let status = unsafe {
        BCryptHash(
            BCRYPT_SHA256_ALG_HANDLE,
            std::ptr::null(),
            0,
            bytes.as_ptr(),
            size,
            digest.as_mut_ptr(),
            32,
        )
    };
    if status < 0 {
        return Err(io::Error::other("inventory SHA-256 failed"));
    }
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn product_label(value: &str) -> String {
    value
        .split(' ')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn registry_identity(agent: &str, source: &Source, key: &str) -> io::Result<(String, String)> {
    let context = source.user_context.as_deref().unwrap_or_default();
    let locator_id = sha256(
        format!(
            "crystal-registry-locator-v1\0{agent}\0{}\0{context}\0{}",
            source.id,
            key.to_ascii_lowercase()
        )
        .as_bytes(),
    )?;
    let slot_id = sha256(
        format!(
            "crystal-slot-v1\0{agent}\0{}\0{context}\0{locator_id}",
            source.id
        )
        .as_bytes(),
    )?;
    Ok((locator_id, slot_id))
}

fn unresolved(
    agent: &str,
    source: &Source,
    key: &str,
    reason: &'static str,
) -> io::Result<Unresolved> {
    let (locator_id, slot_id) = registry_identity(agent, source, key)?;
    Ok(Unresolved {
        source: source.id,
        user_context: source.user_context.clone(),
        locator_id,
        slot_id,
        reason,
    })
}

fn software(
    agent: &str,
    source: &Source,
    key: &str,
    name: String,
    publisher: Option<String>,
    raw_version: Option<String>,
) -> io::Result<Software> {
    let (locator_id, slot_id) = registry_identity(agent, source, key)?;
    let version = raw_version.as_deref().unwrap_or_default();
    let publisher_text = publisher.as_deref().unwrap_or_default();
    let package_id = sha256(
        format!("crystal-package-v2\0{slot_id}\0{name}\0{publisher_text}\0{version}").as_bytes(),
    )?;
    let product_id = publisher
        .as_deref()
        .map(|publisher| {
            sha256(
                format!(
                    "crystal-product-v1\0{}\0{}",
                    product_label(&name),
                    product_label(publisher)
                )
                .as_bytes(),
            )
        })
        .transpose()?;
    let (scope, registry_view) = match source.id {
        "registry_machine_32" => ("machine", "32"),
        "registry_machine_64" => ("machine", "64"),
        _ => ("current_user", "shared"),
    };
    Ok(Software {
        source: source.id,
        user_context: source.user_context.clone(),
        scope,
        registry_view,
        locator_id,
        slot_id,
        package_id,
        product_id,
        name,
        publisher,
        normalized_version: raw_version.as_deref().and_then(normalized_version),
        raw_version,
    })
}

fn agent_id(path: &Path) -> io::Result<String> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other(
            "inventory requires an existing regular agent-id file",
        ));
    }
    let mut bytes = Vec::new();
    File::open(path)?.take(131).read_to_end(&mut bytes)?;
    let id = std::str::from_utf8(&bytes)
        .map_err(|_| io::Error::other("invalid existing Agent ID"))?
        .trim();
    if bytes.len() > 130
        || id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
    {
        return Err(io::Error::other("invalid existing Agent ID"));
    }
    Ok(id.to_owned())
}

fn output_directory(path: &Path) -> io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    let raw = absolute.as_os_str().to_string_lossy();
    if !raw.as_bytes().get(0..3).is_some_and(|prefix| {
        prefix[0].is_ascii_alphabetic() && prefix[1] == b':' && b"\\/".contains(&prefix[2])
    }) || raw[2..].contains(':')
    {
        return Err(io::Error::other(
            "inventory requires a local output directory",
        ));
    }
    for parent in absolute.ancestors() {
        let metadata = fs::symlink_metadata(parent)?;
        if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::other(
                "inventory output directory cannot use reparse points",
            ));
        }
    }
    let volume: Vec<u16> = absolute
        .ancestors()
        .last()
        .expect("absolute path has a volume root")
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    // SAFETY: the volume root is supplied as a terminated UTF-16 path.
    if unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(volume.as_ptr()) } != 3 {
        return Err(io::Error::other("inventory requires a fixed local drive"));
    }
    fs::canonicalize(absolute)
}

fn publish(pending: &Path, final_path: &Path) -> io::Result<()> {
    let pending: Vec<_> = pending.as_os_str().encode_wide().chain([0]).collect();
    let final_path: Vec<_> = final_path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: both paths are terminated UTF-16, in the same directory. No replace/copy flags.
    if unsafe {
        MoveFileExW(
            pending.as_ptr(),
            final_path.as_ptr(),
            MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn write_snapshot(directory: &Path, snapshot: &Snapshot) -> io::Result<String> {
    let payload = serde_json::to_vec(snapshot)?;
    if payload.len() + MAGIC.len() + 66 > MAX_BYTES {
        return Err(io::Error::other("inventory export size limit exceeded"));
    }
    let digest = sha256(&payload)?;
    let pending = directory.join(format!(".{}.pending", snapshot.snapshot_id));
    let filename = format!("{}.inventory", snapshot.snapshot_id);
    let final_path = directory.join(&filename);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&pending)?;
    file.write_all(MAGIC)?;
    writeln!(file, "{digest}")?;
    file.write_all(&payload)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    drop(file);
    publish(&pending, &final_path)?;
    Ok(filename)
}

fn publish_with_summary(
    directory: &Path,
    snapshot: &Snapshot,
    qfe_failure_stage: Option<&str>,
    mut stdout: impl Write,
) -> io::Result<()> {
    let filename = write_snapshot(directory, snapshot)?;
    writeln!(
        stdout,
        "{}",
        serde_json::json!({
            "file": filename,
            "snapshot_id": snapshot.snapshot_id,
            "complete": snapshot.complete,
            "software": snapshot.software.len(),
            "updates": snapshot.updates.len(),
            "qfe_failure_stage": qfe_failure_stage
        })
    )
}

pub fn scan(directory: &Path) -> Result<(), Box<dyn std::error::Error>> {
    scan_with_qfe_metrics(directory).map(|_| ())
}

/// Run a manual scan and return the isolated QFE worker's resource measurements.
pub fn scan_with_qfe_metrics(directory: &Path) -> Result<QfeMetrics, Box<dyn std::error::Error>> {
    let directory = output_directory(directory)?;
    let agent_id = agent_id(&crate::Config::inventory_data_dir()?.join("agent-id"))?;
    let started = Utc::now();
    let deadline = Instant::now() + COLLECT_BUDGET;
    let (qfe_source, qfe_updates, qfe_metrics) = qfe::collect(deadline);
    let (os, mut sources, software, mut updates, unresolved) =
        registry::collect(&agent_id, deadline)?;
    sources.push(qfe_source);
    updates.extend(qfe_updates);
    let ended = Utc::now();
    if ended < started {
        return Err("inventory clock moved backwards during collection".into());
    }
    let complete = sources
        .iter()
        .all(|s| matches!(s.status, "complete" | "not_applicable" | "unsupported"));
    let snapshot = Snapshot {
        schema_version: 3,
        agent_id,
        snapshot_id: Uuid::new_v4(),
        started_at: started.to_rfc3339_opts(SecondsFormat::Nanos, true),
        ended_at: ended.to_rfc3339_opts(SecondsFormat::Nanos, true),
        complete,
        sources,
        os,
        software,
        updates,
        unresolved,
    };
    publish_with_summary(
        &directory,
        &snapshot,
        qfe_metrics.failure_stage.as_deref(),
        io::stdout().lock(),
    )?;
    Ok(qfe_metrics)
}

/// Entry point for the isolated native inventory worker. It emits KB evidence only.
pub fn qfe_worker() -> io::Result<()> {
    qfe::worker()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_metadata_and_raw_version_policy() {
        assert_eq!(normalized_version("01.002.0"), Some("1.2.0".into()));
        for version in ["2026 R2", "1.2.3-preview", "1. 2", "4294967296.0", " 1.0 "] {
            assert!(safe_text(version));
            assert_eq!(normalized_version(version), None);
        }
        for invalid in [
            "",
            "pwd=fixture",
            "C:\\fake\\name",
            "TEST\u{202e}",
            "Work x@y.test",
        ] {
            assert!(!safe_text(invalid));
        }
        assert!(!safe_text(&"é".repeat(129)));
    }

    #[test]
    fn inventory_slot_separates_registry_views_accounts_agents_and_versions() {
        let make = |agent, source: &Source, key, publisher: &str, version: &str| {
            software(
                agent,
                source,
                key,
                "Same Name".into(),
                Some(publisher.into()),
                Some(version.into()),
            )
            .unwrap()
        };
        let x64 = Source::new("registry_machine_64", None);
        let x86 = Source::new("registry_machine_32", None);
        let user = Source::new("registry_user", Some("a".repeat(64)));
        let other = Source::new("registry_user", Some("b".repeat(64)));
        let first = make("agent-a", &x64, "Key", "Vendor A", "1.0");
        let changed = make("agent-a", &x64, "KEY", "Vendor A", "2.0");
        assert_eq!(first.slot_id, changed.slot_id);
        assert_ne!(first.package_id, changed.package_id);
        for record in [
            make("agent-a", &x86, "Key", "Vendor A", "1.0"),
            make("agent-a", &x64, "KeyBeta", "Vendor B", "1.0"),
            make("agent-b", &x64, "Key", "Vendor A", "1.0"),
        ] {
            assert_ne!(first.slot_id, record.slot_id);
        }
        assert_ne!(
            make("agent-a", &user, "Key", "Vendor A", "1.0").slot_id,
            make("agent-a", &other, "Key", "Vendor A", "1.0").slot_id
        );
    }

    #[test]
    fn inventory_unresolved_slot_matches_prior_identity_without_exporting_metadata() {
        let source = Source::new("registry_machine_64", None);
        let previous = software(
            "fixture",
            &source,
            "Private Key",
            "Old Name".into(),
            None,
            None,
        )
        .unwrap();
        let unidentified =
            unresolved("fixture", &source, "PRIVATE KEY", "missing_display_name").unwrap();
        assert_eq!(unidentified.slot_id, previous.slot_id);
        let value = serde_json::to_value(unidentified).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 5);
        assert!(!value.to_string().contains("PRIVATE KEY"));
        assert!(value.get("product_id").is_none());
    }

    #[test]
    fn inventory_commit_never_replaces_a_published_snapshot() {
        let directory = std::env::temp_dir().join(format!("inventory-{}", Uuid::new_v4()));
        fs::create_dir(&directory).unwrap();
        let pending = directory.join(".scan.pending");
        let finished = directory.join("scan.inventory");
        fs::write(&pending, b"incomplete").unwrap();
        assert!(!finished.exists());
        fs::write(&finished, b"previous committed export").unwrap();
        assert!(publish(&pending, &finished).is_err());
        assert_eq!(fs::read(&finished).unwrap(), b"previous committed export");
        assert_eq!(fs::read(&pending).unwrap(), b"incomplete");
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn inventory_export_round_trips_exact_payload_and_reports_scope() {
        let directory = std::env::temp_dir().join(format!("inventory-{}", Uuid::new_v4()));
        fs::create_dir(&directory).unwrap();
        assert!(agent_id(&directory.join("agent-id")).is_err());
        fs::write(directory.join("agent-id"), "fixture-agent\r\n").unwrap();
        let id = agent_id(&directory.join("agent-id")).unwrap();
        let mut source = Source::new("registry_machine_32", None);
        source.error("access_denied");
        let row = software(
            &id,
            &source,
            "private locator",
            "Fixture Utility".into(),
            None,
            Some("2026 R2".into()),
        )
        .unwrap();
        let snapshot = Snapshot {
            schema_version: 3,
            agent_id: id,
            snapshot_id: Uuid::new_v4(),
            started_at: "2026-01-01T00:00:00.000000000Z".into(),
            ended_at: "2026-01-01T00:00:01.000000000Z".into(),
            complete: false,
            sources: vec![source],
            os: Os::default(),
            software: vec![row],
            updates: vec![],
            unresolved: vec![],
        };
        let filename = write_snapshot(&directory, &snapshot).unwrap();
        let bytes = fs::read(directory.join(filename)).unwrap();
        assert_eq!(&bytes[..MAGIC.len()], MAGIC);
        let hash_end = MAGIC.len() + 64;
        let payload = &bytes[hash_end + 1..bytes.len() - 1];
        assert_eq!(
            &bytes[MAGIC.len()..hash_end],
            sha256(payload).unwrap().as_bytes()
        );
        assert!(!String::from_utf8_lossy(payload).contains("private locator"));
        let value: serde_json::Value = serde_json::from_slice(payload).unwrap();
        assert_eq!(value["agent_id"], "fixture-agent");
        assert_eq!(value["sources"][0]["status"], "partial");
        assert_eq!(value["software"][0]["raw_version"], "2026 R2");
        assert!(value["software"][0]["normalized_version"].is_null());
        assert!(value["software"][0]["product_id"].is_null());
        assert_eq!(value["software"][0]["registry_view"], "32");
        assert!(
            !directory
                .join(format!(".{}.pending", snapshot.snapshot_id))
                .exists()
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn inventory_windows_cli_summary_names_the_published_file() {
        let temp = std::env::temp_dir().join(format!("inventory-cli-{}", Uuid::new_v4()));
        fs::create_dir(&temp).unwrap();
        let mut appx = Source::new("appx_msix", None);
        appx.status = "unsupported";
        let mut qfe = Source::new("windows_qfe", None);
        qfe.failed("qfe_timeout");
        let snapshot = Snapshot {
            schema_version: 3,
            agent_id: "synthetic-cli-fixture".into(),
            snapshot_id: Uuid::new_v4(),
            started_at: "2026-01-01T00:00:00.000000000Z".into(),
            ended_at: "2026-01-01T00:00:01.000000000Z".into(),
            complete: false,
            sources: vec![
                Source::new("windows_os", None),
                Source::new("registry_machine_32", None),
                Source::new("registry_machine_64", None),
                Source::new("registry_user", Some("a".repeat(64))),
                appx,
                qfe,
            ],
            os: Os {
                edition: Some("Synthetic".into()),
                display_version: Some("22H2".into()),
                major: Some(10),
                minor: Some(0),
                build: Some(20348),
                ubr: Some(0),
                architecture: Some("x64"),
            },
            software: vec![],
            updates: vec![Update {
                source: "registry_machine_64",
                kb: "KB9000000".into(),
                classification: "security",
            }],
            unresolved: vec![],
        };
        let mut stdout = Vec::new();
        publish_with_summary(
            &temp,
            &snapshot,
            Some("wmi_enumeration_timeout"),
            &mut stdout,
        )
        .unwrap();
        let filename = format!("{}.inventory", snapshot.snapshot_id);
        let summary: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(summary["file"].as_str(), Some(filename.as_str()));
        assert_eq!(summary["snapshot_id"], snapshot.snapshot_id.to_string());
        assert_eq!(summary["complete"], false);
        assert_eq!(summary["software"], 0);
        assert_eq!(summary["updates"], 1);
        assert_eq!(summary["qfe_failure_stage"], "wmi_enumeration_timeout");
        assert_eq!(stdout.iter().filter(|byte| **byte == b'\n').count(), 1);
        let path = temp.join(&filename);
        assert!(path.is_file());
        // An optional synthetic fixture handoff exercises the PowerShell and packaged Engine readers.
        if let Some(output) = std::env::var_os("PHASE2_SYNTHETIC_CLI_OUTPUT") {
            let output = PathBuf::from(output);
            fs::create_dir(&output).unwrap();
            fs::copy(path, output.join(&filename)).unwrap();
            fs::write(output.join("inventory.stdout"), stdout).unwrap();
        }
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn inventory_product_identity_separates_metadata_and_version() {
        let source = Source::new("registry_machine_32", None);
        let make = |name: &str, publisher: Option<&str>, version: &str| {
            software(
                "agent",
                &source,
                "demo",
                name.into(),
                publisher.map(str::to_owned),
                Some(version.into()),
            )
            .unwrap()
        };
        let first = make("Demo Editor", Some("Acme"), "1.0");
        let correction = make("  DEMO   Editor ", Some("ACME"), "1.0");
        let upgrade = make("Demo Editor", Some("Acme"), "2.0");
        let replacement = make("Other Editor", Some("Acme"), "1.0");
        assert_eq!(first.slot_id, replacement.slot_id);
        assert_ne!(first.package_id, replacement.package_id);
        assert_ne!(first.product_id, replacement.product_id);
        assert_ne!(first.package_id, correction.package_id);
        assert_eq!(first.product_id, correction.product_id);
        assert_ne!(first.package_id, upgrade.package_id);
        assert_eq!(first.product_id, upgrade.product_id);
        assert_eq!(make("Demo Editor", None, "1.0").product_id, None);
    }
}

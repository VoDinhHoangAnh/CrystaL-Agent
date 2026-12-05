use super::*;
use crate::{
    Model::*,
    Repository::{LogArchive, RepositoryReader},
    Store::FileLogArchive,
};

#[test]
fn r9_private_document_privacy_invariant_and_capacity() {
    let root = std::env::temp_dir().join(format!("crystal-r9-invariant-{}", Uuid::new_v4()));
    let path = root.join("state.json");
    let mut store = JsonStore::open(&path).unwrap();
    fn invariant(store: &JsonStore) {
        let actual = serde_json::to_value(&store.doc).unwrap();
        let safe = store.privacy.sanitize(&store.doc).unwrap();
        assert_eq!(actual, serde_json::to_value(safe).unwrap());
        assert_eq!(
            actual,
            serde_json::from_slice::<serde_json::Value>(&fs::read(&store.path).unwrap()).unwrap()
        );
    }
    store
        .ensure_agent("agent", "host --token R9_INVARIANT_CANARY")
        .unwrap();
    invariant(&store);
    let (mut raw, mut input) = fixture(1);
    raw.payload = Some(
        serde_json::json!({"source_generation":"generation --token R9_INVARIANT_CANARY", "source_fingerprint":"fingerprint", "secret":"R9_INVARIANT_CANARY"}),
    );
    input.track_process = true;
    input.process_instance_id = "process --token R9_INVARIANT_CANARY".into();
    input.track_ip = true;
    input.ip_key = "ip --token R9_INVARIANT_CANARY".into();
    input.assessment.findings.push(Finding {
        reason: "--password R9_INVARIANT_CANARY".into(),
        ..Default::default()
    });
    store
        .commit_event(raw, input, Some(("Security".into(), 1)), true)
        .unwrap();
    invariant(&store);
    store
        .save_health(CollectorHealth {
            collector_id: "Security".into(),
            reason: "--token R9_INVARIANT_CANARY".into(),
            ..Default::default()
        })
        .unwrap();
    invariant(&store);
    store.save_checkpoint("other", 2).unwrap();
    invariant(&store);
    let entity = store.doc.tracked_entities[0].entity_id.clone();
    store
        .close_case_inner(&entity, "--token R9_INVARIANT_CANARY")
        .unwrap();
    invariant(&store);
    store.retain(0, 0, 0).unwrap();
    invariant(&store);
    assert!(
        serialize_state(&store.doc, 10)
            .unwrap_err()
            .contains("capacity")
    );
    let bytes = serialize_state(&store.doc, MAX_STATE_BYTES).unwrap();
    assert!(!bytes.contains(&b'\n'));
    assert!(!String::from_utf8_lossy(&bytes).contains("R9_INVARIANT_CANARY"));
    drop(store);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn r9_capacity_failure_keeps_durable_checkpoint_and_poisons_writer() {
    let root = std::env::temp_dir().join(format!("crystal-r9-capacity-{}", Uuid::new_v4()));
    let path = root.join("state.json");
    let mut store = JsonStore::open(&path).unwrap();
    store.save_checkpoint("Security", 1).unwrap();
    let before = fs::read(&path).unwrap();
    STATE_LIMIT.set(1);
    let result = store.save_checkpoint("Security", 2);
    STATE_LIMIT.set(MAX_STATE_BYTES);
    assert!(result.unwrap_err().contains("capacity"));
    assert!(store.save_checkpoint("Security", 3).is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    assert!(!temporary_path(&path).exists());
    drop(store);
    assert_eq!(JsonStore::open(&path).unwrap().checkpoint("Security"), 1);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn f03_compact_recovery_capacity_boundary_preserves_evidence_and_reopens() {
    let root = std::env::temp_dir().join(format!("crystal-f03-{}", Uuid::new_v4()));
    let path = root.join("state.json");
    let mut store = JsonStore::open(&path).unwrap();
    store.save_checkpoint("Security", 1).unwrap();
    drop(store);
    let original = fs::read(&path).unwrap();
    let mut newer: Document = serde_json::from_slice(&original).unwrap();
    newer.updated_at = Some(Utc::now() + chrono::Duration::seconds(1));
    newer.checkpoints.get_mut("Security").unwrap().record_id = 2;
    for i in 1..17 {
        newer
            .analyzed_events
            .push(AnalyzedRecord { data: fixture(i).1 });
    }
    let newer = crate::Privacy::PrivacyPolicy::default()
        .sanitize(&newer)
        .unwrap();
    let compact = serialize_state(&newer, MAX_STATE_BYTES).unwrap();
    assert!(serde_json::to_vec_pretty(&newer).unwrap().len() > compact.len());
    let temporary = temporary_path(&path);
    fs::write(&temporary, &compact).unwrap();
    let mut recovery_name = path.as_os_str().to_os_string();
    recovery_name.push(".privacy.tmp");
    STATE_LIMIT.set(compact.len() - 1);
    let rejected = JsonStore::open(&path);
    STATE_LIMIT.set(MAX_STATE_BYTES);
    assert!(rejected.err().unwrap().contains("capacity"));
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(fs::read(&temporary).unwrap(), compact);
    assert!(!PathBuf::from(recovery_name).exists());
    // Exact inclusive limit: recovery must use compact serialization, not pretty output.
    STATE_LIMIT.set(compact.len());
    let recovered = JsonStore::open(&path);
    STATE_LIMIT.set(MAX_STATE_BYTES);
    let recovered = recovered.unwrap();
    assert_eq!(recovered.checkpoint("Security"), 2);
    drop(recovered);
    let bytes = fs::read(&path).unwrap();
    assert_eq!(bytes.len(), compact.len());
    assert!(!bytes.contains(&b'\n'));
    assert!(!String::from_utf8_lossy(&bytes).contains("R9_CRASH_CANARY"));
    assert!(!temporary.exists());
    let reader = JsonSnapshot::open(&path).unwrap();
    assert_eq!(reader.inner.checkpoint("Security"), 2);
    drop(reader);
    let writer = JsonStore::open(&path).unwrap();
    assert_eq!(writer.checkpoint("Security"), 2);
    drop(writer);
    fs::remove_dir_all(root).unwrap();
}

pub(super) fn fixture(i: i64) -> (RawEnvelope, PersistInput) {
    let key = format!("Security|{i}");
    let time = DateTime::from_timestamp(1_800_000_000 + i, 0).unwrap();
    let raw = RawEnvelope {
        event_id: key.clone(),
        agent_id: "r9".into(),
        source: "Security".into(),
        source_event_key: key.clone(),
        payload: Some(serde_json::json!({"token":"R9_CRASH_CANARY"})),
        ..Default::default()
    };
    let input = PersistInput {
        normalized: Normalized {
            event_id: key.clone(),
            agent_id: "r9".into(),
            source: "Security".into(),
            source_event_key: key.clone(),
            event_type: "authentication".into(),
            authentication: Some(AuthenticationFacts {
                source_event_key: key.clone(),
                source_event_id: key,
                event_code: 4625,
                timestamp: time,
                reporting_host: Some("host".into()),
                source_ip: Some("192.0.2.1".into()),
                target_account: Some("user".into()),
                subject_account: Some("token=R9_CRASH_CANARY".into()),
                target_domain: Some("LAB".into()),
                logon_type: Some(3),
                outcome: AuthenticationOutcome::Failure,
                ..Default::default()
            }),
            ..Default::default()
        },
        ..Default::default()
    };
    (raw, input)
}

// Child uses process::exit without running Rust destructors. Hooks exist only in test builds.
#[test]
fn r9_crash_child() {
    let Ok(root) = std::env::var("R9_CRASH_ROOT") else {
        return;
    };
    let root = PathBuf::from(root);
    let stage: u8 = std::env::var("R9_CRASH_STAGE").unwrap().parse().unwrap();
    let mut store = JsonStore::open(root.join("state.json")).unwrap();
    let mut archive = FileLogArchive::new(root.join("logs"), vec![], 0);
    let (raw, input) = fixture(5);
    if stage == 0 {
        std::process::exit(91);
    }
    if stage >= 10 {
        super::super::ArchiveJournal::inject_crash(stage - 10);
    }
    archive.append(&input).unwrap();
    if stage == 1 {
        std::process::exit(91);
    }
    if (2..=4).contains(&stage) {
        CRASH_STAGE.set(stage);
    }
    store
        .commit_event(raw, input, Some(("Security".into(), 5)), true)
        .unwrap();
    if stage == 5 {
        std::process::exit(91);
    }
    // stage 6 exercises orderly release with no buffered detection state.
}

#[test]
fn r9_abrupt_recovery_archive_state_and_findings() {
    for stage in [0u8, 1, 2, 3, 4, 5, 6, 11, 12, 13, 14] {
        let root = std::env::temp_dir().join(format!("crystal-r9-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("state.json");
        let mut store = JsonStore::open(&path).unwrap();
        let mut archive = FileLogArchive::new(root.join("logs"), vec![], 0);
        for i in 1..5 {
            let (raw, input) = fixture(i);
            archive.append(&input).unwrap();
            store
                .commit_event(raw, input, Some(("Security".into(), i)), true)
                .unwrap();
        }
        drop(store);
        drop(archive);
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "Store::JsonFileStore::r9_recovery::r9_crash_child",
                "--nocapture",
            ])
            .env("R9_CRASH_ROOT", &root)
            .env("R9_CRASH_STAGE", stage.to_string())
            .output()
            .unwrap();
        assert_eq!(
            result.status.code(),
            Some(if stage == 6 { 0 } else { 91 }),
            "stage {stage}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let mut store = JsonStore::open(&path).unwrap();
        let expected = if (3..=6).contains(&stage) { 5 } else { 4 };
        assert_eq!(store.checkpoint("Security"), expected, "stage {stage}");
        let mut archive = FileLogArchive::new(root.join("logs"), vec![], 0);
        for _ in 0..2 {
            let (raw, input) = fixture(5);
            archive.append(&input).unwrap();
            store
                .commit_event(raw, input, Some(("Security".into(), 5)), true)
                .unwrap();
        }
        assert_eq!(store.stats().analyzed_count, 5);
        assert_eq!(store.stats().raw_count, 5);
        drop(store);
        drop(archive);
        let snapshot = JsonSnapshot::open(&path).unwrap();
        let analysis = snapshot
            .authentication_findings(&Default::default())
            .unwrap();
        assert_eq!(analysis.findings.len(), 1);
        assert_eq!(analysis.findings[0].failure_count, 5);
        assert_eq!(
            fs::read_to_string(root.join("logs/Auth.log"))
                .unwrap()
                .lines()
                .count(),
            5
        );
        fn safe(root: &Path) {
            for e in fs::read_dir(root).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    safe(&p)
                } else {
                    assert!(
                        !String::from_utf8_lossy(&fs::read(p).unwrap()).contains("R9_CRASH_CANARY")
                    );
                }
            }
        }
        safe(&root);
        assert!(
            !serde_json::to_string(&analysis)
                .unwrap()
                .contains("R9_CRASH_CANARY")
        );
        drop(snapshot);
        fs::remove_dir_all(root).unwrap();
    }
}

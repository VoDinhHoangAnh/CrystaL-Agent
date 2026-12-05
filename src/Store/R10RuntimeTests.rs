use super::{r9_recovery::fixture, *};
use crate::{Repository::LogArchive, Store::FileLogArchive};

#[test]
fn r10_batch_count_bytes_latency_and_read_only_visibility() {
    let root = std::env::temp_dir().join(format!("crystal-r10-bounds-{}", Uuid::new_v4()));
    let path = root.join("state.json");
    let mut store = JsonStore::open(&path).unwrap();
    let before = fs::read(&path).unwrap();
    store.begin_event_batch().unwrap();
    for i in 1..=BATCH_COUNT as i64 {
        let (raw, input) = fixture(i);
        store
            .commit_event(raw, input, Some(("Security".into(), i)), true)
            .unwrap();
    }
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(JsonSnapshot::open(&path).unwrap().stats().raw_count, 0);
    let (raw, input) = fixture(65);
    store
        .commit_event(raw, input, Some(("Security".into(), 65)), true)
        .unwrap();
    assert_eq!(JsonSnapshot::open(&path).unwrap().stats().raw_count, 64);
    store.batch.as_mut().unwrap().started = std::time::Instant::now() - BATCH_LATENCY;
    let (raw, input) = fixture(66);
    store
        .commit_event(raw, input, Some(("Security".into(), 66)), true)
        .unwrap();
    assert_eq!(JsonSnapshot::open(&path).unwrap().stats().raw_count, 65);
    store.finish_event_batch().unwrap();
    store.begin_event_batch().unwrap();
    for i in 67..=68 {
        let (mut raw, input) = fixture(i);
        raw.payload = Some(serde_json::json!({"padding":"x".repeat(BATCH_BYTES / 2)}));
        // Isolate the byte boundary from elapsed time without sleeping. Two
        // actual serialized candidates exceed the byte budget, below count cap.
        store.batch.as_mut().unwrap().started =
            std::time::Instant::now() + std::time::Duration::from_secs(60);
        store
            .commit_event(raw, input, Some(("Security".into(), i)), true)
            .unwrap();
        assert_eq!(
            JsonSnapshot::open(&path).unwrap().stats().raw_count as i64,
            i - 1
        );
    }
    store.finish_event_batch().unwrap();
    assert_eq!(JsonSnapshot::open(&path).unwrap().stats().raw_count, 68);
    let metrics = super::super::runtime_metrics::take();
    assert!(metrics.max_batch_count <= BATCH_COUNT);
    assert!(metrics.max_batch_bytes <= BATCH_BYTES);
    drop(store);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn r10_batch_crash_child() {
    let Ok(root) = std::env::var("R10_BATCH_ROOT") else {
        return;
    };
    let root = PathBuf::from(root);
    let stage: u8 = std::env::var("R10_BATCH_STAGE").unwrap().parse().unwrap();
    let mut store = JsonStore::open(root.join("state.json")).unwrap();
    let mut archive = FileLogArchive::new(root.join("logs"), vec![], 0);
    store.begin_event_batch().unwrap();
    archive.begin_batch();
    for i in 5..=9 {
        let (raw, input) = fixture(i);
        if i == 7 && stage >= 11 {
            super::super::ArchiveJournal::inject_crash(stage - 10);
        }
        archive.append(&input).unwrap();
        if i == 7 && stage == 1 {
            std::process::exit(91);
        }
        store
            .commit_event(raw, input, Some(("Security".into(), i)), true)
            .unwrap();
    }
    if stage == 0 {
        std::process::exit(91);
    }
    if (2..=4).contains(&stage) {
        CRASH_STAGE.set(stage);
    }
    store.finish_event_batch().unwrap();
    std::process::exit(91);
}

#[test]
fn r10_batch_abrupt_recovery_checkpoints_findings_and_temporary_state() {
    for stage in [0, 1, 2, 3, 4, 5, 11, 12, 13, 14] {
        let root = std::env::temp_dir().join(format!("crystal-r10-crash-{}", Uuid::new_v4()));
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
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "Store::JsonFileStore::r10_runtime::r10_batch_crash_child",
                "--nocapture",
            ])
            .env("R10_BATCH_ROOT", &root)
            .env("R10_BATCH_STAGE", stage.to_string())
            .output()
            .unwrap();
        assert_eq!(
            child.status.code(),
            Some(91),
            "{}",
            String::from_utf8_lossy(&child.stderr)
        );
        assert_safe(&root);
        let mut store = JsonStore::open(&path).unwrap();
        let expected = if (3..=5).contains(&stage) { 9 } else { 4 };
        assert_eq!(store.checkpoint("Security"), expected, "stage {stage}");
        assert_eq!(store.stats().raw_count as i64, expected);
        let mut archive = FileLogArchive::new(root.join("logs"), vec![], 0);
        for _ in 0..2 {
            store.begin_event_batch().unwrap();
            archive.begin_batch();
            for i in 5..=9 {
                let (raw, input) = fixture(i);
                archive.append(&input).unwrap();
                store
                    .commit_event(raw, input, Some(("Security".into(), i)), true)
                    .unwrap();
            }
            archive.finish_batch();
            store.finish_event_batch().unwrap();
        }
        assert_eq!(store.checkpoint("Security"), 9);
        assert_eq!(store.stats().raw_count, 9);
        assert_eq!(store.stats().analyzed_count, 9);
        drop(store);
        let snapshot = JsonSnapshot::open(&path).unwrap();
        let analysis = snapshot
            .authentication_findings(&Default::default())
            .unwrap();
        assert_eq!(analysis.findings.len(), 1);
        let expected_events: Vec<_> = (1..=9).map(|i| store_policy_input(i).normalized).collect();
        let expected =
            crate::Service::BruteForce::analyze(expected_events.iter(), &Default::default())
                .unwrap();
        assert_eq!(
            serde_json::to_value(&analysis).unwrap(),
            serde_json::to_value(&expected).unwrap()
        );
        let serialized = serde_json::to_vec(&analysis).unwrap();
        assert!(!String::from_utf8_lossy(&serialized).contains("R9_CRASH_CANARY"));
        assert_eq!(
            serialized,
            serde_json::to_vec(
                &snapshot
                    .authentication_findings(&Default::default())
                    .unwrap()
            )
            .unwrap()
        );
        assert_eq!(
            fs::read_to_string(root.join("logs/Auth.log"))
                .unwrap()
                .lines()
                .count(),
            9
        );
        let mut identities = std::collections::HashSet::new();
        for line in fs::read_to_string(root.join("logs/Auth.log"))
            .unwrap()
            .lines()
        {
            let row: serde_json::Value = serde_json::from_str(line).unwrap();
            assert!(
                identities.insert(
                    row["normalized"]["source_event_key"]
                        .as_str()
                        .unwrap()
                        .to_owned()
                )
            );
        }
        assert_eq!(
            identities,
            (1..=9).map(|i| format!("Security|{i}")).collect()
        );
        assert!(!temporary_path(&path).exists());
        assert_safe(&root);
        drop(snapshot);
        drop(archive);
        fs::remove_dir_all(root).unwrap();
    }
}

fn store_policy_input(i: i64) -> PersistInput {
    crate::Privacy::PrivacyPolicy::default()
        .sanitize(&fixture(i).1)
        .unwrap()
}

fn assert_safe(root: &Path) {
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            assert_safe(&path);
        } else {
            assert!(!String::from_utf8_lossy(&fs::read(path).unwrap()).contains("R9_CRASH_CANARY"));
        }
    }
}

#[test]
fn r10_batch_persistence_failure_is_fatal_and_does_not_publish_health_or_checkpoint() {
    let root = std::env::temp_dir().join(format!("crystal-r10-fatal-{}", Uuid::new_v4()));
    let path = root.join("state.json");
    let mut store = JsonStore::open(&path).unwrap();
    let before = fs::read(&path).unwrap();
    store.begin_event_batch().unwrap();
    let (raw, input) = fixture(1);
    store
        .commit_event(raw, input, Some(("Security".into(), 1)), true)
        .unwrap();
    store
        .save_health(CollectorHealth {
            collector_id: "Security".into(),
            committed_events: 1,
            checkpoint_position: 1,
            ..Default::default()
        })
        .unwrap();
    STATE_LIMIT.set(1);
    let result = store.finish_event_batch();
    STATE_LIMIT.set(MAX_STATE_BYTES);
    assert!(result.is_err());
    assert!(store.writable().is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    drop(store);
    let reopened = JsonStore::open(&path).unwrap();
    assert_eq!(reopened.checkpoint("Security"), 0);
    assert_eq!(reopened.health("Security").committed_events, 0);
    drop(reopened);
    fs::remove_dir_all(root).unwrap();
}

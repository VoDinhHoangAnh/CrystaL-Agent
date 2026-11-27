use std::{fs, path::Path, process::Command};

fn command(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_crystal-agent"))
        .args(args)
        .env("PBRA_DATA_DIR", dir)
        .env("PBRA_COLLECT_CMDLINE", "false")
        .env(
            "PBRA_EVENTS_FILE",
            Path::new(env!("CARGO_MANIFEST_DIR")).join("events.yaml"),
        )
        .output()
        .unwrap()
}

#[test]
fn r2_cli_trace_and_status_sanitize_legacy_content_without_writing() {
    use crystal_agent::{
        Model::{Normalized, PersistInput, ProcessFacts, RawEnvelope},
        Store::JsonStore,
    };
    use serde_json::json;
    let dir = std::env::temp_dir().join(format!("crystal-cli-r2-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("pbra.json");
    let mut writer = JsonStore::open(&path).unwrap();
    let raw = RawEnvelope {
        event_id: "test".into(),
        source_event_key: "System|42".into(),
        ..Default::default()
    };
    let input = PersistInput {
        normalized: Normalized {
            event_id: "test".into(),
            source_event_key: "System|42".into(),
            process: Some(ProcessFacts {
                pid: 42,
                ..Default::default()
            }),
            ..Default::default()
        },
        process_instance_id: "instance".into(),
        ..Default::default()
    };
    writer.commit_event(raw, input, None, false).unwrap();
    drop(writer);
    let mut doc: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    doc["analyzed_events"][0]["data"]["normalized"]["process"]["command_line"] =
        json!("R2_SYNTHETIC_COMMAND --password=R2_SYNTHETIC_SECRET");
    doc["collectors"]["snapshot"] = json!({"collector_id":"snapshot","status":"degraded","events_seen":0,"last_error":"R2_UNLABELLED_STDERR_SECRET"});
    let bytes = serde_json::to_vec(&doc).unwrap();
    fs::write(&path, &bytes).unwrap();
    for args in [&["process", "trace", "42"][..], &["status"][..]] {
        let result = command(&dir, args);
        assert!(result.status.success());
        let out = String::from_utf8(result.stdout).unwrap();
        let err = String::from_utf8(result.stderr).unwrap();
        assert!(!out.contains("R2_SYNTHETIC"));
        assert!(!out.contains("R2_UNLABELLED"));
        assert!(!err.contains("R2_SYNTHETIC"));
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
    let result = command(&dir, &["process", "trace", "R2_UNLABELLED_STDERR_SECRET"]);
    assert!(!result.status.success());
    assert!(
        !String::from_utf8(result.stderr)
            .unwrap()
            .contains("R2_UNLABELLED")
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn status_and_trace_do_not_mutate_storage() {
    let dir = std::env::temp_dir().join(format!("crystal-cli-{}", uuid::Uuid::new_v4()));
    assert!(!command(&dir, &["status"]).status.success());
    assert!(!command(&dir, &["process", "trace", "42"]).status.success());
    assert!(!dir.exists());
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("pbra.json");
    let mut writer = crystal_agent::Store::JsonStore::open(&path).unwrap();
    writer.save_checkpoint("System", 42).unwrap();
    let main = fs::read(&path).unwrap();
    fs::write(dir.join("pbra.json.tmp"), b"partial").unwrap();
    let before = fs::read_dir(&dir).unwrap().count();
    assert!(command(&dir, &["status"]).status.success());
    assert!(!command(&dir, &["process", "trace", "42"]).status.success());
    assert_eq!(fs::read(&path).unwrap(), main);
    assert_eq!(fs::read(dir.join("pbra.json.tmp")).unwrap(), b"partial");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), before);
    drop(writer);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn remediation_cli_redacts_prefixed_secrets_in_legacy_state() {
    use crystal_agent::{
        Model::{Normalized, PersistInput, ProcessFacts, RawEnvelope},
        Store::JsonStore,
    };
    let dir = std::env::temp_dir().join(format!("crystal-cli-round2-{}", uuid::Uuid::new_v4()));
    let path = dir.join("pbra.json");
    let mut writer = JsonStore::open(&path).unwrap();
    let input = PersistInput {
        normalized: Normalized {
            process: Some(ProcessFacts {
                pid: 42,
                ..Default::default()
            }),
            ..Default::default()
        },
        process_instance_id: "instance".into(),
        ..Default::default()
    };
    writer
        .commit_event(RawEnvelope::default(), input, None, false)
        .unwrap();
    drop(writer);
    let secret = "R2_CLI_ROUND2_CANARY";
    let command_line = [
        "DB_PASSWORD",
        "PGPASSWORD",
        "MYSQL_PWD",
        "AWS_SECRET_ACCESS_KEY",
        "GITHUB_TOKEN",
        "AUTH_TOKEN",
        "APP_API_KEY",
        "OAUTH_CLIENT_SECRET",
        "DB_CONNECTION_STRING",
        "SecretKey",
        "--bearer",
    ]
    .iter()
    .map(|key| format!("{key}={secret}"))
    .chain([
        format!("bearer:{secret}"),
        format!("redis://:{secret}@host"),
    ])
    .collect::<Vec<_>>()
    .join(" ");
    let mut doc: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    doc["analyzed_events"][0]["data"]["normalized"]["process"]["command_line"] =
        serde_json::json!(command_line);
    let before = serde_json::to_vec(&doc).unwrap();
    fs::write(&path, &before).unwrap();
    for collect in ["true", "false"] {
        let result = Command::new(env!("CARGO_BIN_EXE_crystal-agent"))
            .args(["process", "trace", "42"])
            .env("PBRA_DATA_DIR", &dir)
            .env("PBRA_COLLECT_CMDLINE", collect)
            .env(
                "PBRA_EVENTS_FILE",
                Path::new(env!("CARGO_MANIFEST_DIR")).join("events.yaml"),
            )
            .output()
            .unwrap();
        assert!(result.status.success());
        assert!(!String::from_utf8_lossy(&result.stdout).contains(secret));
        assert!(!String::from_utf8_lossy(&result.stderr).contains(secret));
        assert!(fs::read(&path).unwrap() == before, "CLI wrote legacy state");
    }
    fs::remove_dir_all(dir).unwrap();
}

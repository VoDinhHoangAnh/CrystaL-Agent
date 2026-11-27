use crystal_agent::{
    Config::Config,
    Model::{PersistInput, RawEnvelope},
    Privacy,
    Repository::{LogArchive, Repository, RepositoryReader},
    Store::{FileLogArchive, JsonStore},
};
use serde_json::json;
use std::{fs, path::PathBuf, time::Duration};

const ADV_SECRET: &str = "R2_ROUND2_SYNTHETIC_CANARY";
const ADV_KEYS: &[&str] = &[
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
    "auth_token",
    "api_token",
    "github_token",
    "bearer_token",
    "openai_api_key",
    "db_connection_string",
    "rsa_private_key",
    "service_credential",
    "AuthToken",
    "DbConnectionString",
];

#[test]
fn remediation_f05_validation_does_not_poison_or_mutate() {
    for close in [false, true] {
        let dir =
            std::env::temp_dir().join(format!("crystal-r2-validation-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pbra.json");
        let mut store = JsonStore::open(&path).unwrap();
        let mut input = PersistInput {
            normalized: crystal_agent::Normalize::normalize(&fixture(), &config(true)).unwrap(),
            process_instance_id: "instance".into(),
            track_process: true,
            ..Default::default()
        };
        input.assessment.track = true;
        store.persist(input).unwrap();
        let before = fs::read(&path).unwrap();
        let entity = store.stats().tracked[0].entity_id.clone();
        let invalid = "{\"token\":\"unterminated";
        let result = if close {
            store.close_case(&entity, invalid)
        } else {
            store.ensure_agent("new-agent", invalid)
        };
        assert!(result.is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(
            store.stats().tracked.len(),
            1,
            "validation mutated entity state"
        );
        assert!(
            store.save_checkpoint("healthy", 1).is_ok(),
            "validation poisoned writer"
        );
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn remediation_f01_all_reviewed_carriers() {
    let policy = config(true).privacy_policy();
    let mut leaks = [0usize; 4];
    for key in ADV_KEYS {
        leaks[0] += usize::from(
            Privacy::redact(&format!("{key}={ADV_SECRET}"))
                .0
                .contains(ADV_SECRET),
        );
        let safe = policy.sanitize(&json!({*key: ADV_SECRET})).unwrap();
        leaks[1] += usize::from(safe.to_string().contains(ADV_SECRET));
        let safe = policy
            .xml(
                &format!("<Root><Data Name=\"{key}\">{ADV_SECRET}</Data></Root>"),
                0,
            )
            .unwrap();
        leaks[2] += usize::from(safe.contains(ADV_SECRET));
        let safe = policy
            .xml(&format!("<Root {key}=\"{ADV_SECRET}\"/>"), 0)
            .unwrap();
        leaks[3] += usize::from(safe.contains(ADV_SECRET));
    }
    for sample in [
        format!("--bearer={ADV_SECRET}"),
        format!("bearer:{ADV_SECRET}"),
        format!("redis://:{ADV_SECRET}@host:6379/0"),
    ] {
        leaks[0] += usize::from(Privacy::redact(&sample).0.contains(ADV_SECRET));
    }
    assert_eq!(
        leaks, [0; 4],
        "leak counts: text, JSON, XML named, XML attributes"
    );
}

#[test]
fn remediation_f02_windows_text_is_not_a_document() {
    let mut failures = 0;
    for (key, value) in [
        ("Image", "[System Process]"),
        ("SourceIp", "[::1]"),
        ("CommandLine", "[Net.ServicePointManager]::SecurityProtocol"),
        ("CommandLine", "{ Get-Process }"),
        ("SubjectUserName", "&lt;unknown&gt;"),
    ] {
        let mut raw = fixture();
        raw.payload = None;
        raw.xml = Some(format!(
            "<Event><System><EventID>1</EventID><EventRecordID>42</EventRecordID></System><EventData><Data Name=\"ProcessId\">42</Data><Data Name=\"{key}\">{value}</Data></EventData></Event>"
        ));
        match crystal_agent::Normalize::normalize(&raw, &config(true)) {
            Err(_) => failures += 1,
            Ok(normalized) => {
                let dir = std::env::temp_dir()
                    .join(format!("crystal-r2-windows-{}", uuid::Uuid::new_v4()));
                let path = dir.join("pbra.json");
                let mut store =
                    JsonStore::open_with_policy(&path, config(true).privacy_policy()).unwrap();
                let input = PersistInput {
                    normalized,
                    ..Default::default()
                };
                let mut archive = FileLogArchive::new(dir.join("logs"), vec![], 0)
                    .with_privacy_policy(config(true).privacy_policy());
                archive.append(&input).unwrap();
                store
                    .commit_event(raw, input, Some(("Sysmon".into(), 42)), true)
                    .unwrap();
                assert_eq!(store.checkpoint("Sysmon"), 42);
                let doc: serde_json::Value =
                    serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                assert_eq!(
                    doc["analyzed_events"][0]["data"]["normalized"]["windows"]["event_data"][key],
                    value.replace("&lt;", "<").replace("&gt;", ">")
                );
                assert_eq!(doc["raw_events"][0]["envelope"]["event_id"], "synthetic-1");
                drop(store);
                fs::remove_dir_all(dir).unwrap();
            }
        }
    }
    assert_eq!(failures, 0, "valid Windows samples rejected");
}

#[test]
fn remediation_f03_both_xml_collapse_cases() {
    let policy = config(true).privacy_policy();
    let mut collapses = 0;
    for (computer, fields) in [
        (
            "host",
            "\n<Data Name=\"TargetUserName\">secret</Data>\n<Data Name=\"ProcessId\">42</Data>\n<Data Name=\"Image\">cmd.exe</Data>\n",
        ),
        ("token", "<Data Name=\"ProcessId\">42</Data>"),
    ] {
        let xml = format!(
            "<Event><System><Provider Name=\"Sysmon\"/><EventID>1</EventID><EventRecordID>42</EventRecordID><Channel>Sysmon</Channel><TimeCreated SystemTime=\"2026-11-27T00:00:00Z\"/><Computer>{computer}</Computer></System>\n<EventData>{fields}<Data Name=\"ProcessGuid\">{{00000000-0000-0000-0000-000000000042}}</Data></EventData></Event>"
        );
        let xml = if computer == "token" {
            format!(
                "<Event><System><Computer>token</Computer></System>\n<EventData>{fields}</EventData></Event>"
            )
        } else {
            xml
        };
        let safe = policy.xml(&xml, 0).unwrap();
        collapses += usize::from(
            !safe.contains("<Data Name=\"ProcessId\">42</Data>") || !safe.contains("<System>"),
        );
    }
    assert_eq!(collapses, 0, "independent XML fields collapsed");
}

#[test]
fn remediation_f01_persisted_state_archive_temporary_and_cli() {
    let dir = std::env::temp_dir().join(format!("crystal-r2-sinks-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let cfg = config(true);
    let path = dir.join("pbra.json");
    let mut store = JsonStore::open_with_policy(&path, cfg.privacy_policy()).unwrap();
    let mut archive =
        FileLogArchive::new(dir.join("logs"), vec![], 0).with_privacy_policy(cfg.privacy_policy());
    let commands = ADV_KEYS
        .iter()
        .map(|key| format!("{key}={ADV_SECRET}"))
        .chain([
            format!("--bearer={ADV_SECRET}"),
            format!("bearer:{ADV_SECRET}"),
            format!("redis://:{ADV_SECRET}@host"),
        ])
        .collect::<Vec<_>>()
        .join(" ");
    let mut raw = fixture();
    raw.xml = Some(format!(
        "<Event><System><Provider Name=\"Sysmon\"/><EventID>1</EventID><EventRecordID>42</EventRecordID><Channel>Sysmon</Channel></System><EventData><Data Name=\"ProcessId\">42</Data><Data Name=\"CommandLine\">{commands}</Data>{}</EventData></Event>",
        ADV_KEYS
            .iter()
            .map(|key| format!(
                "<Data Name=\"{key}\">{ADV_SECRET}</Data><Entry {key}=\"{ADV_SECRET}\"/>"
            ))
            .collect::<String>()
    ));
    let mut payload = serde_json::Map::new();
    for key in ADV_KEYS {
        payload.insert((*key).into(), json!(ADV_SECRET));
    }
    raw.payload = Some(json!({"fields":payload}));
    let normalized = crystal_agent::Normalize::normalize(&raw, &cfg).unwrap();
    assert!(normalized.secret_indicator);
    assert!(
        !serde_json::to_string(&normalized)
            .unwrap()
            .contains(ADV_SECRET)
    );
    let input = PersistInput {
        normalized,
        process_instance_id: "instance".into(),
        ..Default::default()
    };
    archive.append(&input).unwrap();
    store
        .commit_event(
            raw.clone(),
            input.clone(),
            Some(("Sysmon".into(), 42)),
            true,
        )
        .unwrap();
    for file in [&path, &dir.join("logs/Sysmon.log")] {
        assert!(
            !fs::read_to_string(file).unwrap().contains(ADV_SECRET),
            "persisted secret"
        );
    }
    let bytes = fs::read(&path).unwrap();
    for args in [&["process", "trace", "42"][..], &["status"][..]] {
        let result = std::process::Command::new(env!("CARGO_BIN_EXE_crystal-agent"))
            .args(args)
            .env("PBRA_DATA_DIR", &dir)
            .env("PBRA_COLLECT_CMDLINE", "true")
            .env(
                "PBRA_EVENTS_FILE",
                PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("events.yaml"),
            )
            .output()
            .unwrap();
        assert!(result.status.success(), "CLI failed");
        assert!(!String::from_utf8_lossy(&result.stdout).contains(ADV_SECRET));
        assert!(!String::from_utf8_lossy(&result.stderr).contains(ADV_SECRET));
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    raw.event_id = "synthetic-43".into();
    raw.source_event_key = "Sysmon|43".into();
    let mut input = input;
    input.normalized.event_id = raw.event_id.clone();
    input.normalized.source_event_key = raw.source_event_key.clone();
    assert!(
        store
            .commit_event(raw, input, Some(("Sysmon".into(), 43)), true)
            .is_err()
    );
    assert!(
        !fs::read_to_string(dir.join("pbra.json.tmp"))
            .unwrap()
            .contains(ADV_SECRET)
    );
    assert!(store.save_checkpoint("Sysmon", 44).is_err());
    drop(store);
    fs::remove_dir(&path).unwrap();
    let recovered = JsonStore::open_with_policy(&path, cfg.privacy_policy()).unwrap();
    assert_eq!(recovered.checkpoint("Sysmon"), 43);
    drop(recovered);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn remediation_false_positives_and_windows_values_persist_with_identity() {
    let dir = std::env::temp_dir().join(format!("crystal-r2-benign-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let cfg = config(true);
    let path = dir.join("pbra.json");
    let mut store = JsonStore::open_with_policy(&path, cfg.privacy_policy()).unwrap();
    let mut archive =
        FileLogArchive::new(dir.join("logs"), vec![], 0).with_privacy_policy(cfg.privacy_policy());
    for (index, value) in [
        "[System Process]",
        "[::1]",
        "[Net.ServicePointManager]::SecurityProtocol",
        "{ Get-Process }",
        "<unknown>",
        "tokenizer=valid monkey=banana author=alice",
        "https://host:8443/path",
        "redis://host:6379/0",
        "C:\\Windows\\System32\\cmd.exe",
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(Privacy::redact(value).0, *value);
        let id = index as i64 + 1;
        let raw = RawEnvelope {
            event_id: format!("safe-{id}"),
            agent_id: "agent-identity".into(),
            source: "Sysmon".into(),
            source_event_key: format!("Sysmon|{id}"),
            payload: Some(
                json!({"tokenizer":"valid", "monkey":"banana", "author":"alice", "process":{"pid":42,"command_line":value,"image_path":value}}),
            ),
            ..Default::default()
        };
        let normalized = crystal_agent::Normalize::normalize(&raw, &cfg).unwrap();
        assert_eq!(normalized.event_id, raw.event_id);
        assert_eq!(normalized.source_event_key, raw.source_event_key);
        assert_eq!(normalized.event_time, raw.event_time);
        assert_eq!(normalized.agent_id, raw.agent_id);
        assert_eq!(
            normalized.process.as_ref().unwrap().command_line.as_deref(),
            Some(*value)
        );
        let input = PersistInput {
            normalized,
            ..Default::default()
        };
        archive.append(&input).unwrap();
        store
            .commit_event(raw, input, Some(("Sysmon".into(), id)), true)
            .unwrap();
        assert_eq!(store.checkpoint("Sysmon"), id);
    }
    let doc: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(doc["raw_events"].as_array().unwrap().len(), 9);
    assert_eq!(
        doc["raw_events"][0]["envelope"]["payload"]["tokenizer"],
        "valid"
    );
    assert_eq!(
        doc["analyzed_events"][0]["data"]["normalized"]["process"]["command_line"],
        "[System Process]"
    );
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn remediation_xml_logical_fields_and_metadata_survive_round_trip() {
    let policy = config(true).privacy_policy();
    for field in [
        format!("pass<![CDATA[word=]]>{ADV_SECRET}"),
        format!("pass<b>word</b>={ADV_SECRET}"),
        format!("password=first<fragment>{ADV_SECRET}</fragment>last"),
    ] {
        let xml = format!(
            "<Event><System><Provider Name=\"Sysmon\"/><EventID>1</EventID><EventRecordID>42</EventRecordID><Channel>Sysmon</Channel><TimeCreated SystemTime=\"2026-11-27T00:00:00Z\"/><Computer>token</Computer></System>\n<EventData><Data Name=\"TargetUserName\">secret</Data>\n<Data Name=\"ProcessId\">42</Data><Data Name=\"ProcessGuid\">{{00000000-0000-0000-0000-000000000042}}</Data><Data Name=\"CommandLine\">{field}</Data></EventData><UserData><Custom><A>token</A>\n<B>42</B></Custom></UserData></Event>"
        );
        let safe = policy.xml(&xml, 0).unwrap();
        assert!(!safe.contains(ADV_SECRET));
        for expected in [
            "<Event>",
            "<System>",
            "<EventID>1</EventID>",
            "<EventRecordID>42</EventRecordID>",
            "<Channel>Sysmon</Channel>",
            "Name=\"Sysmon\"",
            "<Computer>token</Computer>",
            "SystemTime=\"2026-11-27T00:00:00Z\"",
            "<Data Name=\"ProcessId\">42</Data>",
            "<Data Name=\"ProcessGuid\">{00000000-0000-0000-0000-000000000042}</Data>",
            "<Data Name=\"TargetUserName\">secret</Data>",
            "<Custom><A>token</A>\n<B>42</B></Custom>",
        ] {
            assert!(
                safe.contains(expected),
                "XML metadata or independent field lost"
            );
        }
        assert_eq!(policy.xml(&safe, 0).unwrap(), safe);
        let mut raw = fixture();
        raw.xml = Some(xml);
        raw.payload = None;
        let normalized = crystal_agent::Normalize::normalize(&raw, &config(true)).unwrap();
        assert_eq!(normalized.windows.as_ref().unwrap().record_id, 42);
        assert_eq!(normalized.process.as_ref().unwrap().pid, 42);
        let dir =
            std::env::temp_dir().join(format!("crystal-r2-xml-state-{}", uuid::Uuid::new_v4()));
        let path = dir.join("pbra.json");
        let mut store = JsonStore::open_with_policy(&path, policy).unwrap();
        store
            .commit_event(
                raw,
                PersistInput {
                    normalized,
                    ..Default::default()
                },
                Some(("Sysmon".into(), 42)),
                true,
            )
            .unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert!(
            doc["raw_events"][0]["envelope"]["xml"].as_str().unwrap() == safe,
            "persisted XML changed structure"
        );
        assert!(!doc.to_string().contains(ADV_SECRET));
        assert_eq!(store.checkpoint("Sysmon"), 42);
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }
    for payload in [
        json!("[System Process]"),
        json!("{\"token\":\"broken"),
        json!(42),
    ] {
        let mut raw = fixture();
        raw.payload = Some(payload);
        assert!(
            policy.sanitize(&raw).is_err(),
            "structural payload accepted arbitrary text"
        );
    }
    for text in [
        "{\"token\":\"broken",
        "[{\"token\":",
        "<Message>password=broken",
        "<!DOCTYPE A><A/>",
    ] {
        assert!(policy.sanitize(&json!({"embedded":text})).is_err());
    }
}

fn config(collect_command_line: bool) -> Config {
    Config {
        data_dir: PathBuf::new(),
        json_path: PathBuf::new(),
        log_dir: PathBuf::new(),
        fallback_log_dirs: vec![],
        log_min_free_bytes: 0,
        events_file: PathBuf::new(),
        event_groups: vec![],
        snapshot_every: Duration::from_secs(30),
        queue_size: 1,
        collect_command_line,
        redact_command_line: false,
        raw_retention_days: 14,
        normalized_retention_days: 30,
        resolved_retention_days: 90,
        track_medium: true,
    }
}

fn fixture() -> RawEnvelope {
    RawEnvelope {
        event_id: "synthetic-1".into(), agent_id: "test-agent".into(), source: "Sysmon".into(),
        source_event_key: "Sysmon|42".into(),
        xml: Some(r#"<Event><System><Provider Name="Sysmon"/><EventID>1</EventID><EventRecordID>42</EventRecordID><Channel>Sysmon</Channel></System><EventData><Data Name="ProcessId">42</Data><Data Name="CommandLine">tool --password=R2_SYNTHETIC_SECRET</Data><Data Name="ParentCommandLine">parent R2_SYNTHETIC_COMMAND</Data></EventData></Event>"#.into()),
        payload: Some(json!({"nested": [{"api_key": "R2_SYNTHETIC_SECRET"}], "process": {"pid":42,"command_line":"tool --password=R2_SYNTHETIC_SECRET"}})),
        ..Default::default()
    }
}

#[test]
fn r2_b09_redacts_bearer_quoted_and_spaced_arguments() {
    for sample in [
        "Authorization: Bearer R2_SYNTHETIC_SECRET",
        "tool --password R2_SYNTHETIC_SECRET",
        "password=\"R2_SYNTHETIC_SECRET with spaces\"",
        "api-key: 'R2_SYNTHETIC_SECRET with spaces'",
        "Authorization: \"Bearer R2_SYNTHETIC_SECRET with spaces\"",
        "Bearer 'R2_SYNTHETIC_SECRET with spaces'",
        "password=prefix&R2_SYNTHETIC_SECRET",
        "password=prefix<R2_SYNTHETIC_SECRET",
        "password=prefix;R2_SYNTHETIC_SECRET",
    ] {
        let (safe, found) = Privacy::redact(sample);
        assert!(found, "synthetic secret was not detected");
        assert!(
            !safe.contains("R2_SYNTHETIC_SECRET"),
            "synthetic secret survived redaction"
        );
        assert!(
            !safe.contains("with spaces"),
            "quoted suffix survived redaction"
        );
    }
}

#[test]
fn r2_b09_disabled_command_line_covers_event_data() {
    let normalized = crystal_agent::Normalize::normalize(&fixture(), &config(false)).unwrap();
    let serialized = serde_json::to_string(&normalized).unwrap();
    assert!(
        !serialized.contains("R2_SYNTHETIC_COMMAND"),
        "parent command survived opt-out"
    );
    assert!(!serialized.contains("tool --"), "command survived opt-out");
}

#[test]
fn r2_s06_direct_storage_and_archive_protect_raw_and_normalized() {
    let dir = std::env::temp_dir().join(format!("crystal-r2-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("pbra.json");
    let mut store = JsonStore::open(&path).unwrap();
    let raw = fixture();
    let mut input = PersistInput {
        normalized: crystal_agent::Normalize::normalize(&raw, &config(true)).unwrap(),
        ..Default::default()
    };
    input.normalized.process.as_mut().unwrap().user = Some("password=R2_SYNTHETIC_SECRET".into());
    let mut archive = FileLogArchive::new(dir.join("logs"), vec![], 0);
    store.append_raw(raw).unwrap();
    store.persist(input.clone()).unwrap();
    archive.append(&input).unwrap();
    let state = fs::read_to_string(&path).unwrap();
    let log = fs::read_to_string(dir.join("logs/Sysmon.log")).unwrap();
    drop(store);
    fs::remove_dir_all(&dir).unwrap();
    assert!(
        !state.contains("R2_SYNTHETIC_SECRET"),
        "raw/state bypassed privacy"
    );
    assert!(
        !log.contains("R2_SYNTHETIC_SECRET"),
        "archive bypassed privacy"
    );
}

#[test]
fn r2_xml_entities_cdata_nested_fields_and_attributes_are_sanitized() {
    let policy = Privacy::PrivacyPolicy {
        collect_command_line: true,
    };
    let xml = r#"<Event xmlns="urn:test"><System><Provider Name="Sysmon"/><EventID>1</EventID><EventRecordID>42</EventRecordID><Channel>Sysmon</Channel><Computer>A&amp;B</Computer></System><EventData><Data Name="ProcessId">42</Data><Data Name="Image">C:\A &amp; B\tool.exe</Data><Data Name="Password"><Nested extra="R2_SYNTHETIC_SECRET">R2_SYNTHETIC_SECRET</Nested></Data><Data Name="CommandLine">tool pass&#119;ord=&quot;R2_SYNTHETIC_SECRET with spaces&quot;</Data><Message>pass<b>word</b>=R2_SYNTHETIC_SECRET</Message><Other><![CDATA[Authorization: Bearer R2_SYNTHETIC_SECRET]]></Other><Entry token="R2_SYNTHETIC_SECRET" safe="A&amp;B&quot;C"/><!--R2_SYNTHETIC_SECRET--><?test R2_SYNTHETIC_SECRET?></EventData></Event>"#;
    let mut raw = fixture();
    raw.xml = Some(xml.replace(
        "</EventData>",
        r#"<Data Name="Escaped">password=prefix&amp;R2_SYNTHETIC_SECRET</Data></EventData>"#,
    ));
    raw.payload = None;
    let safe: RawEnvelope = policy.sanitize(&raw).unwrap();
    let serialized = serde_json::to_string(&safe).unwrap();
    assert!(!serialized.contains("R2_SYNTHETIC_SECRET"));
    assert!(!serialized.contains("with spaces"));
    assert!(
        safe.xml
            .as_ref()
            .unwrap()
            .contains("<EventRecordID>42</EventRecordID>")
    );
    assert!(
        safe.xml
            .as_ref()
            .unwrap()
            .contains("safe=\"A&amp;B&quot;C\"")
    );
    let again: RawEnvelope = policy.sanitize(&safe).unwrap();
    assert_eq!(safe.xml, again.xml, "sanitization must be idempotent");
    let normalized = crystal_agent::Normalize::normalize(&raw, &config(true)).unwrap();
    assert_eq!(
        normalized.windows.as_ref().unwrap().computer.as_deref(),
        Some("A&B")
    );
    assert_eq!(
        normalized.process.as_ref().unwrap().image_path.as_deref(),
        Some("C:\\A & B\\tool.exe")
    );
    assert!(normalized.secret_indicator);
}

#[test]
fn r2_opt_out_covers_nested_json_xml_parent_and_embedded_documents() {
    let mut raw = fixture();
    raw.xml = Some(r#"<Event><ParentCommandLine><nested>R2_SYNTHETIC_COMMAND</nested></ParentCommandLine><Data Name="CommandLine" extra="R2_SYNTHETIC_COMMAND">R2_SYNTHETIC_COMMAND</Data><Data Name="opaque" key="CommandLine">R2_SYNTHETIC_COMMAND</Data><Other ParentCommandLine="R2_SYNTHETIC_COMMAND"/></Event>"#.into());
    raw.payload = Some(json!({
        "nested":[{"Parent_Command_Line":{"value":"R2_SYNTHETIC_COMMAND"}}],
        "encoded":"{\"process\":{\"command_line\":\"R2_SYNTHETIC_COMMAND\"},\"token\":\"R2_SYNTHETIC_SECRET\"}",
        "fields":[{"Name":"CommandLine","Value":"R2_SYNTHETIC_COMMAND"}, {"Name":"Password","Value":"R2_SYNTHETIC_SECRET"},{"Name":"opaque","key":"CommandLine","Value":"R2_SYNTHETIC_COMMAND"}],
        "xml":"<Root><CommandLine>R2_SYNTHETIC_COMMAND</CommandLine><Password>R2_SYNTHETIC_SECRET</Password></Root>"
    }));
    let safe: RawEnvelope = Privacy::PrivacyPolicy::default().sanitize(&raw).unwrap();
    let text = serde_json::to_string(&safe).unwrap();
    assert!(!text.contains("R2_SYNTHETIC_COMMAND"));
    assert!(!text.contains("R2_SYNTHETIC_SECRET"));
}

#[test]
fn r2_invalid_carriers_leave_state_archive_and_checkpoint_unchanged() {
    let dir = std::env::temp_dir().join(format!("crystal-r2-invalid-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("pbra.json");
    let mut store = JsonStore::open(&path).unwrap();
    store.save_checkpoint("Sysmon", 41).unwrap();
    let before = fs::read(&path).unwrap();
    let mut archive = FileLogArchive::new(dir.join("logs"), vec![], 0);
    for xml in [
        "not XML",
        "<Event>",
        "<Event><A></Event>",
        "<Event>&unknown;</Event>",
        "<Event a=\"1\" a=\"2\"/>",
        "<Event/><Event/>",
        "<!DOCTYPE Event [<!ENTITY x 'R2_SYNTHETIC_SECRET'>]><Event>&x;</Event>",
    ] {
        let mut raw = fixture();
        raw.xml = Some(xml.into());
        let err = store
            .commit_event(
                raw.clone(),
                PersistInput::default(),
                Some(("Sysmon".into(), 42)),
                true,
            )
            .unwrap_err();
        assert!(err.starts_with("privacy:"));
        assert!(!err.contains("R2_SYNTHETIC_SECRET"));
        assert!(crystal_agent::Normalize::normalize(&raw, &config(true)).is_err());
        assert_eq!(store.checkpoint("Sysmon"), 41);
        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(!dir.join("pbra.json.tmp").exists());
    }
    let mut input = PersistInput::default();
    input.normalized.source = "{\"token\":\"R2_SYNTHETIC_SECRET\"".into();
    assert!(archive.append(&input).is_err());
    assert!(!dir.join("logs").exists());
    let mut raw = fixture();
    raw.payload = Some(json!({"embedded":"{\"token\":\"R2_SYNTHETIC_SECRET\""}));
    assert!(store.append_raw(raw).is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn r2_policy_matrix_preserves_safe_telemetry_and_risk_signal() {
    for collect in [false, true] {
        for legacy_redact in [false, true] {
            let mut cfg = config(collect);
            cfg.redact_command_line = legacy_redact;
            let mut raw = fixture();
            raw.payload = Some(
                json!({"process":{"pid":42,"process_guid":"{00000000-0000-0000-0000-000000000042}","command_line":"tool --password=R2_SYNTHETIC_SECRET"}}),
            );
            let normalized = crystal_agent::Normalize::normalize(&raw, &cfg).unwrap();
            assert!(
                !serde_json::to_string(&normalized)
                    .unwrap()
                    .contains("R2_SYNTHETIC_SECRET")
            );
            assert_eq!(
                normalized.process.as_ref().unwrap().command_line.is_some(),
                collect
            );
            if collect {
                assert!(normalized.secret_indicator);
                assert!(
                    crystal_agent::Risk::analyze(&normalized, "instance")
                        .findings
                        .iter()
                        .any(|f| f.rule_id == "secret_in_commandline")
                );
            }
            raw.xml = None;
            raw.payload = Some(json!({"process":{"pid":42,"command_line":"tool --safe value"}}));
            let safe = crystal_agent::Normalize::normalize(&raw, &cfg).unwrap();
            assert_eq!(
                safe.process.unwrap().command_line.as_deref(),
                if collect {
                    Some("tool --safe value")
                } else {
                    None
                }
            );
        }
    }
}

#[test]
fn r2_fallback_and_derived_entities_health_and_case_reasons_are_protected() {
    let dir = std::env::temp_dir().join(format!("crystal-r2-derived-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let primary = dir.join("blocked");
    fs::write(&primary, b"blocked").unwrap();
    let policy = Privacy::PrivacyPolicy {
        collect_command_line: true,
    };
    let mut archive =
        FileLogArchive::new(primary, vec![dir.join("fallback")], 0).with_privacy_policy(policy);
    let path = dir.join("pbra.json");
    let mut store = JsonStore::open_with_policy(&path, policy).unwrap();
    let raw = fixture();
    let mut input = PersistInput {
        normalized: crystal_agent::Normalize::normalize(&raw, &config(true)).unwrap(),
        process_instance_id: "instance".into(),
        track_process: true,
        ..Default::default()
    };
    input.normalized.parent = Some(crystal_agent::Model::ProcessFacts {
        pid: 1,
        command_line: Some("parent --token R2_SYNTHETIC_SECRET".into()),
        ..Default::default()
    });
    input
        .assessment
        .findings
        .push(crystal_agent::Model::Finding {
            reason: "Bearer R2_SYNTHETIC_SECRET".into(),
            ..Default::default()
        });
    archive.append(&input).unwrap();
    store
        .commit_event(raw, input, Some(("Sysmon".into(), 42)), true)
        .unwrap();
    store
        .save_health(crystal_agent::Model::CollectorHealth {
            collector_id: "snapshot".into(),
            last_error: Some("R2_UNLABELLED_STDERR_SECRET".into()),
            ..Default::default()
        })
        .unwrap();
    let entity = store.stats().tracked[0].entity_id.clone();
    store
        .close_case(&entity, "password=R2_SYNTHETIC_SECRET")
        .unwrap();
    let state = fs::read_to_string(&path).unwrap();
    let log = fs::read_to_string(dir.join("fallback/Sysmon.log")).unwrap();
    assert!(!state.contains("R2_SYNTHETIC_SECRET"));
    assert!(!state.contains("R2_UNLABELLED_STDERR_SECRET"));
    assert!(!log.contains("R2_SYNTHETIC_SECRET"));
    assert_eq!(store.checkpoint("Sysmon"), 42);
    let trace = store.trace_process("42").unwrap();
    assert!(
        !serde_json::to_string(&trace)
            .unwrap()
            .contains("R2_SYNTHETIC_SECRET")
    );
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn r2_legacy_snapshot_and_recovery_do_not_emit_or_promote_unprotected_data() {
    let dir = std::env::temp_dir().join(format!("crystal-r2-legacy-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("pbra.json");
    let mut store = JsonStore::open(&path).unwrap();
    let raw = fixture();
    let input = PersistInput {
        normalized: crystal_agent::Normalize::normalize(&raw, &config(true)).unwrap(),
        process_instance_id: "instance".into(),
        ..Default::default()
    };
    store
        .commit_event(raw, input, Some(("Sysmon".into(), 42)), true)
        .unwrap();
    drop(store);
    let mut legacy: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    legacy["analyzed_events"][0]["data"]["normalized"]["process"]["command_line"] =
        json!("tool R2_SYNTHETIC_COMMAND --password=R2_SYNTHETIC_SECRET");
    legacy["raw_events"][0]["envelope"]["xml"] = json!(
        "<Event><Password>R2_SYNTHETIC_SECRET</Password><CommandLine>R2_SYNTHETIC_COMMAND</CommandLine></Event>"
    );
    legacy["collectors"]["snapshot"] = json!({"collector_id":"snapshot","status":"degraded","events_seen":0,"last_error":"R2_UNLABELLED_STDERR_SECRET"});
    let bytes = serde_json::to_vec(&legacy).unwrap();
    fs::write(&path, &bytes).unwrap();
    let reader = crystal_agent::Store::JsonSnapshot::open(&path).unwrap();
    assert!(
        !serde_json::to_string(&reader.trace_process("42").unwrap())
            .unwrap()
            .contains("R2_SYNTHETIC")
    );
    assert!(
        !reader.stats().collectors[0]
            .last_error
            .as_ref()
            .unwrap()
            .contains("R2_UNLABELLED")
    );
    assert_eq!(
        fs::read(&path).unwrap(),
        bytes,
        "readers must remain read-only"
    );
    fs::remove_file(&path).unwrap();
    fs::write(dir.join("pbra.json.tmp"), bytes).unwrap();
    let writer = JsonStore::open(&path).unwrap();
    assert_eq!(writer.checkpoint("Sysmon"), 42);
    assert!(!fs::read_to_string(&path).unwrap().contains("R2_SYNTHETIC"));
    assert!(!dir.join("pbra.json.tmp").exists());
    assert!(!dir.join("pbra.json.privacy.tmp").exists());
    drop(writer);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn r2_sanitized_temporary_state_survives_failed_replace_and_recovers() {
    let dir = std::env::temp_dir().join(format!("crystal-r2-temp-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("pbra.json");
    let mut store = JsonStore::open(&path).unwrap();
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    let raw = fixture();
    let input = PersistInput {
        normalized: crystal_agent::Normalize::normalize(&raw, &config(true)).unwrap(),
        ..Default::default()
    };
    assert!(
        store
            .commit_event(raw, input, Some(("Sysmon".into(), 42)), true)
            .is_err()
    );
    let bytes = fs::read_to_string(dir.join("pbra.json.tmp")).unwrap();
    assert!(!bytes.contains("R2_SYNTHETIC_SECRET"));
    assert!(!bytes.contains("R2_SYNTHETIC_COMMAND"));
    assert!(
        store.save_checkpoint("Sysmon", 43).is_err(),
        "R1 writer failure poisoning must survive"
    );
    drop(store);
    fs::remove_dir(&path).unwrap();
    let recovered = JsonStore::open(&path).unwrap();
    assert_eq!(recovered.checkpoint("Sysmon"), 42);
    drop(recovered);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn r2_limits_and_additional_secret_families_fail_closed() {
    let policy = Privacy::PrivacyPolicy {
        collect_command_line: true,
    };
    let xml = format!(
        "{}R2_SYNTHETIC_SECRET{}",
        "<A>".repeat(65),
        "</A>".repeat(65)
    );
    assert!(policy.xml(&xml, 0).is_err());
    for sample in [
        "Authorization: Basic UjJfU1lOVEhFVElDX1NFQ1JFVA==",
        "https://user:R2_SYNTHETIC_SECRET@example.invalid/path",
        "-----BEGIN PRIVATE KEY-----\nR2_SYNTHETIC_SECRET\n-----END PRIVATE KEY-----",
        "access_token='R2_SYNTHETIC_SECRET with spaces'",
        "--ClientSecret=\"R2_SYNTHETIC_SECRET with spaces\"",
    ] {
        let (safe, found) = Privacy::redact(sample);
        assert!(found);
        assert!(!safe.contains("R2_SYNTHETIC_SECRET"));
        assert!(!safe.contains("UjJfU1lOVEhFVElDX1NFQ1JFVA"));
    }
    let safe: serde_json::Value = policy.sanitize(&json!({"a":[{"AUTHORIZATION":"R2_SYNTHETIC_SECRET"},{"private_key":{"nested":"R2_SYNTHETIC_SECRET"}}]})).unwrap();
    assert!(!safe.to_string().contains("R2_SYNTHETIC_SECRET"));
}

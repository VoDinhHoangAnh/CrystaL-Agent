use crystal_agent::{
    Config::Config,
    Model::{PersistInput, RawEnvelope},
    Privacy,
    Repository::LogArchive,
    Store::{FileLogArchive, JsonStore},
};
use serde_json::json;

const CANARY: &str = "R2_V4_SYNTHETIC_SECRET";
const PLACEHOLDERS: &[&str] = &[
    "<System>",
    "<System> (NT AUTHORITY)",
    "<Data> unavailable",
    "placeholder: <Token>",
    "placeholder: <Password>",
];

fn commands() -> Vec<String> {
    vec![
        format!(r#"app.exe --dir "C:\Program Files\App\" --api-key "{CANARY}""#),
        format!(r#"cmd.exe /c "myapp.exe --password="{CANARY}" --user admin""#),
        format!(r#"cmd.exe /c "myapp.exe --password "{CANARY}" --user admin""#),
        format!(r#"log "unterminated --token="{CANARY}" --safe keep"#),
        format!("log 'unterminated --token='{CANARY}' --safe keep"),
    ]
}

fn config() -> Config {
    Config {
        data_dir: Default::default(),
        json_path: Default::default(),
        log_dir: Default::default(),
        fallback_log_dirs: vec![],
        log_min_free_bytes: 0,
        events_file: Default::default(),
        event_groups: vec![],
        snapshot_every: std::time::Duration::from_secs(30),
        queue_size: 1,
        collect_command_line: true,
        redact_command_line: false,
        raw_retention_days: 14,
        normalized_retention_days: 30,
        resolved_retention_days: 90,
        track_medium: true,
    }
}

fn event(channel: &str, code: i64, id: i64, field: &str, value: &str) -> RawEnvelope {
    let value = quick_xml::escape::escape(value);
    RawEnvelope {
        event_id: format!("v4-{channel}-{id}"),
        agent_id: "synthetic".into(),
        source: channel.into(),
        source_event_key: format!("{channel}|{id}"),
        xml: Some(format!(
            "<Event><System><Provider Name=\"{channel}\"/><EventID>{code}</EventID><EventRecordID>{id}</EventRecordID><Channel>{channel}</Channel></System><EventData><Data Name=\"ProcessId\">42</Data><Data Name=\"NewProcessId\">42</Data><Data Name=\"{field}\">{value}</Data></EventData></Event>"
        )),
        ..Default::default()
    }
}

#[test]
fn v4_f13_quoted_values_are_not_empty() {
    let mut leaks = 0;
    for command in commands() {
        let (safe, found) = Privacy::redact(&command);
        leaks += usize::from(!found || safe.contains(CANARY));
    }
    assert_eq!(leaks, 0, "quoted credential leaks");
}

#[test]
fn v4_f13_normalized_state_and_archive_are_protected() {
    let cfg = config();
    let mut leaks = [0; 3];
    for (index, command) in commands().iter().enumerate() {
        let dir = std::env::temp_dir().join(format!("crystal-v4-leak-{}", uuid::Uuid::new_v4()));
        let path = dir.join("pbra.json");
        let mut store = JsonStore::open_with_policy(&path, cfg.privacy_policy()).unwrap();
        let mut archive = FileLogArchive::new(dir.join("logs"), vec![], 0)
            .with_privacy_policy(cfg.privacy_policy());
        let id = index as i64 + 1;
        let raw = event("Sysmon", 1, id, "CommandLine", command);
        let normalized = crystal_agent::Normalize::normalize(&raw, &cfg).unwrap();
        leaks[0] += usize::from(serde_json::to_string(&normalized).unwrap().contains(CANARY));
        assert_eq!(normalized.event_id, raw.event_id);
        assert_eq!(normalized.windows.as_ref().unwrap().record_id, id);
        assert!(normalized.secret_indicator);
        let input = PersistInput {
            normalized,
            ..Default::default()
        };
        archive.append(&input).unwrap();
        store
            .commit_event(raw, input, Some(("Sysmon".into(), id)), true)
            .unwrap();
        assert_eq!(store.checkpoint("Sysmon"), id);
        leaks[1] += usize::from(std::fs::read_to_string(&path).unwrap().contains(CANARY));
        leaks[2] += usize::from(
            std::fs::read_to_string(dir.join("logs/Sysmon.log"))
                .unwrap()
                .contains(CANARY),
        );
        drop(archive);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    assert_eq!(leaks, [0; 3], "leaks: normalized, state, archive");
}

#[test]
fn v4_f14_placeholders_are_text() {
    let policy = config().privacy_policy();
    let mut rejected = 0;
    for text in PLACEHOLDERS {
        let value = json!({"text": text});
        rejected += usize::from(policy.sanitize(&value).as_ref() != Ok(&value));
    }
    assert_eq!(rejected, 0, "ordinary placeholders rejected or changed");
}

#[test]
fn v4_f14_security_events_preserve_placeholders_and_checkpoints() {
    let cfg = config();
    let dir = std::env::temp_dir().join(format!("crystal-v4-security-{}", uuid::Uuid::new_v4()));
    let path = dir.join("pbra.json");
    let mut store = JsonStore::open_with_policy(&path, cfg.privacy_policy()).unwrap();
    let mut archive =
        FileLogArchive::new(dir.join("logs"), vec![], 0).with_privacy_policy(cfg.privacy_policy());
    let mut rejected = 0;
    for (index, text) in PLACEHOLDERS.iter().enumerate() {
        let id = index as i64 + 1;
        let raw = event("Security", 4688, id, "SubjectUserName", text);
        let Ok(normalized) = crystal_agent::Normalize::normalize(&raw, &cfg) else {
            rejected += 1;
            continue;
        };
        assert_eq!(normalized.event_id, raw.event_id);
        let windows = normalized.windows.as_ref().unwrap();
        assert_eq!(windows.event_code, 4688);
        assert_eq!(windows.record_id, id);
        assert_eq!(windows.event_data["SubjectUserName"], *text);
        let input = PersistInput {
            normalized,
            ..Default::default()
        };
        archive.append(&input).unwrap();
        store
            .commit_event(raw, input, Some(("Security".into(), id)), true)
            .unwrap();
        assert_eq!(store.checkpoint("Security"), id);
        let state: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(
            state["analyzed_events"].as_array().unwrap().last().unwrap()["data"]["normalized"]["windows"]
                ["event_data"]["SubjectUserName"],
            *text
        );
        let logs = std::fs::read_to_string(dir.join("logs/Sysmon.log")).unwrap();
        assert!(logs.contains(text));
    }
    drop(archive);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
    assert_eq!(rejected, 0, "Security Event 4688 rejected");
}

#[test]
fn v4_f13_quote_context_preserves_secret_boundaries() {
    let policy = config().privacy_policy();
    for (index, command) in commands().iter().enumerate() {
        for value in [
            CANARY.to_owned(),
            format!("{CANARY} with spaces"),
            format!(r#"{CANARY} with \"escaped\" suffix"#),
            format!(r#"{CANARY} {{\"nested\":\"{CANARY}\"}}"#),
        ] {
            let text = command.replace(CANARY, &value);
            let safe = Privacy::redact(&text).0;
            assert!(
                !safe.contains(CANARY),
                "credential leak in quote case {index}"
            );
            assert!(!safe.contains("suffix") && !safe.contains("with spaces"));
            assert_eq!(Privacy::redact(&safe).0, safe);
            if index == 0 {
                assert!(safe.starts_with(r#"app.exe --dir "C:\Program Files\App\" "#));
            } else if index <= 2 {
                assert!(safe.ends_with(" --user admin\""));
            } else {
                assert!(safe.ends_with(" --safe keep"));
            }
            let protected = policy.sanitize(&json!({"text":text})).unwrap();
            assert!(!protected.to_string().contains(CANARY));
            assert_eq!(policy.sanitize(&protected).unwrap(), protected);
        }
    }
    for path in [
        r"C:\Program Files\App\",
        r"\\server\share\App\",
        r"\\?\C:\App\",
    ] {
        for header in [
            "Authorization: Bearer",
            "Proxy-Authorization: Basic",
            "X-Api-Key:",
        ] {
            let prefix = format!("app.exe --dir \"{path}\" -H \"");
            let text = format!("{prefix}{header} {CANARY}\" --safe keep");
            let safe = Privacy::redact(&text).0;
            assert_eq!(safe, format!("{prefix}[REDACTED]\" --safe keep"));
            assert_eq!(Privacy::redact(&safe).0, safe);
        }
    }
    for quote in ['\"', '\''] {
        let text =
            format!("log {quote}unterminated --token=[\"{CANARY}\", \"{CANARY}\"] --safe keep");
        let safe = Privacy::redact(&text).0;
        assert!(!safe.contains(CANARY), "bracketed credential leak");
        assert!(safe.ends_with(" --safe keep"));
        assert_eq!(Privacy::redact(&safe).0, safe);
    }
}

#[test]
fn v4_f14_placeholder_context_keeps_structural_validation() {
    let policy = config().privacy_policy();
    for name in [
        "System",
        "Data",
        "Token",
        "Password",
        "Event",
        "Message",
        "CommandLine",
        "ParentCommandLine",
    ] {
        for suffix in ["", " ordinary text", " unavailable", " domain=WORKGROUP"] {
            let text = format!("placeholder: <{name}>{suffix}");
            let value = json!({"text":text});
            assert_eq!(policy.sanitize(&value).unwrap(), value);
            for secret in [
                format!("--api-key={CANARY}"),
                format!("{{\"ApiKey\":\"{CANARY}\"}}"),
                format!("<Root api_key=\"{CANARY}\"/>"),
            ] {
                let input = json!({"text":format!("{text} {secret} --safe keep")});
                let safe = policy.sanitize(&input).unwrap();
                let safe_text = safe["text"].as_str().unwrap();
                assert!(safe_text.starts_with(&text) && safe_text.ends_with(" --safe keep"));
                assert!(!safe_text.contains(CANARY));
                assert_eq!(policy.sanitize(&safe).unwrap(), safe);
            }
        }
    }
    for text in [
        "<Event",
        "<Message>password=broken",
        "<System><broken",
        "<Root token=\"broken",
        "<Token>broken</Password>",
        "<Token>unclosed-secret",
        "<Password>unclosed-secret",
    ] {
        assert!(
            policy.sanitize(&json!({"text":text})).is_err(),
            "malformed markup accepted: {text}"
        );
    }
    for text in PLACEHOLDERS {
        assert!(policy.sanitize(&json!({"xml":text})).is_err());
        assert!(policy.sanitize(&json!({"payload":text})).is_err());
    }
    for xml in [
        format!("<System><Password>{CANARY}</Password></System>"),
        format!("<Token>{CANARY}</Token>"),
    ] {
        let safe = policy.sanitize(&json!({"text":xml})).unwrap();
        assert!(!safe.to_string().contains(CANARY));
        assert_eq!(policy.sanitize(&safe).unwrap(), safe);
    }
    assert!(
        policy
            .xml(
                "<Event><Data Name=\"SubjectUserName\"><System></Data></Event>",
                0
            )
            .is_err()
    );
}

use crystal_agent::{
    Model::RawEnvelope,
    Privacy::{self, PrivacyPolicy},
    Repository::{Repository, RepositoryReader},
    Store::JsonStore,
};
use serde_json::json;
use std::fs;

const CANARY: &str = "R2_V3_SYNTHETIC_CANARY";

#[test]
fn round3_f06_sensitive_descendants() {
    let policy = PrivacyPolicy::default();
    for tag in [
        "Password",
        "Token",
        "ApiKey",
        "CommandLine",
        "ParentCommandLine",
    ] {
        let xml = format!(
            "<Event><EventData><Data Name=\"Other\">token=A <{tag}>{CANARY}</{tag}></Data></EventData></Event>"
        );
        let safe = policy.xml(&xml, 0).unwrap();
        assert!(
            !safe.contains(CANARY),
            "sensitive descendant survived: {tag}"
        );
    }
}

#[test]
fn round3_f07_parameter_scanning() {
    let mut leaks = 0;
    for sample in [
        format!("tool --user secret --token {CANARY}"),
        format!("_DB_PASSWORD={CANARY}"),
        format!("__API_KEY={CANARY}"),
        format!("2FA_TOKEN={CANARY}"),
        format!("session_cookie={CANARY}"),
        format!("storage_account_key={CANARY}"),
        format!("hmac_signature={CANARY}"),
        format!("http_authorization={CANARY}"),
    ] {
        leaks += usize::from(Privacy::redact(&sample).0.contains(CANARY));
    }
    assert_eq!(leaks, 0, "credential leak count");
    let benign = "powershell.exe -Command Get-Credential -UserName admin";
    assert_eq!(Privacy::redact(benign).0, benign);
}

#[test]
fn round3_f08_text_prefixes() {
    let policy = PrivacyPolicy {
        collect_command_line: true,
    };
    let mut rejected = 0;
    for text in [
        "[2026-11-27] service started",
        "[1234] worker started",
        "[-1] flag",
    ] {
        rejected += usize::from(policy.sanitize(&json!({"message":text})).is_err());
    }
    assert_eq!(rejected, 0, "valid text rejection count");
}

#[test]
fn round3_f09_rejection_preserves_writer() {
    let dir = std::env::temp_dir().join(format!("crystal-v3-{}", uuid::Uuid::new_v4()));
    let path = dir.join("state.json");
    let mut store = JsonStore::open(&path).unwrap();
    let before = fs::read(&path).unwrap();
    let mut payload = json!("safe");
    for _ in 0..60 {
        payload = json!([payload]);
    }
    let result = store.append_raw(RawEnvelope {
        payload: Some(payload),
        ..Default::default()
    });
    assert!(result.is_err());
    assert!(fs::read(&path).unwrap() == before);
    assert_eq!(store.stats().raw_count, 0, "rejection mutated RAM");
    assert!(
        store.save_checkpoint("healthy", 1).is_ok(),
        "validation poisoned writer"
    );
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn round3_f07_generated_carrier_matrix_and_false_positives() {
    let policy = PrivacyPolicy {
        collect_command_line: true,
    };
    let families = [
        "_DB_PASSWORD",
        "__API_KEY",
        "2FA_TOKEN",
        "session_cookie",
        "storage_account_key",
        "hmac_signature",
        "http_authorization",
        "credential",
        "private_key",
        "connection_string",
        "bearer",
    ];
    let mut cases = 0;
    for family in families {
        for key in [
            family.to_owned(),
            family.to_ascii_uppercase(),
            family.to_ascii_lowercase(),
        ] {
            for prefix in ["", "_CUSTOM_", "9_team."] {
                let key = format!("{prefix}{key}");
                for separator in ["=", ": ", " = ", " "] {
                    for value in [
                        CANARY.to_owned(),
                        format!("\"{CANARY} with \\\"quoted\\\" suffix\""),
                        format!("'{CANARY} with spaces'"),
                        format!("{CANARY}\\ escaped\\ suffix"),
                    ] {
                        let command = format!(
                            "tool --user secret --label token --{key}{separator}{value} --safe keep --{key}{separator}{value} --tail retained"
                        );
                        let safe = Privacy::redact(&command).0;
                        assert!(!safe.contains(CANARY), "text leak in matrix case {cases}");
                        assert!(!safe.contains("suffix"), "escaped suffix leak");
                        assert!(safe.contains("--user secret --label token"));
                        assert!(safe.contains("--safe keep") && safe.contains("--tail retained"));
                        assert_eq!(Privacy::redact(&safe).0, safe);
                        cases += 1;
                    }
                }
                for value in [
                    json!({&key:CANARY}),
                    json!({"Name":&key,"Value":CANARY}),
                    json!({"nested":[{&key:CANARY}]}),
                ] {
                    let safe = policy.sanitize(&value).unwrap();
                    assert!(!safe.to_string().contains(CANARY));
                    assert_eq!(policy.sanitize(&safe).unwrap(), safe);
                    cases += 1;
                }
                for xml in [
                    format!("<Event><Field_{key}>{CANARY}</Field_{key}></Event>"),
                    format!("<Event><Data Name=\"{key}\">{CANARY}</Data></Event>"),
                    format!("<Event><Field Field_{key}=\"{CANARY}\"/></Event>"),
                ] {
                    let safe = policy.xml(&xml, 0).unwrap();
                    assert!(!safe.contains(CANARY));
                    assert_eq!(policy.xml(&safe, 0).unwrap(), safe);
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 2178);
    for safe in [
        "tool --user secret --label token --mode pwd --safe keep",
        "powershell.exe -Command Get-Credential -UserName admin",
        "bash -c 'pwd /tmp'",
        "refresh the token cache now",
        "tool --password --help --token --version",
        "tool --user credential --safe keep",
        "tokenizer --mode fast",
        "monkey --run author=alice",
        "https://host:8443/path?email=user@example.com",
        "redis://host:6379/0",
        "C:\\Users\\admin\\app.exe --version",
    ] {
        assert_eq!(Privacy::redact(safe).0, safe);
    }
    for flag in ["--token", "-Password", "/ApiKey"] {
        let command = format!("tool --secret {flag} {CANARY} --safe keep");
        let safe = Privacy::redact(&command).0;
        assert!(!safe.contains(CANARY));
        assert!(safe.contains("--safe keep"));
    }
}

fn config(collect: bool) -> crystal_agent::Config::Config {
    crystal_agent::Config::Config {
        data_dir: Default::default(),
        json_path: Default::default(),
        log_dir: Default::default(),
        fallback_log_dirs: vec![],
        log_min_free_bytes: 0,
        events_file: Default::default(),
        event_groups: vec![],
        snapshot_every: std::time::Duration::from_secs(30),
        queue_size: 1,
        collect_command_line: collect,
        redact_command_line: false,
        raw_retention_days: 14,
        normalized_retention_days: 30,
        resolved_retention_days: 90,
        track_medium: true,
    }
}

fn event_xml(body: &str, id: i64) -> String {
    format!(
        "<Event><System><Provider Name=\"Sysmon\"/><EventID>1</EventID><EventRecordID>{id}</EventRecordID><Channel>Sysmon</Channel><Computer>token</Computer><TimeCreated SystemTime=\"2026-11-27T00:00:00Z\"/></System><EventData><Data Name=\"ProcessId\">42</Data><Data Name=\"TargetUserName\">secret</Data>{body}</EventData><UserData><Custom><A>token</A><B>42</B></Custom></UserData></Event>"
    )
}

#[test]
fn round3_f06_xml_matrix_at_persistence_sinks() {
    use crystal_agent::{Model::PersistInput, Repository::LogArchive, Store::FileLogArchive};
    let mut count = 0;
    for collect in [false, true] {
        let cfg = config(collect);
        let policy = cfg.privacy_policy();
        let dir = std::env::temp_dir().join(format!("crystal-v3-xml-{}", uuid::Uuid::new_v4()));
        let path = dir.join("state.json");
        let mut store = JsonStore::open_with_policy(&path, policy).unwrap();
        let mut archive =
            FileLogArchive::new(dir.join("logs"), vec![], 0).with_privacy_policy(policy);
        let mut id = 0;
        for field in ["Data Name=\"Other\"", "Message"] {
            for nesting in 0..3 {
                for position in 0..3 {
                    for encoding in 0..3 {
                        id += 1;
                        let encoded = match encoding {
                            0 => CANARY.to_owned(),
                            1 => format!("<![CDATA[{CANARY}]]>"),
                            _ => CANARY
                                .chars()
                                .map(|ch| format!("&#{};", ch as u32))
                                .collect(),
                        };
                        let mut children = format!(
                            "<Password>{encoded}</Password><Token>{encoded}</Token><ApiKey>{encoded}</ApiKey><CommandLine>VISIBLE_COMMAND --token={encoded}</CommandLine><ParentCommandLine>VISIBLE_COMMAND --password={encoded}</ParentCommandLine><span Password=\"{CANARY}\" CommandLine=\"VISIBLE_COMMAND\" ParentCommandLine=\"VISIBLE_COMMAND\" label=\"keep\">safe</span>"
                        );
                        for _ in 0..nesting {
                            children = format!("<Wrapper>{children}</Wrapper>");
                        }
                        let split =
                            format!("pass<b>word</b>=first<fragment>{encoded}</fragment>last ");
                        let body = match position {
                            0 => format!("token=A {children} {split}"),
                            1 => format!("{children} token=A {split}"),
                            _ => format!("{split} {children} token=A {children}"),
                        };
                        let end = field.split_whitespace().next().unwrap();
                        let command = format!(
                            "tool --user secret --token {CANARY} --_DB_PASSWORD={CANARY} --__API_KEY={CANARY} --2FA_TOKEN={CANARY} --session_cookie={CANARY} --storage_account_key={CANARY} --hmac_signature={CANARY} --http_authorization={CANARY} --safe keep"
                        );
                        let xml = event_xml(
                            &format!(
                                "<{field}>{body}</{end}><Data Name=\"CommandLine\">{command}</Data>"
                            ),
                            id,
                        );
                        let safe = policy.xml(&xml, 0).unwrap();
                        assert!(!safe.contains(CANARY), "XML matrix leak: {count}");
                        assert!(collect || !safe.contains("VISIBLE_COMMAND"));
                        assert_eq!(policy.xml(&safe, 0).unwrap(), safe);
                        for preserved in [
                            "<System>",
                            "<EventData>",
                            "<UserData>",
                            "<Computer>token</Computer>",
                            "<Data Name=\"ProcessId\">42</Data>",
                            "<Data Name=\"TargetUserName\">secret</Data>",
                            "<Custom><A>token</A><B>42</B></Custom>",
                            "label=\"keep\"",
                        ] {
                            assert!(safe.contains(preserved), "XML boundary lost: {count}");
                        }
                        let raw = RawEnvelope {
                            event_id: format!("v3-{id}"),
                            agent_id: "synthetic".into(),
                            source: "Sysmon".into(),
                            source_event_key: format!("Sysmon|{id}"),
                            xml: Some(xml),
                            ..Default::default()
                        };
                        let normalized = crystal_agent::Normalize::normalize(&raw, &cfg).unwrap();
                        assert_eq!(normalized.secret_indicator, collect);
                        assert_eq!(normalized.event_id, raw.event_id);
                        assert_eq!(normalized.windows.as_ref().unwrap().record_id, id);
                        assert_eq!(normalized.process.as_ref().unwrap().pid, 42);
                        let input = PersistInput {
                            normalized,
                            ..Default::default()
                        };
                        assert!(!serde_json::to_string(&input).unwrap().contains(CANARY));
                        archive.append(&input).unwrap();
                        store
                            .commit_event(raw, input, Some(("Sysmon".into(), id)), true)
                            .unwrap();
                        let doc: serde_json::Value =
                            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                        assert_eq!(
                            doc["raw_events"].as_array().unwrap().last().unwrap()["envelope"]["xml"],
                            safe
                        );
                        assert_eq!(store.checkpoint("Sysmon"), id);
                        count += 1;
                    }
                }
            }
        }
        let state = fs::read_to_string(&path).unwrap();
        let logs = fs::read_to_string(dir.join("logs/Sysmon.log")).unwrap();
        for bytes in [&state, &logs] {
            assert!(!bytes.contains(CANARY));
            assert!(collect || !bytes.contains("VISIBLE_COMMAND"));
        }
        // Force atomic replacement failure; inspect the actual synced temporary.
        fs::rename(&path, dir.join("prior.json")).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(store.save_checkpoint("temporary", 1).is_err());
        let temporary = fs::read_to_string(dir.join("state.json.tmp")).unwrap();
        assert!(!temporary.contains(CANARY));
        assert!(collect || !temporary.contains("VISIBLE_COMMAND"));
        let temp_doc: serde_json::Value = serde_json::from_str(&temporary).unwrap();
        let main_doc: serde_json::Value = serde_json::from_str(&state).unwrap();
        assert_eq!(temp_doc["raw_events"], main_doc["raw_events"]);
        assert_eq!(temp_doc["analyzed_events"], main_doc["analyzed_events"]);
        assert!(store.save_checkpoint("temporary", 2).is_err());
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }
    assert_eq!(count, 108);
}

#[test]
fn round3_f08_context_and_strict_carriers() {
    let policy = PrivacyPolicy {
        collect_command_line: true,
    };
    for text in [
        "[2026-11-27] service started",
        "[1234] worker started",
        "[-1] flag",
        "[null-device] ok",
        "[ 1234 ] worker started",
        "[ -1 ] flag",
        "prefix { \"safe\": [1, 2] } suffix",
        "[::1]",
        "[fe80::1%12]:443",
        "[System.Convert]::FromBase64String('abc')",
        "{ param($x) Get-Process }",
        "[int]$x = -1",
        "[System.Collections.Generic.Dictionary[string,int]]::new()",
    ] {
        let value = json!({"text":text});
        assert_eq!(policy.sanitize(&value).unwrap(), value);
        let protected = policy
            .sanitize(&json!({"text":format!("{text} --token={CANARY}")}))
            .unwrap();
        assert!(!protected.to_string().contains(CANARY));
    }
    for text in [
        format!("{{\"session_cookie\":\"{CANARY}\"}}"),
        format!("[1234] details {{\"http_authorization\":\"{CANARY}\"}} completed"),
        format!("[2026-11-27] [{{\"Password\":\"{CANARY}\"}}]"),
        format!("<Message><Token>{CANARY}</Token></Message>"),
        format!("[1234] details <Message><Token>{CANARY}</Token></Message> completed"),
        format!("tool --token=[\"{CANARY}\", \"{CANARY}\"] --safe keep"),
        format!("password={{\"value\":\"{CANARY}\"}} --safe keep"),
        format!("password=<Value>{CANARY}</Value> --safe keep"),
        format!("password=prefix[1234]{CANARY} --safe keep"),
        format!("tool --token 'prefix [1234] {CANARY}' --safe keep"),
        format!("https://user:prefix[1234]{CANARY}@host/path"),
    ] {
        let safe = policy.sanitize(&json!({"text":text})).unwrap();
        assert!(!safe.to_string().contains(CANARY));
        assert_eq!(policy.sanitize(&safe).unwrap(), safe);
    }
    for text in [
        "{\"token\":\"broken",
        "[1234] {\"token\":",
        "[{\"token\":",
        "[1,]",
        "<Message>password=broken",
    ] {
        assert!(policy.sanitize(&json!({"text":text})).is_err());
    }
    for value in [
        json!({"xml":42}),
        json!({"xml":"[1234] worker started"}),
        json!({"xml":"<Event>"}),
        json!({"payload":"[1234] worker started"}),
        json!({"payload":"{\"token\":"}),
        json!({"payload":42}),
    ] {
        assert!(policy.sanitize(&value).is_err());
    }
}

#[test]
fn round3_f08_text_persistence_and_rejected_checkpoints() {
    use crystal_agent::{Model::PersistInput, Repository::LogArchive, Store::FileLogArchive};
    let cfg = config(true);
    let policy = cfg.privacy_policy();
    let dir = std::env::temp_dir().join(format!("crystal-v3-text-{}", uuid::Uuid::new_v4()));
    let path = dir.join("state.json");
    let mut store = JsonStore::open_with_policy(&path, policy).unwrap();
    let mut archive = FileLogArchive::new(dir.join("logs"), vec![], 0).with_privacy_policy(policy);
    for (index, text) in [
        "[2026-11-27] service started",
        "[1234] worker started",
        "[-1] flag",
        "[null-device] ok",
        "[::1]",
        "[fe80::1%12]:443",
        "[int]$x = -1",
    ]
    .into_iter()
    .enumerate()
    {
        let id = index as i64 + 1;
        let raw = RawEnvelope {
            event_id: format!("text-{id}"),
            agent_id: "synthetic".into(),
            source: "Sysmon".into(),
            source_event_key: format!("Sysmon|{id}"),
            xml: Some(event_xml(
                &format!("<Data Name=\"CommandLine\">{text}</Data>"),
                id,
            )),
            ..Default::default()
        };
        let normalized = crystal_agent::Normalize::normalize(&raw, &cfg).unwrap();
        assert_eq!(normalized.event_id, raw.event_id);
        assert_eq!(
            normalized.process.as_ref().unwrap().command_line.as_deref(),
            Some(text)
        );
        let input = PersistInput {
            normalized,
            ..Default::default()
        };
        archive.append(&input).unwrap();
        store
            .commit_event(raw, input, Some(("Sysmon".into(), id)), true)
            .unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(
            doc["analyzed_events"][index]["data"]["normalized"]["process"]["command_line"],
            text
        );
    }
    let before = fs::read(&path).unwrap();
    let logs = fs::read(dir.join("logs/Sysmon.log")).unwrap();
    for value in ["[1234] {\"token\":", "<Message>password=broken"] {
        let raw = RawEnvelope {
            source_event_key: "Sysmon|99".into(),
            payload: Some(json!(value)),
            ..Default::default()
        };
        assert!(crystal_agent::Normalize::normalize(&raw, &cfg).is_err());
        assert!(
            store
                .commit_event(raw, Default::default(), Some(("Sysmon".into(), 99)), true)
                .is_err()
        );
        let mut input = PersistInput::default();
        input.normalized.source = value.into();
        assert!(archive.append(&input).is_err());
        assert_eq!(store.checkpoint("Sysmon"), 7);
        assert!(fs::read(&path).unwrap() == before);
        assert!(fs::read(dir.join("logs/Sysmon.log")).unwrap() == logs);
        assert_eq!(store.stats().raw_count, 7);
        assert!(!dir.join("state.json.tmp").exists());
    }
    store.save_checkpoint("healthy", 1).unwrap();
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

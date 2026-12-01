use crystal_agent::Privacy::PrivacyPolicy;
use serde_json::json;

const CANARY: &str = "LIVE_SYNTHETIC_SECRET";

fn cli_json(json: &str) -> String {
    let mut out = String::new();
    let mut slashes = 0;
    for ch in json.chars() {
        if ch == '\\' {
            slashes += 1;
            continue;
        }
        out.push_str(&"\\".repeat(if ch == '"' { 2 * slashes + 1 } else { slashes }));
        out.push(ch);
        slashes = 0;
    }
    out.push_str(&"\\".repeat(slashes));
    out
}

#[test]
fn live_cli_escaped_json_matrix() {
    for plain in [
        r#"{"key":"value"}"#.to_owned(),
        r#"[{"path":"C:\\Dự Án\\file.txt","quote":"say \"hi\" 🦀"}]"#.to_owned(),
        format!(
            r#"{{"to\u006ben":"{CANARY}","nested":[{{"password":"{CANARY}"}}],"header":"Bearer {CANARY}"}}"#
        ),
        format!(r#"[1,{{"TOKEN":"{CANARY}"}},[{{"safe":"keep"}}]]"#),
    ] {
        for quoted in [false, true] {
            let carrier = cli_json(&plain);
            let arg = if quoted {
                format!("\"{carrier}\"")
            } else {
                carrier
            };
            let text = format!("tool --data {arg} --safe keep");
            for collect in [false, true] {
                let policy = PrivacyPolicy {
                    collect_command_line: collect,
                };
                let input = json!({"text":text,"CommandLine":text,"ParentCommandLine":text});
                let safe = policy.sanitize(&input).unwrap();
                assert!(!safe.to_string().contains(CANARY));
                assert!(safe["text"].as_str().unwrap().ends_with(" --safe keep"));
                if !plain.contains(CANARY) {
                    assert_eq!(safe["text"], text);
                }
                assert_eq!(policy.sanitize(&safe).unwrap(), safe);
                assert_eq!(safe.get("CommandLine").is_some(), collect);
                for field in ["CommandLine", "ParentCommandLine"] {
                    let xml = format!(
                        "<Event><EventData><Data Name=\"{field}\">{}</Data></EventData></Event>",
                        quick_xml::escape::escape(&text)
                    );
                    let safe = policy.xml(&xml, 0).unwrap();
                    assert!(!safe.contains(CANARY));
                    assert_eq!(policy.xml(&safe, 0).unwrap(), safe);
                    assert_eq!(safe.contains("--safe keep"), collect);
                }
            }
        }
    }
}

#[test]
fn live_cli_escaped_json_malformed() {
    let policy = PrivacyPolicy {
        collect_command_line: true,
    };
    let complete = cli_json(r#"{"token":"synthetic"}"#);
    for text in [
        format!("tool \"{complete} --safe keep"),
        format!("tool {complete}garbage"),
    ] {
        assert!(policy.sanitize(&json!({"text":text})).is_err());
    }
    for plain in [
        r#"{"token":"unterminated"#,
        r#"[{"token":}]"#,
        r#"{"to\u006ben" "secret"}"#,
        r#"{"token":"x"}}"#,
    ] {
        let escaped = cli_json(plain);
        assert!(
            policy
                .sanitize(&json!({"text":format!("tool {escaped} --safe keep")}))
                .is_err()
        );
        assert!(policy.sanitize(&json!({"payload":escaped})).is_err());
    }
}

#[test]
fn live_cli_escaped_json_persistence() {
    use crystal_agent::{
        Config::Config,
        Model::{PersistInput, RawEnvelope},
        Repository::LogArchive,
        Store::{FileLogArchive, JsonStore},
    };
    for collect in [false, true] {
        let root = std::env::temp_dir().join(format!("crystal-live-v2-{}", uuid::Uuid::new_v4()));
        let cfg = Config {
            data_dir: root.clone(),
            json_path: root.join("state.json"),
            log_dir: root.join("logs"),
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
        };
        let mut store = JsonStore::open_with_policy(&cfg.json_path, cfg.privacy_policy()).unwrap();
        let mut archive = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0)
            .with_privacy_policy(cfg.privacy_policy());
        let command = format!(
            "tool --data {} --safe keep",
            cli_json(&format!(
                r#"{{"to\u006ben":"{CANARY}","path":"C:\\safe\\"}}"#
            ))
        );
        let command = quick_xml::escape::escape(&command);
        let raw = RawEnvelope {
            event_id: "synthetic-cli-1".into(),
            agent_id: "synthetic".into(),
            source: "Sysmon".into(),
            source_event_key: "Sysmon|1".into(),
            xml: Some(format!(
                "<Event><System><Provider Name=\"Sysmon\"/><Channel>Sysmon</Channel><EventID>1</EventID><EventRecordID>1</EventRecordID></System><EventData><Data Name=\"CommandLine\">{command}</Data><Data Name=\"ParentCommandLine\">{command}</Data></EventData></Event>"
            )),
            ..Default::default()
        };
        let normalized = crystal_agent::Normalize::normalize(&raw, &cfg).unwrap();
        assert_eq!(normalized.event_id, raw.event_id);
        assert_eq!(normalized.windows.as_ref().unwrap().record_id, 1);
        assert!(!serde_json::to_string(&normalized).unwrap().contains(CANARY));
        let input = PersistInput {
            normalized,
            ..Default::default()
        };
        archive.append(&input).unwrap();
        store
            .commit_event(raw.clone(), input, Some(("Sysmon".into(), 1)), true)
            .unwrap();
        let mut invalid = raw;
        invalid.event_id = "synthetic-cli-2".into();
        invalid.payload = Some(json!("{bad structural carrier"));
        assert!(
            store
                .commit_event(
                    invalid,
                    PersistInput::default(),
                    Some(("Sysmon".into(), 2)),
                    true
                )
                .is_err()
        );
        assert_eq!(store.checkpoint("Sysmon"), 1);
        drop(store);
        fn scan(dir: &std::path::Path) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    scan(&path);
                } else {
                    assert!(
                        !String::from_utf8_lossy(&std::fs::read(path).unwrap()).contains(CANARY)
                    );
                }
            }
        }
        scan(&root);
        std::fs::remove_dir_all(root).unwrap();
    }
}
const BLOCKS: &[&str] = &[
    "try { [Console]::OutputEncoding=[System.Text.Encoding]::UTF8 } catch {}",
    "{ [System.IO.File]::Exists('safe.txt') }",
    "{ \"safe message\"; Write-Output 'keep' }",
    r#"{ "C:\safe\file.txt"; "C:\safe\" }"#,
    r#"{ "safe `"quoted`" text" }"#,
    "{ { [Some.Namespace.Type]::Method() }; & { \"keep\" } }",
];

#[test]
fn live_powershell_blocks_preserve_safe_text() {
    let policy = PrivacyPolicy {
        collect_command_line: true,
    };
    for block in BLOCKS {
        for text in [
            block.to_string(),
            format!("powershell.exe -Command \"{block}\" --safe keep"),
        ] {
            let input = json!({"text":text});
            assert_eq!(policy.sanitize(&input).unwrap(), input);
            for field in ["CommandLine", "ParentCommandLine"] {
                let xml = format!(
                    "<Event><EventData><Data Name=\"{field}\">{}</Data></EventData></Event>",
                    quick_xml::escape::escape(&text)
                );
                assert_eq!(policy.xml(&xml, 0).unwrap(), xml);
            }
        }
    }
}

#[test]
fn live_powershell_secrets_and_structures() {
    let policy = PrivacyPolicy {
        collect_command_line: true,
    };
    for block in BLOCKS {
        for secret in [
            format!("{{ $token='{CANARY}' }}"),
            format!("{{ [Some.Type]::Method(); $password = {{ $nested = '{CANARY}' }} }}"),
            format!("{{ \"Authorization: Bearer {CANARY}\" }}"),
            format!(r#"{{"nested":{{"token":"{CANARY}"}}}}"#),
            format!("<Root><Token>{CANARY}</Token></Root>"),
        ] {
            let text = format!("{block}; {secret} --safe keep");
            let safe = policy.sanitize(&json!({"text":text})).unwrap();
            assert!(!safe.to_string().contains(CANARY));
            assert!(safe["text"].as_str().unwrap().ends_with(" --safe keep"));
            assert_eq!(policy.sanitize(&safe).unwrap(), safe);
            for field in ["CommandLine", "ParentCommandLine"] {
                let xml = format!(
                    "<Event><EventData><Data Name=\"{field}\">{}</Data></EventData></Event>",
                    quick_xml::escape::escape(&text)
                );
                let safe = policy.xml(&xml, 0).unwrap();
                assert!(!safe.contains(CANARY));
                assert_eq!(policy.xml(&safe, 0).unwrap(), safe);
            }
        }
    }
}

#[test]
fn live_powershell_malformed_carriers_still_closed() {
    let policy = PrivacyPolicy {
        collect_command_line: true,
    };
    for text in [
        "{ [Some.Type]::Method() }",
        "{\"token\":",
        "[1,]",
        "<Event><Data>",
    ] {
        assert!(policy.sanitize(&json!({"payload":text})).is_err());
        assert!(policy.sanitize(&json!({"xml":text})).is_err());
    }
    for malformed in [
        r#"{"to\u006ben" "LIVE_SYNTHETIC_SECRET"}"#,
        "{\"to\\u006ben\"\n \"LIVE_SYNTHETIC_SECRET\"}",
        "{\"token\":\"LIVE_SYNTHETIC_SECRET",
        "[{\"token\":",
        "<Token>LIVE_SYNTHETIC_SECRET",
        "{\"unterminated",
    ] {
        assert!(policy.sanitize(&json!({"text":format!("try {{ [Some.Type]::Method() }} catch {{}}; {malformed}")})).is_err());
    }
}

#[test]
fn live_cli_non_json_boundaries() {
    for probe in [
        r"[\r\n]",
        r"[\s\S]",
        r"[0-9\s]",
        r"[\??\C:\safe]",
        r"{ \server\share }",
    ] {
        let policy = PrivacyPolicy {
            collect_command_line: true,
        };
        let text = format!("tool {probe} --token {CANARY}");
        let safe = policy.sanitize(&json!({"text":text})).unwrap();
        assert!(safe["text"].as_str().unwrap().contains(probe));
        assert!(!safe.to_string().contains(CANARY));
    }
}

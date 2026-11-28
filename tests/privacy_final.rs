use crystal_agent::Privacy::{self, PrivacyPolicy};
use serde_json::json;

const CANARY: &str = "R2_FINAL_SYNTHETIC_SECRET";

const WINDOWS_TEXT: &[&str] = &[
    "cmd.exe /c sort < in.txt > out.txt",
    "cmd.exe /c type a.txt < in.txt && set x=1",
    "powershell.exe -Command \"if ($a < $b) { $x = 1 }\"",
    "<unknown> (SID)",
    "user=<unknown> domain=WORKGROUP",
    "cmd.exe /c sort <in.txt >out.txt",
    "cmd.exe /c echo safe >> out.txt 2>&1",
    "if (1<2 && 3>2) { echo safe }",
    "<NULL> ordinary text x=1",
    "<placeholder> ordinary text x=1",
];

#[test]
fn final_f10_mid_string_bearer() {
    let mut leaks = 0;
    for text in [
        format!("curl -H \"Bearer {CANARY}\" https://example.com"),
        format!("curl -H \"X-Custom-Auth: Bearer {CANARY}\" https://example.com"),
        format!("request failed with Bearer {CANARY} at edge"),
    ] {
        let (safe, found) = Privacy::redact(&text);
        leaks += usize::from(!found || safe.contains(CANARY));
    }
    assert_eq!(leaks, 0, "mid-string Bearer leaks");
    for delimiter in [" ", "\"", "'", ":", ";", ",", "(", "[", "{", "=", "|", "&"] {
        for prefix in ["", "-", "/"] {
            let text = format!("prefix{delimiter}Bearer {prefix}{CANARY} --safe keep");
            let (safe, found) = Privacy::redact(&text);
            assert!(found && !safe.contains(CANARY));
            assert!(safe.ends_with(" --safe keep"));
            assert_eq!(Privacy::redact(&safe).0, safe);
        }
    }
}

#[test]
fn final_f10_authorization_prefixes() {
    let mut leaks = 0;
    for scheme in ["Bearer", "Basic"] {
        for prefix in ["-", "/"] {
            let text = format!("Authorization: {scheme} {prefix}{CANARY}");
            let (safe, found) = Privacy::redact(&text);
            leaks += usize::from(!found || safe.contains(CANARY));
        }
    }
    assert_eq!(leaks, 0, "Authorization credential prefix leaks");
}

#[test]
fn final_f10_quoted_headers_preserve_neighbors() {
    for quote in ['\"', '\''] {
        for header in [
            "Bearer",
            "X-Custom-Auth: Bearer",
            "Authorization: Bearer",
            "Proxy-Authorization: Basic",
            "X-Api-Key:",
        ] {
            let text = format!(
                "curl --before keep -H {quote}{header} {CANARY}{quote} --safe keep https://example.com"
            );
            let (safe, found) = Privacy::redact(&text);
            assert!(found && !safe.contains(CANARY), "header leak: {header}");
            assert!(safe.starts_with("curl --before keep -H "));
            assert!(
                safe.ends_with(&format!("{quote} --safe keep https://example.com")),
                "header swallowed neighboring arguments: {header}"
            );
            assert_eq!(Privacy::redact(&safe).0, safe);
        }
    }
}

#[test]
fn final_f11_windows_text_is_not_xml() {
    let policy = PrivacyPolicy {
        collect_command_line: true,
    };
    let mut rejected = 0;
    for text in WINDOWS_TEXT {
        let value = json!({"text": text});
        rejected += usize::from(policy.sanitize(&value).as_ref() != Ok(&value));
    }
    assert_eq!(rejected, 0, "ordinary Windows text rejected or changed");
}

#[test]
fn final_f10_authorization_context_and_cli_context() {
    let policy = PrivacyPolicy {
        collect_command_line: true,
    };
    for header in [
        "Authorization:",
        "Proxy-Authorization:",
        "Authorization",
        "--Authorization",
    ] {
        for scheme in ["Bearer", "Basic", "bEaReR", "bAsIc"] {
            for prefix in ["", "-", "/", "--"] {
                for quote in ["", "\"", "'"] {
                    let text = format!(
                        "tool --before keep {quote}{header} {scheme} {prefix}{CANARY}{quote} --safe keep"
                    );
                    let (safe, found) = Privacy::redact(&text);
                    assert!(found && !safe.contains(CANARY));
                    assert!(safe.starts_with("tool --before keep "));
                    assert!(safe.ends_with(&format!("{quote} --safe keep")));
                    assert_eq!(Privacy::redact(&safe).0, safe);
                    let value = json!({"text": text});
                    let protected = policy.sanitize(&value).unwrap();
                    assert_eq!(protected["text"], safe);
                    assert_eq!(policy.sanitize(&protected).unwrap(), protected);
                }
            }
        }
    }
    for text in [
        "tool --password --help --token /help --safe keep",
        "tool --bearer --help --safe keep",
        "request Bearer --help --safe keep",
        "tool --user secret --label token --mode pwd --safe keep",
        "powershell.exe -Command Get-Credential -UserName admin",
        "bash -c 'pwd /tmp'",
        "prefixBearer ordinary text",
        "https://example.com/Bearer ordinary text",
    ] {
        assert_eq!(Privacy::redact(text), (text.to_owned(), false));
    }
    for text in [
        format!("curl -H \"Authorization: Bearer '{CANARY} with spaces'\" --safe keep"),
        format!("curl -H 'Authorization: Basic \"{CANARY} with spaces\"' --safe keep"),
        format!(r#"curl -H "X-Api-Key: {CANARY}\ escaped\ suffix" --safe keep"#),
        format!(r#"tool --password="{CANARY} with \"quoted\" suffix" --safe keep"#),
        format!("request's note --password='{CANARY} with spaces' --safe keep"),
    ] {
        let safe = Privacy::redact(&text).0;
        assert!(
            !safe.contains(CANARY) && !safe.contains("suffix") && !safe.contains("with spaces")
        );
        assert!(safe.ends_with(" --safe keep"));
        assert_eq!(Privacy::redact(&safe).0, safe);
    }
}

#[test]
fn final_f11_embedded_secrets_and_strict_carriers() {
    let policy = PrivacyPolicy {
        collect_command_line: true,
    };
    for prefix in WINDOWS_TEXT {
        for embedded in [
            format!("<Root><Password>{CANARY}</Password></Root>"),
            format!("<Root token=\"{CANARY}\"/>"),
            format!("{{\"Token\":\"{CANARY}\"}}"),
            format!("--token={CANARY}"),
        ] {
            let text = format!("{prefix} {embedded} --safe keep");
            let safe = policy.sanitize(&json!({"text": text})).unwrap();
            let safe_text = safe["text"].as_str().unwrap();
            assert!(safe_text.starts_with(prefix) && safe_text.ends_with(" --safe keep"));
            assert!(!safe_text.contains(CANARY));
            assert_eq!(policy.sanitize(&safe).unwrap(), safe);
        }
    }
    for malformed in [
        "<Root token=\"broken",
        "<Root><Token>broken</Root>",
        "<Message>password=broken",
        "<?xml version=\"1.0\"?><Root>",
        "<!DOCTYPE Root><Root/>",
        "{\"token\":",
    ] {
        assert!(
            policy
                .sanitize(&json!({"text": format!("prefix {malformed}")}))
                .is_err()
        );
    }
    for explicit in [
        json!({"xml": "<unknown> (SID)"}),
        json!({"xml": "cmd.exe /c sort < in.txt > out.txt"}),
        json!({"xml": "<Root>"}),
        json!({"xml": 42}),
        json!({"payload": "<unknown> (SID)"}),
        json!({"payload": "{\"token\":"}),
        json!({"payload": 42}),
    ] {
        assert!(policy.sanitize(&explicit).is_err());
    }
}

#[test]
fn final_f12_marker_boundaries_and_chained_flags() {
    let policy = PrivacyPolicy {
        collect_command_line: true,
    };
    for marker in ["[REDACTED]", "[OMITTED]"] {
        for flags in [
            "--password",
            "-Password /ApiKey",
            "--password --token --secret",
        ] {
            for quote in ["", "\"", "'"] {
                let text = format!("tool {quote}{flags} {marker}{quote} --safe keep {marker}");
                assert_eq!(Privacy::redact(&text).0, text);
                let value = json!({"text":text});
                assert_eq!(policy.sanitize(&value).unwrap(), value);
            }
        }
        for value in [format!("{marker}{CANARY}"), format!("{marker}\\ {CANARY}")] {
            let text = format!("tool --password {value} --safe keep");
            let safe = Privacy::redact(&text).0;
            assert!(!safe.contains(CANARY));
            assert!(safe.ends_with(" --safe keep"));
            assert_eq!(Privacy::redact(&safe).0, safe);
        }
    }
}

#[test]
fn final_f11_windows_events_normalize_and_persist() {
    use crystal_agent::{
        Config::Config,
        Model::{PersistInput, RawEnvelope},
        Repository::{LogArchive, RepositoryReader},
        Store::{FileLogArchive, JsonStore},
    };
    let cfg = Config {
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
    };
    let dir = std::env::temp_dir().join(format!("crystal-r2-final-{}", uuid::Uuid::new_v4()));
    let path = dir.join("state.json");
    let mut store = JsonStore::open_with_policy(&path, cfg.privacy_policy()).unwrap();
    let mut archive =
        FileLogArchive::new(dir.join("logs"), vec![], 0).with_privacy_policy(cfg.privacy_policy());
    let mut count = 0;
    for text in WINDOWS_TEXT {
        for suffix in [
            String::new(),
            format!(" --password --token {CANARY} --safe keep"),
            format!(" -H \"Authorization: Basic /{CANARY}\" --safe keep"),
        ] {
            count += 1;
            let command = format!("{text}{suffix}");
            let expected = Privacy::redact(&command).0;
            let escaped = quick_xml::escape::escape(&command);
            let raw = RawEnvelope {
                event_id: format!("final-{count}"),
                agent_id: "synthetic".into(),
                source: "Sysmon".into(),
                source_event_key: format!("Sysmon|{count}"),
                xml: Some(format!(
                    "<Event><System><Provider Name=\"Sysmon\"/><EventID>1</EventID><EventRecordID>{count}</EventRecordID><Channel>Sysmon</Channel></System><EventData><Data Name=\"ProcessId\">42</Data><Data Name=\"CommandLine\">{escaped}</Data></EventData></Event>"
                )),
                ..Default::default()
            };
            let normalized = crystal_agent::Normalize::normalize(&raw, &cfg).unwrap();
            assert_eq!(
                normalized.process.as_ref().unwrap().command_line.as_deref(),
                Some(expected.as_str())
            );
            assert_eq!(normalized.event_id, raw.event_id);
            assert_eq!(normalized.windows.as_ref().unwrap().record_id, count);
            assert_eq!(normalized.process.as_ref().unwrap().pid, 42);
            assert_eq!(normalized.secret_indicator, !suffix.is_empty());
            let input = PersistInput {
                normalized,
                ..Default::default()
            };
            archive.append(&input).unwrap();
            store
                .commit_event(raw, input, Some(("Sysmon".into(), count)), true)
                .unwrap();
            assert_eq!(store.checkpoint("Sysmon"), count);
            let doc: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            assert_eq!(
                doc["analyzed_events"].as_array().unwrap().last().unwrap()["data"]["normalized"]["process"]
                    ["command_line"],
                expected
            );
        }
    }
    assert_eq!(store.stats().raw_count, count as usize);
    for file in [path, dir.join("logs/Sysmon.log")] {
        assert!(!std::fs::read_to_string(file).unwrap().contains(CANARY));
    }
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn final_f12_valueless_flags_and_markers_are_idempotent() {
    let mut changed = 0;
    for flags in ["--password --token", "-Password /ApiKey"] {
        let text = format!("tool {flags} {CANARY} --safe keep");
        let safe = Privacy::redact(&text).0;
        assert!(!safe.contains(CANARY));
        assert!(safe.ends_with(" --safe keep"));
        changed += usize::from(Privacy::redact(&safe).0 != safe);
    }
    assert_eq!(changed, 0, "second redaction changed valueless flags");
    for marker in ["[REDACTED]", "[OMITTED]"] {
        let text = format!("tool --password {marker} --safe keep");
        assert_eq!(Privacy::redact(&text).0, text);
    }
}

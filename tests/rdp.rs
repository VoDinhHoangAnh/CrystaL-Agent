use crystal_agent::{
    Config::Config,
    Model::*,
    Normalize,
    Repository::LogArchive,
    Service::NetworkLogin::analyze_sessions,
    Store::{FileLogArchive, JsonStore},
};
fn config(root: &std::path::Path) -> Config {
    Config {
        data_dir: root.into(),
        json_path: root.join("state.json"),
        log_dir: root.join("logs"),
        fallback_log_dirs: vec![],
        log_min_free_bytes: 0,
        events_file: "events.yaml".into(),
        event_groups: vec![],
        snapshot_every: std::time::Duration::from_secs(30),
        queue_size: 64,
        collect_command_line: false,
        redact_command_line: true,
        raw_retention_days: 7,
        normalized_retention_days: 30,
        resolved_retention_days: 30,
        track_medium: false,
    }
}
const ACTIVITY: &str = "{12345678-1234-4234-8234-123456789abc}";
fn fixture(code: i64, record: u32, session: u32, activity: bool) -> RawEnvelope {
    let provider = match code {
        1149 => "Microsoft-Windows-TerminalServices-RemoteConnectionManager",
        21..=25 => "Microsoft-Windows-TerminalServices-LocalSessionManager",
        _ => "Microsoft-Windows-Security-Auditing",
    };
    let channel = if provider.ends_with("Auditing") {
        "Security".into()
    } else {
        format!("{provider}/Operational")
    };
    let body=match code {
        1149=>"<UserData><EventXML xmlns=\"Event_NS\"><Param1>用户</Param1><Param2>域</Param2><Param3>::ffff:192.0.2.1</Param3></EventXML></UserData>".into(),
        21..=25=>format!("<UserData><EventXML xmlns=\"Event_NS\"><User>域\\用户</User><SessionID>{session}</SessionID><Address>192.0.2.1</Address></EventXML></UserData>"),
        4778|4779=>"<EventData><Data Name=\"AccountName\">用户</Data><Data Name=\"AccountDomain\">域</Data><Data Name=\"LogonID\">0x123</Data><Data Name=\"SessionName\">RDP-Tcp#6</Data><Data Name=\"ClientAddress\">192.0.2.1</Data></EventData>".into(),
        _=>"<EventData><Data Name=\"TargetUserName\">用户</Data><Data Name=\"LogonType\">10</Data></EventData>".into(),
    };
    let correlation = if activity {
        format!("<Correlation ActivityID=\"{ACTIVITY}\"/>")
    } else {
        String::new()
    };
    RawEnvelope {
        event_id: format!("{channel}:{record}"),
        agent_id: "agent".into(),
        source: channel.clone(),
        source_event_key: format!("v2:generation|{record}"),
        payload: Some(serde_json::json!({"source_generation":"generation"})),
        xml: Some(format!(
            "<Event><System><Provider Name=\"{provider}\"/><EventID>{code}</EventID><EventRecordID>{record}</EventRecordID><TimeCreated SystemTime=\"2026-12-01T00:00:{record:02}Z\"/>{correlation}<Channel>{channel}</Channel><Computer>host</Computer></System>{body}</Event>"
        )),
        ..Default::default()
    }
}
fn normalize(r: &RawEnvelope) -> Normalized {
    Normalize::normalize(r, &config(std::path::Path::new("."))).unwrap()
}
#[test]
fn r7_sources_userdata_and_authentication_only() {
    for (code, expected) in [
        (1149, RdpEvidenceType::AuthenticationObserved),
        (4624, RdpEvidenceType::AuthenticationObserved),
        (4625, RdpEvidenceType::AuthenticationFailure),
        (4778, RdpEvidenceType::Reconnect),
        (4779, RdpEvidenceType::Disconnect),
        (21, RdpEvidenceType::SessionLogon),
        (22, RdpEvidenceType::ShellStart),
        (23, RdpEvidenceType::Logoff),
        (24, RdpEvidenceType::Disconnect),
        (25, RdpEvidenceType::Reconnect),
    ] {
        let r = fixture(code, 1, 3, false);
        let n = normalize(&r);
        let f = n.rdp.as_ref().unwrap();
        assert_eq!(f.evidence, expected);
        assert!(f.account.as_ref().unwrap().contains("用户"));
        let a = analyze_sessions([n].iter());
        assert_eq!(a.sessions.len(), 1);
        assert!(a.sessions[0].anchor_event_id.is_none());
        assert_eq!(a.sessions[0].desktop_observed, code == 22);
        let mut invalid = r.clone();
        invalid.xml = Some(
            invalid
                .xml
                .unwrap()
                .replace("Name=\"Microsoft-Windows-", "Name=\"Fake-"),
        );
        assert!(normalize(&invalid).rdp.is_none());
    }
    let r = normalize(&fixture(1149, 1, 3, false));
    assert_eq!(r.rdp.unwrap().source_ip.as_deref(), Some("192.0.2.1"));
}
#[test]
fn r7_complete_out_of_order_and_disconnect_reconnect() {
    let rows: Vec<_> = [(23, 6), (25, 5), (21, 1), (24, 4), (22, 2)]
        .into_iter()
        .map(|(c, r)| normalize(&fixture(c, r, 3, true)))
        .collect();
    let a = analyze_sessions(rows.iter());
    assert_eq!(a.sessions.len(), 1);
    let s = &a.sessions[0];
    assert_eq!(s.evidence.len(), 5);
    assert!(s.desktop_observed);
    assert_eq!(s.last_evidence, RdpEvidenceType::Logoff);
    let rows: Vec<_> = rows
        .into_iter()
        .filter(|e| e.rdp.as_ref().unwrap().evidence != RdpEvidenceType::Logoff)
        .collect();
    let a = analyze_sessions(rows.iter());
    assert_eq!(a.sessions[0].last_evidence, RdpEvidenceType::Reconnect);
}
#[test]
fn r7_concurrent_reuse_hosts_generations_missing_and_late() {
    let base = normalize(&fixture(21, 1, 3, true));
    let shell = normalize(&fixture(22, 2, 3, true));
    for field in [
        "host",
        "agent",
        "generation",
        "session",
        "activity",
        "missing",
    ] {
        let mut other = shell.clone();
        match field {
            "host" => other.rdp.as_mut().unwrap().reporting_host = Some("other".into()),
            "agent" => other.agent_id = "other".into(),
            "generation" => other.rdp.as_mut().unwrap().source_generation = Some("other".into()),
            "session" => other.rdp.as_mut().unwrap().session_id = Some(4),
            "activity" => {
                other.rdp.as_mut().unwrap().activity_id = Some(uuid::Uuid::new_v4().to_string())
            }
            _ => other.rdp.as_mut().unwrap().activity_id = None,
        }
        let a = analyze_sessions([base.clone(), other].iter());
        assert_eq!(a.sessions.len(), 2);
        assert!(!a.sessions.iter().any(|s| s.evidence.len() > 1));
    }
    let reused = normalize(&fixture(21, 3, 3, true));
    let a = analyze_sessions([base.clone(), shell.clone(), reused].iter());
    assert!(a.sessions.iter().all(|s| s.association == "unresolved"));
    let mut late = shell.clone();
    late.rdp.as_mut().unwrap().timestamp += chrono::Duration::days(2);
    let a = analyze_sessions([base.clone(), late].iter());
    assert_eq!(a.sessions.len(), 2);
    let mut before = shell;
    before.rdp.as_mut().unwrap().timestamp -= chrono::Duration::days(1);
    let a = analyze_sessions([base, before].iter());
    assert_eq!(a.sessions.len(), 2);
    let mut r = fixture(21, 1, 3, false);
    r.xml = Some(
        r.xml
            .unwrap()
            .replace("<User>域\\用户</User>", "")
            .replace("<Address>192.0.2.1</Address>", ""),
    );
    let n = normalize(&r);
    assert!(n.rdp.as_ref().unwrap().account.is_none());
    assert!(n.rdp.as_ref().unwrap().source_ip.is_none());
}
#[test]
fn r7_restart_replay_privacy_and_bounds() {
    let root = std::env::temp_dir().join(format!("r7-{}", uuid::Uuid::new_v4()));
    let cfg = config(&root);
    for _ in 0..2 {
        let mut store = JsonStore::open(&cfg.json_path).unwrap();
        let mut archive = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0);
        for (code, record) in [(21, 1), (22, 2), (24, 3), (25, 4), (23, 5)] {
            let mut raw = fixture(code, record, 3, true);
            raw.xml = Some(raw.xml.unwrap().replace("域\\用户", "--token RDP_CANARY"));
            let n = Normalize::normalize(&raw, &cfg).unwrap();
            let input = PersistInput {
                normalized: n,
                ..Default::default()
            };
            archive.append(&input).unwrap();
            store.commit_event(raw, input, None, true).unwrap();
        }
        let analysis = store.rdp_sessions();
        assert_eq!(analysis.sessions.len(), 1);
        assert_eq!(analysis.sessions[0].evidence.len(), 5);
        assert!(
            !serde_json::to_string(&analysis)
                .unwrap()
                .contains("RDP_CANARY")
        );
    }
    assert_eq!(
        std::fs::read_to_string(cfg.log_dir.join("Auth.log"))
            .unwrap()
            .lines()
            .count(),
        5
    );
    for p in [cfg.json_path, cfg.log_dir.join("Auth.log")] {
        assert!(!std::fs::read_to_string(p).unwrap().contains("RDP_CANARY"));
    }
    fn scan(path: &std::path::Path) {
        for entry in std::fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                scan(&path);
            } else {
                assert!(
                    !String::from_utf8_lossy(&std::fs::read(path).unwrap()).contains("RDP_CANARY")
                );
            }
        }
    }
    scan(&root);
    std::fs::remove_dir_all(root).unwrap();
    let base = normalize(&fixture(1149, 1, 3, false));
    let rows: Vec<_> = (0..4100)
        .map(|i| {
            let mut e = base.clone();
            e.event_id = i.to_string();
            e.source_event_key = i.to_string();
            e
        })
        .collect();
    let a = analyze_sessions(rows.iter());
    assert!(a.truncated);
    assert_eq!(a.sessions.len(), 4096);
}

#[cfg(windows)]
#[test]
fn r7_real_source_envelope_generation_and_configuration() {
    use crystal_agent::Collector::source;
    let mut rows = vec![];
    for (code, record) in [(21, 1), (22, 2), (24, 3), (25, 4), (23, 5)] {
        let raw = fixture(code, record, 3, true);
        let collected = source::envelope(
            raw.xml.unwrap(),
            &raw.source,
            &[code as u32],
            "actual-generation",
            "agent",
        )
        .unwrap();
        rows.push(normalize(&collected));
    }
    assert_ne!(
        rows[0].source_event_key.split('|').next(),
        rows[1].source_event_key.split('|').next()
    );
    let analysis = analyze_sessions(rows.iter());
    assert_eq!(analysis.sessions.len(), 1);
    assert_eq!(analysis.sessions[0].evidence.len(), 5);
    for code in [1149, 4778, 4779] {
        let raw = fixture(code, 1, 3, false);
        assert!(
            source::envelope(
                raw.xml.clone().unwrap(),
                &raw.source,
                &[code as u32],
                "g",
                "a"
            )
            .is_ok()
        );
        assert!(source::envelope(raw.xml.unwrap(), "System", &[code as u32], "g", "a").is_err());
    }
}

#[test]
fn r7_eventdata_templates_invalid_metadata_and_read_only_restore() {
    let raw = fixture(21, 1, 3, true);
    let userdata = normalize(&raw);
    let mut event_data = raw.clone();
    let start = event_data.xml.as_ref().unwrap().find("<UserData>").unwrap();
    let replacement = "<EventData><Data Name=\"User\">域\\用户</Data><Data Name=\"SessionID\">3</Data><Data Name=\"Address\">192.0.2.1</Data></EventData></Event>";
    event_data.xml = Some(format!(
        "{}{replacement}",
        &event_data.xml.unwrap()[..start]
    ));
    assert_eq!(
        serde_json::to_value(userdata.rdp).unwrap(),
        serde_json::to_value(normalize(&event_data).rdp).unwrap()
    );
    for (from, to) in [
        ("2026-12-01T00:00:01Z", "invalid"),
        ("1</EventRecordID>", "0</EventRecordID>"),
    ] {
        let mut bad = raw.clone();
        bad.xml = Some(bad.xml.unwrap().replace(from, to));
        assert!(Normalize::normalize(&bad, &config(std::path::Path::new("."))).is_err());
    }
    let root = std::env::temp_dir().join(format!("rdp-reader-{}", uuid::Uuid::new_v4()));
    let cfg = config(&root);
    {
        let mut store = JsonStore::open(&cfg.json_path).unwrap();
        let input = PersistInput {
            normalized: normalize(&raw),
            ..Default::default()
        };
        store.commit_event(raw, input, None, true).unwrap();
    }
    let before = std::fs::read(&cfg.json_path).unwrap();
    let snapshot = crystal_agent::Store::JsonSnapshot::open(&cfg.json_path).unwrap();
    assert_eq!(
        crystal_agent::Controller::NetworkLogin::analyze_sessions(&snapshot)
            .sessions
            .len(),
        1
    );
    assert_eq!(std::fs::read(&cfg.json_path).unwrap(), before);
    drop(snapshot);
    std::fs::remove_dir_all(root).unwrap();
}

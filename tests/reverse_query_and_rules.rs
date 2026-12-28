use std::{fs, path::PathBuf, time::Duration};

use chrono::{DateTime, Utc};
use crystal_agent::{
    Config::Config,
    Controller,
    Model::{PersistInput, RawEnvelope},
    ProcessGraph::ProcessGraph,
    Repository::LogArchive,
    Risk::{self, BehaviorEngine, RulePack},
    Store::{
        FileLogArchive, JsonSnapshot, JsonStore, lookup_archived_record, read_suspicious_marks,
    },
};
use uuid::Uuid;

fn test_config(root: &std::path::Path) -> Config {
    Config {
        data_dir: root.to_path_buf(),
        json_path: root.join("pbra.json"),
        log_dir: root.join("logs"),
        fallback_log_dirs: vec![],
        log_min_free_bytes: 0,
        events_file: PathBuf::from("events.yaml"),
        event_groups: vec![],
        snapshot_every: Duration::from_secs(30),
        queue_size: 64,
        collect_command_line: true,
        redact_command_line: true,
        raw_retention_days: 14,
        normalized_retention_days: 30,
        resolved_retention_days: 90,
        track_medium: true,
    }
}

fn ts(sec: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(1_765_000_000 + sec, 0).unwrap()
}

#[test]
fn end_to_end_suspicious_mark_to_reverse_process_trace_and_raw_event_lookup() {
    let dir = std::env::temp_dir().join(format!("crystal-phase6-e2e-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let cfg = test_config(&dir);
    let control_dir = dir.join("archive-control");

    let mut store = JsonStore::open_with_policy(&cfg.json_path, cfg.privacy_policy()).unwrap();
    let mut archive = FileLogArchive::new(cfg.log_dir.clone(), vec![], 0)
        .with_privacy_policy(cfg.privacy_policy())
        .with_control_dir(control_dir.clone());
    let mut graph = ProcessGraph::default();
    let pack = RulePack::load(std::path::Path::new("rules.example.yaml")).unwrap();
    let mut engine = BehaviorEngine::new(pack, 999_999).unwrap();

    let events = vec![
        (
            "ev-root",
            10i64,
            r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID><EventRecordID>1001</EventRecordID><TimeCreated SystemTime="2026-12-11T01:00:00Z"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel></System><EventData><Data Name="UtcTime">2026-12-11 01:00:00.000</Data><Data Name="ProcessGuid">{22222222-2222-2222-2222-222222222222}</Data><Data Name="ProcessId">4820</Data><Data Name="ParentProcessId">1200</Data><Data Name="Image">C:\Users\Public\updater.exe</Data><Data Name="ParentImage">C:\Windows\explorer.exe</Data><Data Name="CommandLine">C:\Users\Public\updater.exe</Data><Data Name="LogonId">0x99a</Data></EventData></Event>"#,
        ),
        (
            "ev-net",
            20i64,
            r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>3</EventID><EventRecordID>1002</EventRecordID><TimeCreated SystemTime="2026-12-11T01:00:10Z"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel></System><EventData><Data Name="UtcTime">2026-12-11 01:00:10.000</Data><Data Name="ProcessGuid">{22222222-2222-2222-2222-222222222222}</Data><Data Name="ProcessId">4820</Data><Data Name="Image">C:\Users\Public\updater.exe</Data><Data Name="Protocol">tcp</Data><Data Name="Initiated">true</Data><Data Name="SourceIp">10.0.0.5</Data><Data Name="SourcePort">51234</Data><Data Name="DestinationIp">198.51.100.77</Data><Data Name="DestinationPort">8443</Data></EventData></Event>"#,
        ),
        (
            "ev-child",
            25i64,
            r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID><EventRecordID>1003</EventRecordID><TimeCreated SystemTime="2026-12-11T01:00:15Z"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel></System><EventData><Data Name="UtcTime">2026-12-11 01:00:15.000</Data><Data Name="ProcessGuid">{33333333-3333-3333-3333-333333333333}</Data><Data Name="ParentProcessGuid">{22222222-2222-2222-2222-222222222222}</Data><Data Name="ProcessId">5104</Data><Data Name="ParentProcessId">4820</Data><Data Name="Image">C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Data><Data Name="ParentImage">C:\Users\Public\updater.exe</Data><Data Name="CommandLine">p^o^w^e^r^s^h^e^l^l -w h -ec SQBFAFgA</Data><Data Name="LogonId">0x99a</Data></EventData></Event>"#,
        ),
    ];

    for (id, sec, xml) in events {
        let raw = RawEnvelope {
            event_id: id.into(),
            agent_id: "host-e2e".into(),
            source: "Microsoft-Windows-Sysmon/Operational".into(),
            source_event_key: format!("Microsoft-Windows-Sysmon/Operational|{id}"),
            event_time: ts(sec),
            observed_at: ts(sec),
            schema_version: 1,
            kind: "winevent".into(),
            xml: Some(xml.into()),
            ..Default::default()
        };
        let norm = crystal_agent::Normalize::normalize(&raw, &cfg).unwrap();
        let res = graph.observe(&norm);
        let out = engine.evaluate_and_commit(&norm, None, &graph, &res);
        let input = PersistInput {
            normalized: norm,
            process_instance_id: res.instance_id,
            parent_process_instance_id: res.parent_id,
            assessment: out.assessment,
            track_process: true,
            track_ip: false,
            ip_key: String::new(),
        };
        archive.append(&input).unwrap();
        if let Some(mark) = &out.suspicious_mark {
            archive.append_suspicious(mark).unwrap();
        }
        store.commit_event(raw, input, None, true).unwrap();
    }
    drop(store);

    // 1. Read Suspicious.log and pick the highest-severity mark.
    let marks = read_suspicious_marks(
        std::slice::from_ref(&cfg.log_dir),
        cfg.privacy_policy(),
        4.0,
        10,
    )
    .unwrap();
    assert!(!marks.is_empty());
    let top = &marks[0];
    assert!(top.suspicious_behavior_score >= 7.0);
    assert_eq!(top.process.pid, 5104);
    assert_eq!(top.process.ppid, 4820);

    // 2. Reverse trace by exact `process_instance_id` with `--raw`.
    let snap = JsonSnapshot::open_with_policy(&cfg.json_path, cfg.privacy_policy()).unwrap();
    let trace =
        Controller::Process::trace_with_options(&snap, &top.process.process_instance_id, true)
            .unwrap();
    assert_eq!(trace.process_tree.len(), 2);
    assert_eq!(trace.events.len(), 3);
    assert_eq!(trace.tcp_flows.len(), 1);
    assert!(
        trace
            .events
            .iter()
            .all(|e| e.raw_status.as_deref() == Some("FOUND") && e.raw.is_some())
    );
    assert!(
        trace
            .events
            .iter()
            .any(|e| !e.findings.is_empty() && e.suspicious_behavior_score.unwrap_or(0.0) >= 7.0)
    );

    // 3. Reverse lookup a single event with context window (±60s) + O(1) archive index lookup.
    let detail = Controller::Process::get_event(&snap, "ev-child", true, 60)
        .unwrap()
        .expect("event must exist");
    assert_eq!(detail.raw_status, "FOUND");
    assert!(detail.raw.is_some());
    assert!(!detail.context_events.is_empty());

    let (hit, archived_json) =
        lookup_archived_record(&control_dir, "ev-child", cfg.privacy_policy())
            .unwrap()
            .expect("reverse.idx must resolve archived record");
    assert_eq!(hit.category, "Sysmon");
    assert_eq!(archived_json["event_id"], "ev-child");

    // 4. Verify replay calibration command against repo testdata/sysmon.
    let replay = Risk::replay_behavior_path(std::path::Path::new("testdata/sysmon"), &cfg).unwrap();
    assert!(replay.events_replayed >= 4);
    assert!(replay.suspicious_marks_emitted >= 1);

    fs::remove_dir_all(dir).unwrap();
}

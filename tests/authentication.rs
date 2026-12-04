use crystal_agent::{
    Config::Config,
    Model::*,
    Normalize,
    Repository::LogArchive,
    Store::{FileLogArchive, JsonStore},
};
fn cfg(root: &std::path::Path) -> Config {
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
fn raw(id: i64, data: &str) -> RawEnvelope {
    RawEnvelope {
        event_id: format!("event-{id}"),
        source: "Security".into(),
        source_event_key: format!("key-{id}"),
        xml: Some(format!(
            r#"<Event><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>{id}</EventID><EventRecordID>{id}</EventRecordID><TimeCreated SystemTime="2026-12-01T12:00:00+07:00"/><Channel>Security</Channel><Computer>host</Computer></System><EventData>{data}</EventData></Event>"#
        )),
        ..Default::default()
    }
}
fn data(key: &str, value: &str) -> String {
    format!(
        "<Data Name=\"{key}\">{}</Data>",
        quick_xml::escape::escape(value)
    )
}
#[test]
fn r8_status_and_lockout_template() {
    let c = cfg(std::path::Path::new("."));
    for status in [" 0X0 ", " 0x0 "] {
        let n = Normalize::normalize(&raw(4776, &data("Status", status)), &c).unwrap();
        assert_eq!(
            n.authentication.unwrap().outcome,
            AuthenticationOutcome::Success
        );
    }
    let n = Normalize::normalize(
        &raw(
            4740,
            &(data("TargetDomainName", "CALLER") + &data("TargetSid", "S-1-5-21-1-2-3-1000")),
        ),
        &c,
    )
    .unwrap();
    let a = n.authentication.unwrap();
    assert_eq!(a.target_domain, None);
    assert_eq!(a.workstation.as_deref(), Some("CALLER"));
}
#[test]
fn r6_supported_ids_and_outcomes() {
    let c = cfg(std::path::Path::new("."));
    for id in [4624, 4625, 4648, 4740, 4768, 4769, 4771, 4776] {
        for status in [None, Some("0x0"), Some("0xc000006d"), Some("invalid")] {
            let n = Normalize::normalize(
                &raw(id, &status.map(|v| data("Status", v)).unwrap_or_default()),
                &c,
            )
            .unwrap();
            let a = n.authentication.unwrap();
            assert_eq!(a.event_code, id);
            assert_eq!(a.timestamp.to_rfc3339(), "2026-12-01T05:00:00+00:00");
            assert_eq!(a.target_account, None);
            assert!(!a.established_network_session);
            let expected = match id {
                4624 => AuthenticationOutcome::Success,
                4625 | 4771 => AuthenticationOutcome::Failure,
                4768 | 4769 | 4776 => match status {
                    Some("0x0") => AuthenticationOutcome::Success,
                    Some("0xc000006d") => AuthenticationOutcome::Failure,
                    _ => AuthenticationOutcome::Unknown,
                },
                _ => AuthenticationOutcome::Unknown,
            };
            assert_eq!(a.outcome, expected);
        }
    }
}
#[test]
fn r6_logon_types_addresses_and_fields() {
    for kind in [2, 3, 5, 7, 8, 9, 10, 11] {
        for (address, expected) in [
            ("192.0.2.1", Some("192.0.2.1")),
            ("::ffff:192.0.2.1", Some("192.0.2.1")),
            ("::1", Some("::1")),
            ("127.0.0.1", Some("127.0.0.1")),
            ("2001:db8::1", Some("2001:db8::1")),
            ("-", None),
            ("::", None),
            ("invalid", None),
        ] {
            let d = data("LogonType", &kind.to_string())
                + &data("IpAddress", address)
                + &data("TargetUserName", "?? Nguy?n")
                + &data("IpPort", "65536")
                + &data("TargetLogonId", "0x123");
            let a = Normalize::normalize(&raw(4624, &d), &cfg(std::path::Path::new(".")))
                .unwrap()
                .authentication
                .unwrap();
            assert_eq!(a.source_ip.as_deref(), expected);
            assert_eq!(a.target_account.as_deref(), Some("?? Nguy?n"));
            assert_eq!(a.source_port, None);
            assert_eq!(a.established_network_session, matches!(kind, 3 | 8 | 10));
            assert_eq!(a.remote_interactive, kind == 10);
        }
    }
}
#[test]
fn r6_source_validation() {
    for (from, to) in [
        ("Security</Channel>", "System</Channel>"),
        ("Security-Auditing", "Fake"),
        ("4624</EventID>", "9999</EventID>"),
    ] {
        let mut r = raw(4624, "");
        r.xml = Some(r.xml.unwrap().replace(from, to));
        assert!(
            Normalize::normalize(&r, &cfg(std::path::Path::new(".")))
                .unwrap()
                .authentication
                .is_none()
        );
    }
    for (from, to) in [
        ("2026-12-01T12:00:00+07:00", "invalid"),
        ("4624</EventRecordID>", "0</EventRecordID>"),
    ] {
        let mut r = raw(4624, "");
        r.xml = Some(r.xml.unwrap().replace(from, to));
        assert!(Normalize::normalize(&r, &cfg(std::path::Path::new("."))).is_err());
    }
}
#[test]
fn r6_restart_dedup_and_privacy() {
    let root = std::env::temp_dir().join(format!("r6-{}", uuid::Uuid::new_v4()));
    let c = cfg(&root);
    let r = raw(
        4624,
        &(data("TargetUserName", "--token AUTH_CANARY") + &data("LogonType", "3")),
    );
    for _ in 0..2 {
        let mut s = JsonStore::open(&c.json_path).unwrap();
        let n = Normalize::normalize(&r, &c).unwrap();
        let input = PersistInput {
            normalized: n,
            ..Default::default()
        };
        let mut a = FileLogArchive::new(c.log_dir.clone(), vec![], 0);
        a.append(&input).unwrap();
        s.commit_event(r.clone(), input, None, true).unwrap();
    }
    let log = std::fs::read_to_string(c.log_dir.join("Auth.log")).unwrap();
    assert_eq!(log.lines().count(), 1);
    for p in [c.json_path, c.log_dir.join("Auth.log")] {
        assert!(!std::fs::read_to_string(p).unwrap().contains("AUTH_CANARY"));
    }
    std::fs::remove_dir_all(root).unwrap();
}

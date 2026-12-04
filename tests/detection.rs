use crystal_agent::{
    Model::*,
    Service::BruteForce::*,
    Store::{JsonSnapshot, JsonStore},
};
fn event(i: usize, second: i64, account: &str) -> Normalized {
    let key = format!("Security|{i}");
    Normalized {
        agent_id: "agent".into(),
        source: "Security".into(),
        source_event_key: key.clone(),
        event_id: key.clone(),
        authentication: Some(AuthenticationFacts {
            source_event_key: key.clone(),
            source_event_id: key,
            event_code: 4625,
            timestamp: chrono::DateTime::from_timestamp(1800000000 + second, 0).unwrap(),
            reporting_host: Some("host".into()),
            target_account: Some(account.into()),
            target_domain: Some("domain".into()),
            source_ip: Some("192.0.2.1".into()),
            logon_type: Some(3),
            outcome: AuthenticationOutcome::Failure,
            ..Default::default()
        }),
        ..Default::default()
    }
}
fn run(events: &[Normalized]) -> DetectionAnalysis {
    analyze(events.iter(), &DetectionConfig::default()).unwrap()
}
#[test]
fn thresholds_boundaries_and_replay() {
    let mut events: Vec<_> = (0..4).map(|i| event(i, i as i64, "用户")).collect();
    assert!(run(&events).findings.is_empty());
    events.push(event(4, 300, "用户"));
    assert_eq!(run(&events).findings.len(), 1);
    let id = run(&events).findings[0].finding.finding_id.clone();
    events.reverse();
    events.push(events[0].clone());
    assert_eq!(run(&events).findings[0].finding.finding_id, id);
    events.retain(|e| e.authentication.as_ref().unwrap().timestamp.timestamp() != 1800000300);
    events.push(event(9, 301, "用户"));
    assert!(run(&events).findings.is_empty());
    events.push(event(10, 302, "用户"));
    events.push(event(11, 302, "用户"));
    assert_eq!(run(&events).findings.len(), 1);
}
#[test]
fn spraying_success_lockout_and_isolation() {
    let events: Vec<_> = (0..10)
        .map(|i| event(i, i as i64, &format!("user{i}")))
        .collect();
    assert_eq!(
        run(&events).findings[0].finding.rule_id,
        "auth_password_spray"
    );
    let mut events: Vec<_> = (0..5).map(|i| event(i, i as i64, "user")).collect();
    let mut success = event(6, 6, "user");
    let a = success.authentication.as_mut().unwrap();
    a.event_code = 4624;
    a.outcome = AuthenticationOutcome::Success;
    events.push(success);
    assert_eq!(run(&events).findings.len(), 2);
    for e in &mut events {
        e.authentication.as_mut().unwrap().target_sid = Some("S-1-5-21-1-2-3-1001".into());
    }
    let mut lockout = events[0].clone();
    let a = lockout.authentication.as_mut().unwrap();
    a.event_code = 4740;
    a.source_event_key = "lockout".into();
    a.timestamp += chrono::Duration::seconds(7);
    a.target_domain = None;
    events.push(lockout);
    assert_eq!(run(&events).findings.len(), 3);
    for field in 0..7 {
        let mut split: Vec<_> = (0..5).map(|i| event(i, i as i64, "user")).collect();
        let a = split[4].authentication.as_mut().unwrap();
        match field {
            0 => a.reporting_host = Some("other".into()),
            1 => a.source_ip = Some("192.0.2.2".into()),
            2 => a.target_domain = Some("other".into()),
            3 => a.logon_type = Some(10),
            4 => a.source_ip = None,
            5 => a.outcome = AuthenticationOutcome::Unknown,
            _ => a.event_code = 4776,
        }
        assert!(run(&split).findings.is_empty());
    }
}
#[test]
fn local_missing_identity_limits_and_privacy() {
    let mut events: Vec<_> = (0..5)
        .map(|i| event(i, i as i64, "password=CanarySecret"))
        .collect();
    for e in &mut events {
        let a = e.authentication.as_mut().unwrap();
        a.source_ip = None;
        a.logon_type = Some(2);
    }
    assert_eq!(run(&events).findings[0].logon_class, "local");
    assert!(
        !serde_json::to_string(&run(&events))
            .unwrap()
            .contains("CanarySecret")
    );
    for e in &mut events {
        e.authentication.as_mut().unwrap().target_domain = None;
    }
    assert!(run(&events).findings.is_empty());
    let mut config = DetectionConfig {
        max_events: 10,
        ..Default::default()
    };
    let events: Vec<_> = (0..30).map(|i| event(i, i as i64, "user")).collect();
    let result = analyze(events.iter(), &config).unwrap();
    assert!(result.truncated);
    assert_eq!(result.retained_events, 10);
    config.failures = 0;
    assert!(analyze(events.iter(), &config).is_err());
}
#[test]
fn committed_restart_and_read_only_findings() {
    let root = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("state.json");
    let mut store = JsonStore::open(&path).unwrap();
    for i in 0..5 {
        let n = event(i, i as i64, "user");
        let raw = RawEnvelope {
            event_id: n.event_id.clone(),
            source: n.source.clone(),
            source_event_key: n.source_event_key.clone(),
            agent_id: n.agent_id.clone(),
            ..Default::default()
        };
        for _ in 0..2 {
            store
                .commit_event(
                    raw.clone(),
                    PersistInput {
                        normalized: n.clone(),
                        ..Default::default()
                    },
                    None,
                    true,
                )
                .unwrap();
        }
    }
    drop(store);
    let before = std::fs::read(&path).unwrap();
    let get = || {
        JsonSnapshot::open(&path)
            .unwrap()
            .authentication_findings(&DetectionConfig::default())
            .unwrap()
    };
    let a = get();
    assert_eq!(a.findings.len(), 1);
    assert_eq!(a.retained_events, 5);
    assert_eq!(
        a.findings[0].finding.finding_id,
        get().findings[0].finding.finding_id
    );
    assert_eq!(before, std::fs::read(&path).unwrap());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn spray_exact_boundary_and_bounded_findings() {
    let mut events: Vec<_> = (0..9).map(|i| event(i, 0, &format!("user{i}"))).collect();
    events.push(event(10, 600, "last"));
    assert_eq!(run(&events).findings.len(), 1);
    events[9].authentication.as_mut().unwrap().timestamp += chrono::Duration::milliseconds(1);
    assert!(run(&events).findings.is_empty());
    let mut events: Vec<_> = (0..5).map(|i| event(i, i as i64, "user")).collect();
    for i in 5..300 {
        let mut n = event(i, i as i64, "user");
        let a = n.authentication.as_mut().unwrap();
        a.event_code = 4624;
        a.outcome = AuthenticationOutcome::Success;
        events.push(n);
    }
    let result = run(&events);
    assert!(result.truncated);
    assert_eq!(result.findings.len(), 256);
}

#[test]
fn redacted_accounts_are_ambiguous_not_one_identity() {
    let events: Vec<_> = (0..5)
        .map(|i| event(i, i as i64, "token=[REDACTED]"))
        .collect();
    assert!(run(&events).findings.is_empty());
}

#[test]
fn spray_does_not_count_sid_and_name_aliases_as_distinct_accounts() {
    let mut events = Vec::new();
    for i in 0..5 {
        let name = event(i, i as i64, &format!("user{i}"));
        let mut sid = event(i + 5, (i + 5) as i64, &format!("user{i}"));
        sid.authentication.as_mut().unwrap().target_sid =
            Some(format!("S-1-5-21-1-2-3-{}", 1000 + i));
        events.extend([name, sid]);
    }
    assert!(run(&events).findings.is_empty());
}

const REAL_SID: &str = "S-1-5-21-1111-2222-3333-1105";
#[test]
fn f01_matching_sid_tolerates_missing_names_but_not_conflicting_domains() {
    let mut events = realistic();
    for e in &mut events {
        let a = e.authentication.as_mut().unwrap();
        a.target_sid = Some(REAL_SID.into());
        a.target_account = None;
        a.target_domain = None;
    }
    events.push(successful());
    assert!(
        run(&events)
            .findings
            .iter()
            .any(|f| f.finding.rule_id == "auth_success_after_failures")
    );
    let a = events[0].authentication.as_mut().unwrap();
    a.target_domain = Some("other".into());
    a.target_account = Some("alice".into());
    assert!(
        !run(&events)
            .findings
            .iter()
            .any(|f| f.finding.rule_id == "auth_success_after_failures")
    );
}
fn realistic() -> Vec<Normalized> {
    (0..5)
        .map(|i| {
            let mut e = event(i, i as i64, "Alice");
            e.authentication.as_mut().unwrap().target_sid = Some("S-1-0-0".into());
            e
        })
        .collect()
}
fn successful() -> Normalized {
    let mut e = event(10, 10, "ALICE");
    let a = e.authentication.as_mut().unwrap();
    a.event_code = 4624;
    a.outcome = AuthenticationOutcome::Success;
    a.target_sid = Some(REAL_SID.into());
    e
}
#[test]
fn f01_null_sid_success_union_conflicts_and_scope() {
    let mut events = realistic();
    events.push(successful());
    let a = run(&events);
    let successes: Vec<_> = a
        .findings
        .iter()
        .filter(|f| f.finding.rule_id == "auth_success_after_failures")
        .collect();
    assert_eq!(successes.len(), 1);
    assert_eq!(successes[0].failure_count, 5);
    assert_eq!(successes[0].distinct_accounts, 1);
    for field in 0..5 {
        let mut other = events.clone();
        let a = other.last_mut().unwrap().authentication.as_mut().unwrap();
        match field {
            0 => a.target_domain = Some("other".into()),
            1 => a.reporting_host = Some("other".into()),
            2 => a.source_ip = Some("192.0.2.2".into()),
            3 => a.logon_type = Some(10),
            _ => a.target_account = Some("bob".into()),
        }
        assert!(
            !run(&other)
                .findings
                .iter()
                .any(|f| f.finding.rule_id == "auth_success_after_failures")
        );
    }
    // Mixed SID-less and matching SID failures form one supporting set, with duplicate delivery ignored.
    events[0].authentication.as_mut().unwrap().target_sid = Some(REAL_SID.into());
    events.push(events[0].clone());
    events.push(events[5].clone());
    events.reverse();
    let result = run(&events);
    let success: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.finding.rule_id == "auth_success_after_failures")
        .collect();
    assert_eq!(success.len(), 1);
    assert_eq!(success[0].failure_count, 5);
    assert_eq!(success[0].finding.event_ids.len(), 6);
    events.retain(|e| e.authentication.as_ref().unwrap().source_event_key != "Security|0");
    let mut conflicting = event(0, 0, "alice");
    conflicting.authentication.as_mut().unwrap().target_sid =
        Some("S-1-5-21-1111-2222-3333-9999".into());
    events.push(conflicting);
    assert!(
        !run(&events)
            .findings
            .iter()
            .any(|f| f.finding.rule_id == "auth_success_after_failures")
    );
}
#[test]
fn f01_realistic_lockout_is_unresolved_without_sid_binding() {
    let mut events = realistic();
    let mut lockout = event(20, 20, "Alice");
    let a = lockout.authentication.as_mut().unwrap();
    a.event_code = 4740;
    a.outcome = AuthenticationOutcome::Unknown;
    a.target_sid = Some(REAL_SID.into());
    a.target_domain = None;
    a.source_ip = None;
    a.workstation = Some("CALLER".into());
    a.logon_type = None;
    events.push(lockout);
    assert!(
        !run(&events)
            .findings
            .iter()
            .any(|f| f.finding.rule_id == "auth_lockout_support")
    );
    for e in events.iter_mut().take(5) {
        e.authentication.as_mut().unwrap().target_sid = Some(REAL_SID.into());
    }
    let result = run(&events);
    let support = result
        .findings
        .iter()
        .find(|f| f.finding.rule_id == "auth_lockout_support")
        .unwrap();
    assert_eq!(support.failure_count, 5);
    assert_eq!(support.source_ip.as_deref(), Some("192.0.2.1"));
    assert_eq!(
        events[5].authentication.as_ref().unwrap().target_domain,
        None
    );
    assert_eq!(events[5].authentication.as_ref().unwrap().source_ip, None);
}
#[test]
fn f04_case_domain_and_eligibility_before_retention() {
    let mut variants = Vec::new();
    for i in 0..10 {
        let mut e = event(i, i as i64, if i % 2 == 0 { "ALICE" } else { "alice" });
        e.authentication.as_mut().unwrap().target_domain =
            Some(if i % 2 == 0 { "DOMAIN" } else { "domain" }.into());
        variants.push(e);
    }
    assert!(
        !run(&variants)
            .findings
            .iter()
            .any(|f| f.finding.rule_id == "auth_password_spray")
    );
    assert_eq!(
        variants[0]
            .authentication
            .as_ref()
            .unwrap()
            .target_account
            .as_deref(),
        Some("ALICE")
    );
    assert!(
        run(&variants).findings[0]
            .account_identity
            .as_ref()
            .unwrap()
            .contains("ALICE")
    );
    for (i, e) in variants.iter_mut().enumerate() {
        e.authentication.as_mut().unwrap().target_domain = Some(format!("domain{i}"));
    }
    assert!(
        run(&variants)
            .findings
            .iter()
            .any(|f| f.finding.rule_id == "auth_password_spray")
    );
    let mut events = realistic();
    for i in 20..70 {
        let mut e = successful();
        let a = e.authentication.as_mut().unwrap();
        a.source_event_key = format!("noise-{i}");
        a.timestamp += chrono::Duration::seconds(i);
        match i % 5 {
            0 => a.logon_type = Some(4),
            1 => a.source_ip = None,
            2 => a.reporting_host = None,
            3 => {
                a.target_sid = None;
                a.target_account = None;
            }
            _ => a.outcome = AuthenticationOutcome::Unknown,
        };
        events.push(e);
    }
    let config = DetectionConfig {
        max_events: 10,
        ..Default::default()
    };
    let result = analyze(events.iter(), &config).unwrap();
    assert_eq!(result.retained_events, 5);
    assert!(!result.truncated);
    assert_eq!(result.findings.len(), 1);
}
#[test]
fn f02_spray_reference_counts_expiration_and_rearming() {
    let mut events = Vec::new();
    for i in 0..10 {
        events.push(event(i, 0, &format!("user{i}")));
    }
    events.push(event(10, 1, "user0")); // removing the first occurrence must keep user0 counted
    events.push(event(11, 600, "user0"));
    for i in 0..9 {
        events.push(event(20 + i, 601, &format!("next{i}")));
    }
    let result = run(&events);
    let sprays: Vec<_> = result
        .findings
        .iter()
        .filter(|f| f.finding.rule_id == "auth_password_spray")
        .collect();
    assert_eq!(sprays.len(), 2);
    assert_eq!(sprays[1].distinct_accounts, 10);
    assert_eq!(sprays[1].failure_count, 11); // two surviving user0 observations and nine new accounts
    events.reverse();
    assert_eq!(
        serde_json::to_value(result).unwrap(),
        serde_json::to_value(run(&events)).unwrap()
    );
}
#[test]
fn f01_restart_and_replay_preserve_bridged_finding_ids() {
    let root = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    let path = root.join("state.json");
    let mut store = JsonStore::open(&path).unwrap();
    let mut events = realistic();
    events.push(successful());
    for n in &events {
        let raw = RawEnvelope {
            event_id: n.event_id.clone(),
            agent_id: n.agent_id.clone(),
            source: n.source.clone(),
            source_event_key: n.source_event_key.clone(),
            ..Default::default()
        };
        for _ in 0..2 {
            store
                .commit_event(
                    raw.clone(),
                    PersistInput {
                        normalized: n.clone(),
                        ..Default::default()
                    },
                    None,
                    true,
                )
                .unwrap();
        }
    }
    drop(store);
    let result = JsonSnapshot::open(&path)
        .unwrap()
        .authentication_findings(&Default::default())
        .unwrap();
    assert_eq!(
        serde_json::to_value(result).unwrap(),
        serde_json::to_value(run(&events)).unwrap()
    );
    let store = JsonStore::open(&path).unwrap();
    drop(store);
    let result = JsonSnapshot::open(&path)
        .unwrap()
        .authentication_findings(&Default::default())
        .unwrap();
    assert_eq!(
        serde_json::to_value(result).unwrap(),
        serde_json::to_value(run(&events)).unwrap()
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
#[ignore = "manual release analysis benchmark; no storage workload"]
fn f02_analysis_cost_at_maximum_bound() {
    let mut measured = Vec::new();
    for count in [4096, 16384] {
        let events: Vec<_> = (0..count)
            .map(|i| event(i, 0, &format!("user{i}")))
            .collect();
        let config = DetectionConfig {
            max_events: count,
            ..Default::default()
        };
        let started = std::time::Instant::now();
        let result = analyze(events.iter(), &config).unwrap();
        let millis = started.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(result.retained_events, count);
        assert!(!result.truncated);
        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].finding.rule_id, "auth_password_spray");
        println!("analysis_benchmark events={count} milliseconds={millis:.6}");
        measured.push(millis);
    }
    println!(
        "analysis_benchmark input_ratio=4 latency_growth_ratio={:.6}",
        measured[1] / measured[0]
    );
}

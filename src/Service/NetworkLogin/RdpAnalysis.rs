use super::Authentication::{field, ip};
use crate::Model::{
    Normalized, RdpAnalysis, RdpEvidenceType as Kind, RdpFacts, RdpSessionAnalysis,
};
use std::collections::{HashMap, HashSet};
const LSM: &str = "Microsoft-Windows-TerminalServices-LocalSessionManager";
const RCM: &str = "Microsoft-Windows-TerminalServices-RemoteConnectionManager";
pub(crate) fn map_rdp(
    out: &mut Normalized,
    system: &HashMap<String, String>,
    data: &HashMap<String, String>,
    id: i64,
) -> Result<(), String> {
    let provider = field(system, "Provider").unwrap_or_default();
    let channel = field(system, "Channel").unwrap_or_default();
    let security = provider == "Microsoft-Windows-Security-Auditing" && channel == "Security";
    let lsm = provider == LSM && channel == format!("{LSM}/Operational");
    let rcm = provider == RCM && channel == format!("{RCM}/Operational");
    let kind = match id {
        4624 if security
            && out
                .authentication
                .as_ref()
                .is_some_and(|a| a.remote_interactive) =>
        {
            Kind::AuthenticationObserved
        }
        4625 if security
            && out
                .authentication
                .as_ref()
                .is_some_and(|a| a.remote_interactive) =>
        {
            Kind::AuthenticationFailure
        }
        4778 if security => Kind::Reconnect,
        4779 if security => Kind::Disconnect,
        1149 if rcm => Kind::AuthenticationObserved,
        21 if lsm => Kind::SessionLogon,
        22 if lsm => Kind::ShellStart,
        23 if lsm => Kind::Logoff,
        24 if lsm => Kind::Disconnect,
        25 if lsm => Kind::Reconnect,
        _ => return Ok(()),
    };
    let timestamp = field(system, "SystemTime")
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(&s).ok())
        .map(|t| t.with_timezone(&chrono::Utc))
        .ok_or("invalid RDP source time")?;
    if field(system, "EventRecordID")
        .and_then(|s| s.parse::<u64>().ok())
        .is_none_or(|n| n == 0)
    {
        return Err("invalid RDP source identity".into());
    }
    let account = if rcm {
        field(data, "Param1")
    } else if lsm {
        field(data, "User")
    } else {
        field(data, "AccountName").or_else(|| field(data, "TargetUserName"))
    };
    let source_ip = ip(if rcm {
        field(data, "Param3")
    } else if lsm {
        field(data, "Address")
    } else {
        field(data, "ClientAddress").or_else(|| field(data, "IpAddress"))
    });
    let session_name = field(data, "SessionName");
    let remote_transport_observed = rcm
        || (security && matches!(id, 4624 | 4625))
        || session_name
            .as_deref()
            .is_some_and(|s| s.starts_with("RDP-Tcp"))
        || (lsm
            && source_ip.as_deref().is_some_and(|s| {
                s.parse::<std::net::IpAddr>()
                    .is_ok_and(|a| !a.is_loopback())
            }));
    out.rdp = Some(RdpFacts {
        evidence: kind,
        source_event_id: out.event_id.clone(),
        source_event_key: out.source_event_key.clone(),
        source_generation: None,
        timestamp,
        reporting_host: field(system, "Computer"),
        account,
        domain: if rcm {
            field(data, "Param2")
        } else {
            field(data, "AccountDomain").or_else(|| field(data, "TargetDomainName"))
        },
        source_ip,
        session_id: field(data, "SessionID").and_then(|s| s.parse().ok()),
        session_name,
        logon_id: field(data, "LogonID").or_else(|| field(data, "TargetLogonId")),
        activity_id: field(system, "ActivityID")
            .and_then(|s| uuid::Uuid::parse_str(s.trim_matches(['{', '}'])).ok())
            .filter(|u| !u.is_nil())
            .map(|u| u.to_string()),
        remote_transport_observed,
    });
    out.event_type = "rdp".into();
    Ok(())
}

/// Rebuild from committed retained evidence. No mutable correlation state or checkpoint.
/// At most 4096 newest input records participate; associations span at most 24 hours.
/// Only a unique LSM logon with the same nonzero ActivityId, SessionId, host,
/// agent and durable source generation anchors a session. Other evidence is unresolved.
pub fn analyze_sessions<'a>(
    events: impl DoubleEndedIterator<Item = &'a Normalized>,
) -> RdpAnalysis {
    const LIMIT: usize = 4096;
    let mut rows: Vec<_> = events
        .rev()
        .filter(|e| e.rdp.is_some())
        .take(LIMIT + 1)
        .collect();
    let truncated = rows.len() > LIMIT;
    rows.truncate(LIMIT);
    rows.sort_by_key(|e| (e.rdp.as_ref().unwrap().timestamp, e.event_id.clone()));
    let mut seen = HashSet::new();
    rows.retain(|e| {
        seen.insert((
            e.agent_id.clone(),
            e.source.clone(),
            e.source_event_key.clone(),
        ))
    });
    let mut groups: HashMap<_, Vec<&Normalized>> = HashMap::new();
    let mut result = RdpAnalysis {
        truncated,
        ..Default::default()
    };
    for e in rows {
        let r = e.rdp.as_ref().unwrap();
        let generation = r.source_generation.as_deref().filter(|s| !s.is_empty());
        if let (Some(activity), Some(session), Some(host), Some(generation)) =
            (&r.activity_id, r.session_id, &r.reporting_host, generation)
        {
            groups
                .entry((
                    e.agent_id.clone(),
                    e.source.clone(),
                    host.clone(),
                    generation.to_owned(),
                    activity.clone(),
                    session,
                ))
                .or_default()
                .push(e);
        } else {
            result.sessions.push(unresolved(r));
        }
    }
    for group in groups.values() {
        let anchors: Vec<_> = group
            .iter()
            .filter(|e| e.rdp.as_ref().unwrap().evidence == Kind::SessionLogon)
            .collect();
        if anchors.len() != 1 {
            result
                .sessions
                .extend(group.iter().map(|e| unresolved(e.rdp.as_ref().unwrap())));
            continue;
        }
        let anchor = anchors[0].rdp.as_ref().unwrap();
        let logoff = group
            .iter()
            .filter_map(|e| {
                let r = e.rdp.as_ref().unwrap();
                (r.evidence == Kind::Logoff && r.timestamp >= anchor.timestamp)
                    .then_some(r.timestamp)
            })
            .min();
        let mut evidence = vec![];
        for e in group {
            let r = e.rdp.as_ref().unwrap();
            if r.timestamp < anchor.timestamp
                || (r.timestamp - anchor.timestamp).num_seconds() > 86400
                || logoff.is_some_and(|end| r.timestamp > end)
            {
                result.sessions.push(unresolved(r));
            } else {
                evidence.push(r.clone());
            }
        }
        let last = evidence.last().unwrap().evidence.clone();
        result.sessions.push(RdpSessionAnalysis {
            anchor_event_id: Some(anchor.source_event_id.clone()),
            desktop_observed: evidence.iter().any(|r| r.evidence == Kind::ShellStart),
            evidence,
            association: "activity_and_session_evidence".into(),
            last_evidence: last,
        });
    }
    result.sessions.sort_by(|a, b| {
        a.evidence[0]
            .timestamp
            .cmp(&b.evidence[0].timestamp)
            .then_with(|| {
                a.evidence[0]
                    .source_event_id
                    .cmp(&b.evidence[0].source_event_id)
            })
    });
    result
}
fn unresolved(r: &RdpFacts) -> RdpSessionAnalysis {
    RdpSessionAnalysis {
        anchor_event_id: None,
        evidence: vec![r.clone()],
        association: "unresolved".into(),
        desktop_observed: r.evidence == Kind::ShellStart,
        last_evidence: r.evidence.clone(),
    }
}

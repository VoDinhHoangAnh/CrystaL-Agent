use crate::Model::{
    AuthenticationFacts as Auth, AuthenticationOutcome as Outcome, Finding, Normalized,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Debug)]
pub struct DetectionConfig {
    pub failures: usize,
    pub failure_seconds: i64,
    pub spray_accounts: usize,
    pub spray_seconds: i64,
    pub max_events: usize,
}
impl Default for DetectionConfig {
    fn default() -> Self {
        Self {
            failures: 5,
            failure_seconds: 300,
            spray_accounts: 10,
            spray_seconds: 600,
            max_events: 4096,
        }
    }
}
impl DetectionConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(2..=4096).contains(&self.failures)
            || !(2..=4096).contains(&self.spray_accounts)
            || !(1..=86400).contains(&self.failure_seconds)
            || !(1..=86400).contains(&self.spray_seconds)
            || !(self.failures.max(self.spray_accounts)..=16384).contains(&self.max_events)
        {
            return Err("invalid authentication detection limits".into());
        }
        Ok(())
    }
    pub fn from_env() -> Result<Self, String> {
        let mut c = Self::default();
        macro_rules! setting {
            ($field:ident, $key:literal) => {
                if let Ok(value) = std::env::var($key) {
                    c.$field = value.parse().map_err(|_| concat!("invalid ", $key))?;
                }
            };
        }
        setting!(failures, "PBRA_AUTH_FAILURES");
        setting!(failure_seconds, "PBRA_AUTH_FAILURE_SECONDS");
        setting!(spray_accounts, "PBRA_AUTH_SPRAY_ACCOUNTS");
        setting!(spray_seconds, "PBRA_AUTH_SPRAY_SECONDS");
        setting!(max_events, "PBRA_AUTH_MAX_EVENTS");
        c.validate()?;
        Ok(c)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthenticationFinding {
    #[serde(flatten)]
    pub finding: Finding,
    pub first_event: DateTime<Utc>,
    pub last_event: DateTime<Utc>,
    pub failure_count: usize,
    pub distinct_accounts: usize,
    pub reporting_host: String,
    pub account_identity: Option<String>,
    pub source_ip: Option<String>,
    pub logon_class: String,
    pub evidence_quality: String,
    pub supporting_events_truncated: bool,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DetectionAnalysis {
    pub findings: Vec<AuthenticationFinding>,
    pub truncated: bool,
    pub retained_events: usize,
}
fn text(value: &Option<String>) -> Option<String> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "-" && !s.contains("[REDACTED]"))
        .map(str::to_owned)
}
fn sid(a: &Auth) -> Option<String> {
    if let Some(sid) = text(&a.target_sid) {
        let parts: Vec<_> = sid.split('-').collect();
        if parts.len() >= 4
            && parts[0] == "S"
            && parts[1] == "1"
            && sid != "S-1-0-0"
            && parts[2..]
                .iter()
                .all(|p| !p.is_empty() && p.parse::<u32>().is_ok())
        {
            return Some(format!("sid:{sid}"));
        }
    }
    None
}
fn name(a: &Auth) -> Option<String> {
    Some(serde_json::to_string(&(text(&a.target_domain)?, text(&a.target_account)?)).unwrap())
}
fn class(a: &Auth) -> Option<&'static str> {
    match a.logon_type {
        Some(3 | 8) => Some("network"),
        Some(10) => Some("rdp"),
        Some(2 | 5 | 7 | 9 | 11) => Some("local"),
        _ => None,
    }
}
fn address(a: &Auth) -> Option<String> {
    let ip = text(&a.source_ip)?.parse::<std::net::IpAddr>().ok()?;
    if ip.is_unspecified() {
        return None;
    }
    Some(match ip {
        std::net::IpAddr::V6(v) => v
            .to_ipv4_mapped()
            .map_or_else(|| v.to_string(), |v| v.to_string()),
        v => v.to_string(),
    })
}
struct Evidence<'a> {
    auth: &'a Auth,
    key: String,
    host: String,
    account: String,
    sid: Option<String>,
    name: Option<String>,
    protected_identity: String,
    ip: Option<String>,
    class: &'static str,
    agent: &'a str,
}
struct SprayWindow<'a> {
    events: VecDeque<&'a Evidence<'a>>,
    counts: BTreeMap<&'a String, usize>,
    active: bool,
}
impl<'a> SprayWindow<'a> {
    fn expire(&mut self, now: DateTime<Utc>, seconds: i64) {
        while self
            .events
            .front()
            .is_some_and(|e| (now - e.auth.timestamp).num_milliseconds() > seconds * 1000)
        {
            let old = self.events.pop_front().unwrap();
            let count = self.counts.get_mut(&old.account).unwrap();
            *count -= 1;
            if *count == 0 {
                self.counts.remove(&old.account);
            }
        }
    }
}
fn emit(
    out: &mut DetectionAnalysis,
    rule: &str,
    evidence: &[&Evidence<'_>],
    account_identity: Option<String>,
) {
    let first = evidence[0];
    let last = evidence[evidence.len() - 1];
    let ids: Vec<_> = evidence.iter().map(|e| e.key.clone()).collect();
    let identity = serde_json::to_vec(&(rule, &ids)).unwrap();
    let finding_id = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, &identity).to_string();
    if out
        .findings
        .iter()
        .any(|f| f.finding.finding_id == finding_id)
    {
        return;
    }
    if out.findings.len() >= 256 {
        out.truncated = true;
        return;
    }
    out.findings.push(AuthenticationFinding {
        finding: Finding { finding_id, rule_id: rule.into(), points: 25, severity: "medium".into(), reason: match rule {
            "auth_success_after_failures" => "Successful logon after repeated failures; compromise is not established.",
            "auth_password_spray" => "Distinct accounts failed authentication; password spraying is a hypothesis.",
            "auth_lockout_support" => "Account lockout supports observed repeated failures; cause remains unconfirmed.",
            _ => "Repeated failed logons observed; brute force is a hypothesis.",
        }.into(), event_ids: ids.iter().take(255).chain(ids.last().filter(|_| ids.len() > 255)).cloned().collect(), ..Default::default() },
        first_event: first.auth.timestamp, last_event: last.auth.timestamp,
        failure_count: evidence.iter().filter(|e| e.auth.event_code == 4625).count(),
        distinct_accounts: if rule=="auth_password_spray" { evidence.iter().map(|e| &e.account).collect::<BTreeSet<_>>().len() } else { 1 },
        reporting_host: text(&first.auth.reporting_host).unwrap(), account_identity, source_ip: first.ip.clone(), logon_class: first.class.into(),
        evidence_quality: "source-time observations; conservative identity; attack hypothesis".into(),
        supporting_events_truncated: ids.len() > 256,
    });
}

/// Pure reconstruction from retained committed evidence. No separate durable alert state.
pub fn analyze<'a>(
    events: impl Iterator<Item = &'a Normalized>,
    config: &DetectionConfig,
) -> Result<DetectionAnalysis, String> {
    config.validate()?;
    let mut retained = BTreeMap::new();
    let mut out = DetectionAnalysis::default();
    for n in events {
        let Some(a) = &n.authentication else {
            continue;
        };
        if !matches!(
            (a.event_code, &a.outcome),
            (4624, Outcome::Success) | (4625, Outcome::Failure) | (4740, _)
        ) || a.source_event_key.is_empty()
        {
            continue;
        }
        let sid = sid(a);
        let protected_name = name(a);
        let name = protected_name.as_ref().map(|s| s.to_ascii_lowercase());
        let Some(account) = sid.clone().or_else(|| name.clone()) else {
            continue;
        };
        let Some(host) = text(&a.reporting_host) else {
            continue;
        };
        // No domain is available on 4740; without a matching SID it remains unresolved.
        if a.event_code == 4740 && sid.is_none() {
            continue;
        }
        let kind = class(a).unwrap_or("unknown");
        if kind == "unknown" && a.event_code != 4740 {
            continue;
        }
        let ip = address(a);
        if kind != "local" && ip.is_none() && a.event_code != 4740 {
            continue;
        }
        let key = serde_json::to_string(&(&n.agent_id, &n.source, &a.source_event_key)).unwrap();
        retained.insert(
            (a.timestamp, key.clone()),
            Evidence {
                auth: a,
                key,
                host: host.to_ascii_lowercase(),
                account,
                protected_identity: sid.clone().or(protected_name).unwrap(),
                sid,
                name,
                ip,
                class: kind,
                agent: &n.agent_id,
            },
        );
        if retained.len() > config.max_events {
            retained.pop_first();
            out.truncated = true;
        }
    }
    let mut seen = BTreeSet::new();
    let all: Vec<_> = retained
        .into_values()
        .filter(|e| seen.insert(e.key.clone()))
        .collect();
    out.retained_events = all.len();
    type GroupKey<'a> = (
        &'a str,
        &'a String,
        &'a Option<String>,
        &'a String,
        &'a str,
        &'a Option<String>,
    );
    type SprayKey<'a> = (&'a str, &'a String, &'a Option<String>, &'a str, bool);
    let mut groups: BTreeMap<GroupKey<'_>, Vec<&Evidence<'_>>> = BTreeMap::new();
    let mut sprays: BTreeMap<SprayKey<'_>, SprayWindow<'_>> = BTreeMap::new();
    let mut active = BTreeSet::new();
    for e in &all {
        let key = (e.agent, &e.host, &e.ip, &e.account, e.class, &e.name);
        if e.auth.event_code == 4740 {
            // Only a valid SID can join a domain-less lockout to a preceding failure group.
            if e.sid.is_none() {
                continue;
            }
            for (k, previous) in &groups {
                if k.0 != e.agent || k.1 != &e.host || k.3 != &e.account {
                    continue;
                }
                let mut support: Vec<_> = previous
                    .iter()
                    .copied()
                    .filter(|p| {
                        (e.auth.timestamp - p.auth.timestamp).num_milliseconds()
                            <= config.failure_seconds * 1000
                    })
                    .collect();
                if support.len() >= config.failures {
                    support.push(e);
                    emit(
                        &mut out,
                        "auth_lockout_support",
                        &support,
                        Some(e.protected_identity.clone()),
                    );
                }
            }
            continue;
        }
        if e.auth.event_code == 4624 {
            let mut support = Vec::new();
            let mut candidates = Vec::new();
            if e.sid.is_some() {
                static UNNAMED: Option<String> = None;
                for (k, previous) in
                    groups.range((e.agent, &e.host, &e.ip, &e.account, e.class, &UNNAMED)..)
                {
                    if k.0 != e.agent
                        || k.1 != &e.host
                        || k.2 != &e.ip
                        || k.3 != &e.account
                        || k.4 != e.class
                    {
                        break;
                    }
                    if e.name.is_none() || k.5.is_none() || k.5 == &e.name {
                        candidates.push((k.5, previous));
                    }
                }
                // Missing success names must not join conflicting observed name/domain groups.
                let names: BTreeSet<_> = candidates
                    .iter()
                    .filter_map(|(name, _)| name.as_ref())
                    .collect();
                if e.name.is_none() && names.len() > 1 {
                    candidates.retain(|(name, _)| name.is_none());
                }
            }
            let name_key = if e.sid.is_none() {
                Some(&e.account)
            } else {
                e.name.as_ref()
            };
            if let Some(name) = name_key
                && let Some(previous) =
                    groups.get(&(e.agent, &e.host, &e.ip, name, e.class, &e.name))
            {
                candidates.push((&e.name, previous));
            }
            for (_, previous) in candidates {
                support.extend(previous.iter().copied().filter(|p| {
                    p.auth.timestamp < e.auth.timestamp
                        && (e.auth.timestamp - p.auth.timestamp).num_milliseconds()
                            <= config.failure_seconds * 1000
                        && (p.sid.is_none() || p.sid == e.sid)
                        && (p.name.is_none() || e.name.is_none() || p.name == e.name)
                }));
            }
            support.sort_by(|a, b| (a.auth.timestamp, &a.key).cmp(&(b.auth.timestamp, &b.key)));
            support.dedup_by(|a, b| a.key == b.key);
            if support.len() >= config.failures {
                support.push(e);
                emit(
                    &mut out,
                    "auth_success_after_failures",
                    &support,
                    Some(e.protected_identity.clone()),
                );
            }
            continue;
        }
        let previous = groups.entry(key).or_default();
        previous.retain(|p| {
            (e.auth.timestamp - p.auth.timestamp).num_milliseconds()
                <= config.failure_seconds * 1000
        });
        if previous.len() < config.failures {
            active.remove(&key);
        }
        if e.auth.event_code != 4625 || e.auth.outcome != Outcome::Failure {
            continue;
        }
        previous.push(e);
        if previous.len() >= config.failures && active.insert(key) {
            emit(
                &mut out,
                "auth_repeated_failures",
                previous,
                Some(e.protected_identity.clone()),
            );
        }
        if e.class == "local" || e.ip.is_none() {
            continue;
        }
        // SID and name-only representations can be aliases. Counting them in separate
        // populations avoids inflating distinct-account counts when SID coverage varies.
        let skey = (
            e.agent,
            &e.host,
            &e.ip,
            e.class,
            e.account.starts_with("sid:"),
        );
        let spray = sprays.entry(skey).or_insert_with(|| SprayWindow {
            events: VecDeque::new(),
            counts: BTreeMap::new(),
            active: false,
        });
        spray.expire(e.auth.timestamp, config.spray_seconds);
        if spray.counts.len() < config.spray_accounts {
            spray.active = false;
        }
        spray.events.push_back(e);
        *spray.counts.entry(&e.account).or_default() += 1;
        if spray.counts.len() >= config.spray_accounts && !spray.active {
            spray.active = true;
            let support: Vec<_> = spray.events.iter().copied().collect();
            emit(&mut out, "auth_password_spray", &support, None);
        }
    }
    crate::Privacy::PrivacyPolicy::default().sanitize(&out)
}

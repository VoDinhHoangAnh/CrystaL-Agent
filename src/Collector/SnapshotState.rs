use crate::Model::{NetworkFacts, ProcessFacts, RawEnvelope};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

#[derive(Default, Clone)]
pub struct SnapshotState {
    process_initialized: bool,
    network_initialized: bool,
    processes: HashMap<i64, ProcessFacts>,
    network: BTreeMap<String, NetworkFacts>,
}
pub struct SnapshotBatch {
    pub records: Vec<RawEnvelope>,
    pub next: SnapshotState,
}
fn array<'a>(value: &'a Value, key: &str) -> Result<&'a Vec<Value>, String> {
    value
        .get(key)
        .and_then(Value::as_array)
        .filter(|a| a.len() <= 100_000)
        .ok_or_else(|| "incomplete snapshot".into())
}
fn processes(values: &[Value], collect: bool) -> Result<HashMap<i64, ProcessFacts>, String> {
    let mut result = HashMap::new();
    for v in values {
        let pid = v
            .get("ProcessId")
            .and_then(Value::as_i64)
            .filter(|v| *v >= 0)
            .ok_or("invalid snapshot PID")?;
        let start = match v.get("CreationTime").and_then(Value::as_str) {
            Some(s) if !s.is_empty() => Some(
                DateTime::parse_from_rfc3339(s)
                    .map_err(|_| "invalid creation time")?
                    .with_timezone(&Utc),
            ),
            _ => None,
        };
        let p = ProcessFacts {
            pid,
            ppid: v
                .get("ParentProcessId")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            started_at: start,
            image_path: v
                .get("ExecutablePath")
                .and_then(Value::as_str)
                .map(str::to_owned),
            command_line: if collect {
                v.get("CommandLine")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            } else {
                None
            },
            ..Default::default()
        };
        if result.insert(pid, p).is_some() {
            return Err("duplicate snapshot PID".into());
        }
    }
    Ok(result)
}
fn port(v: &Value, key: &str) -> Result<u16, String> {
    v.get(key)
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| "invalid snapshot port".into())
}
fn ip(v: &Value, key: &str) -> Result<String, String> {
    v.get(key)
        .and_then(Value::as_str)
        .and_then(crate::Normalize::parse_address)
        .ok_or_else(|| "invalid snapshot address".into())
}
impl SnapshotState {
    pub(crate) fn commit_source(&mut self, next: &Self, source: &str) {
        if source == "snapshot.process" {
            self.processes = next.processes.clone();
            self.process_initialized = next.process_initialized;
        } else if source == "snapshot.network" {
            self.network = next.network.clone();
            self.network_initialized = next.network_initialized;
        }
    }
    pub fn prepare(
        &self,
        value: &Value,
        agent: &str,
        now: DateTime<Utc>,
        collect: bool,
    ) -> Result<SnapshotBatch, String> {
        let current = processes(array(value, "processes")?, collect)?;
        let after = processes(array(value, "processes_after")?, false)?;
        let mut network = BTreeMap::new();
        for v in array(value, "tcp")? {
            let pid = v
                .get("OwningProcess")
                .and_then(Value::as_i64)
                .filter(|p| *p >= 0)
                .ok_or("invalid TCP PID")?;
            let started = current
                .get(&pid)
                .and_then(|p| p.started_at)
                .filter(|s| after.get(&pid).and_then(|p| p.started_at) == Some(*s));
            let local = ip(v, "LocalAddress")?;
            let state = v
                .get("State")
                .and_then(Value::as_str)
                .ok_or("invalid TCP state")?
                .to_owned();
            let listening =
                state.eq_ignore_ascii_case("Listen") || state.eq_ignore_ascii_case("Bound");
            let n = NetworkFacts {
                protocol: "tcp".into(),
                pid,
                local_ip: Some(local),
                local_port: port(v, "LocalPort")?,
                remote_ip: if listening {
                    None
                } else {
                    Some(ip(v, "RemoteAddress")?)
                },
                remote_port: if listening { 0 } else { port(v, "RemotePort")? },
                state: Some(state),
                process_started_at: started,
                ..Default::default()
            };
            let key = serde_json::to_string(&(
                pid,
                started,
                &n.local_ip,
                n.local_port,
                &n.remote_ip,
                n.remote_port,
            ))
            .map_err(|_| "snapshot identity failure")?;
            if let Some(old) = network.get(&key) {
                let old: &NetworkFacts = old;
                if old.state != n.state {
                    return Err("ambiguous TCP snapshot".into());
                }
            } else {
                network.insert(key, n);
            }
        }
        let mut records = Vec::new();
        for (pid, p) in &current {
            if !self.process_initialized
                || self
                    .processes
                    .get(pid)
                    .is_none_or(|old| old.started_at != p.started_at)
            {
                let mut p = p.clone();
                p.action = Some(
                    if self.process_initialized {
                        "observed_start"
                    } else {
                        "baseline"
                    }
                    .into(),
                );
                records.push(record(agent, "process", json!({"process":p}), now));
            }
        }
        for (pid, p) in &self.processes {
            if current
                .get(pid)
                .is_none_or(|new| new.started_at != p.started_at)
            {
                let mut p = p.clone();
                p.action = Some("disappeared".into());
                p.ended_at = None;
                records.push(record(agent, "process", json!({"process":p}), now));
            }
        }
        for (key, n) in &network {
            let old = self.network.get(key);
            if old.is_none_or(|old| old.state != n.state) {
                let mut n = n.clone();
                n.lifecycle = Some(
                    if n.state.as_deref() == Some("Closed") {
                        "closed"
                    } else if old.is_some() {
                        "state_changed"
                    } else if self.network_initialized {
                        "observed"
                    } else {
                        "baseline"
                    }
                    .into(),
                );
                records.push(record(agent, "network", json!({"network":n}), now));
            }
        }
        for (key, n) in &self.network {
            if !network.contains_key(key) {
                let mut n = n.clone();
                n.lifecycle = Some("disappeared".into());
                n.state = None;
                records.push(record(agent, "network", json!({"network":n}), now));
            }
        }
        let mut next = Self {
            process_initialized: true,
            network_initialized: true,
            processes: current,
            network,
        };
        for p in next.processes.values_mut() {
            p.command_line = None;
        }
        Ok(SnapshotBatch { records, next })
    }
}
fn record(agent: &str, kind: &str, payload: Value, now: DateTime<Utc>) -> RawEnvelope {
    let id = uuid::Uuid::new_v4().to_string();
    RawEnvelope {
        event_id: id.clone(),
        agent_id: agent.into(),
        source: format!("snapshot.{kind}"),
        source_event_key: format!("snapshot:v2:{id}"),
        event_time: now,
        observed_at: now,
        schema_version: 2,
        kind: kind.into(),
        snapshot: true,
        xml: None,
        payload: Some(payload),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn targeted_r4_scoped_and_equivalent_tcp_rows() {
        for state in ["Bound", "Listen", "TimeWait"] {
            let mut v = value("2026-11-29T00:00:00Z", state);
            v["tcp"][0]["LocalAddress"] = json!("fe80::1%12");
            if state != "TimeWait" {
                v["tcp"][0]["RemoteAddress"] = Value::Null;
            }
            let row = v["tcp"][0].clone();
            v["tcp"].as_array_mut().unwrap().push(row);
            let batch = SnapshotState::default()
                .prepare(&v, "h", Utc::now(), false)
                .unwrap();
            assert_eq!(batch.next.network.len(), 1);
            assert_eq!(
                batch
                    .next
                    .network
                    .values()
                    .next()
                    .unwrap()
                    .local_ip
                    .as_deref(),
                Some("fe80::1%12")
            );
            assert!(
                batch
                    .next
                    .prepare(&v, "h", Utc::now(), false)
                    .unwrap()
                    .records
                    .is_empty()
            );
            v["tcp"][1]["State"] = json!("Established");
            assert!(batch.next.prepare(&v, "h", Utc::now(), false).is_err());
            assert_eq!(batch.next.network.len(), 1);
        }
    }
    fn value(start: &str, state: &str) -> Value {
        let p = json!({"ProcessId":42,"ParentProcessId":1,"CreationTime":start,"CommandLine":"password=SYNTHETIC"});
        json!({"processes":[p.clone()],"processes_after":[p],"tcp":[{"OwningProcess":42,"LocalAddress":"::1","LocalPort":123,"RemoteAddress":"::1","RemotePort":456,"State":state}]})
    }
    #[test]
    fn initial_snapshot_repeat_and_pid_reuse() {
        let a = value("2026-11-29T00:00:00Z", "Established");
        let initial = SnapshotState::default()
            .prepare(&a, "host", Utc::now(), false)
            .unwrap();
        assert_eq!(initial.records.len(), 2);
        assert!(
            !serde_json::to_string(&initial.records)
                .unwrap()
                .contains("SYNTHETIC")
        );
        assert!(
            initial
                .next
                .prepare(&a, "host", Utc::now(), false)
                .unwrap()
                .records
                .is_empty()
        );
        let b = value("2026-11-29T00:01:00Z", "Established");
        let reused = initial.next.prepare(&b, "host", Utc::now(), false).unwrap();
        assert_eq!(reused.records.len(), 4);
        assert!(
            reused
                .records
                .iter()
                .filter_map(|r| r.payload.as_ref())
                .filter_map(|v| v.get("process"))
                .all(|p| p.get("ended_at").is_none())
        );
    }
    #[test]
    fn incomplete_snapshot_does_not_change_prior_state() {
        let state = SnapshotState::default()
            .prepare(
                &value("2026-11-29T00:00:00Z", "Established"),
                "h",
                Utc::now(),
                false,
            )
            .unwrap()
            .next;
        for v in [
            json!({}),
            json!({"processes":[],"tcp":[]}),
            json!({"processes":[],"processes_after":[],"tcp":[{}]}),
        ] {
            assert!(state.prepare(&v, "h", Utc::now(), false).is_err());
        }
        assert!(
            state
                .prepare(
                    &value("2026-11-29T00:00:00Z", "Established"),
                    "h",
                    Utc::now(),
                    false
                )
                .unwrap()
                .records
                .is_empty()
        );
    }
    #[test]
    fn state_changes_and_disappearance_are_not_precise_closure() {
        let state = SnapshotState::default()
            .prepare(
                &value("2026-11-29T00:00:00Z", "Established"),
                "h",
                Utc::now(),
                false,
            )
            .unwrap()
            .next;
        let closed = state
            .prepare(
                &value("2026-11-29T00:00:00Z", "Closed"),
                "h",
                Utc::now(),
                false,
            )
            .unwrap();
        assert_eq!(
            closed.records[0].payload.as_ref().unwrap()["network"]["lifecycle"],
            "closed"
        );
        let gone = state
            .prepare(
                &json!({"processes":[],"processes_after":[],"tcp":[]}),
                "h",
                Utc::now(),
                false,
            )
            .unwrap();
        assert!(
            gone.records
                .iter()
                .all(|r| !serde_json::to_string(r).unwrap().contains("closed"))
        );
    }
}

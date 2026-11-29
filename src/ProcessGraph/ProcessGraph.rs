use crate::Model::{Normalized, PersistInput};
use std::collections::HashMap;
use uuid::Uuid;

#[derive(Clone, Debug, Default)]
pub struct Resolution {
    pub instance_id: String,
    pub parent_id: String,
    pub missing_parent: bool,
    pub ambiguous_pid: bool,
    pub new_instance: bool,
}
#[derive(Clone, Debug)]
struct Slot {
    id: String,
    host: String,
    pid: i64,
    start: i64,
    end: Option<i64>,
    confirmed: bool,
}
#[derive(Clone, Default)]
pub struct ProcessGraph {
    slots: Vec<Slot>,
    parents: HashMap<String, String>,
}
impl ProcessGraph {
    // Compatibility entry point. Explicit GUIDs never fall back to PID matching.
    pub fn resolve(
        &mut self,
        pid: i64,
        guid: &str,
        ppid: i64,
        parent_guid: &str,
        at: i64,
        terminated: bool,
    ) -> Resolution {
        let n = Normalized {
            agent_id: "legacy".into(),
            event_id: format!("{pid}:{at}"),
            event_time: chrono::DateTime::from_timestamp_millis(at).unwrap_or_default(),
            process: Some(crate::Model::ProcessFacts {
                pid,
                ppid,
                process_guid: Some(guid.into()),
                parent_process_guid: Some(parent_guid.into()),
                action: Some(if terminated { "terminate" } else { "create" }.into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        self.observe(&n)
    }
    pub fn observe(&mut self, n: &Normalized) -> Resolution {
        let (pid, guid, start, action, ppid, parent_guid) = if let Some(p) = &n.process {
            (
                p.pid,
                p.process_guid.as_deref().unwrap_or(""),
                p.started_at,
                p.action.as_deref().unwrap_or(""),
                p.ppid,
                p.parent_process_guid.as_deref().unwrap_or(""),
            )
        } else if let Some(net) = &n.network {
            (
                net.pid,
                net.process_guid.as_deref().unwrap_or(""),
                net.process_started_at,
                "network",
                0,
                "",
            )
        } else {
            return Resolution::default();
        };
        if pid < 0 {
            return Resolution::default();
        }
        let host = &n.agent_id;
        let at = n.event_time.timestamp_millis();
        let known_start =
            start.or_else(|| (action == "create" && !n.snapshot).then_some(n.event_time));
        let confirmed = known_start.is_some();
        let started = known_start.map_or(at, |s| s.timestamp_millis());
        let identity = if let Some(guid) = valid_guid(guid) {
            stable(&(host, "guid", guid))
        } else if let Some(start) = known_start {
            stable(&(host, "creation", pid, start.to_rfc3339()))
        } else if action == "terminate" {
            self.unique_pid(host, pid, at)
                .unwrap_or_else(|| stable(&(host, "unanchored", &n.event_id)))
        } else {
            stable(&(host, "unanchored", &n.event_id))
        };
        let is_new = !self.slots.iter().any(|s| s.id == identity);
        if let Some(slot) = self.slots.iter_mut().find(|s| s.id == identity) {
            if confirmed {
                slot.start = started;
                slot.confirmed = true;
            }
            if matches!(action, "terminate" | "disappeared") {
                slot.end = Some(at);
            }
        } else {
            self.slots.push(Slot {
                id: identity.clone(),
                host: host.clone(),
                pid,
                start: started,
                end: matches!(action, "terminate" | "disappeared").then_some(at),
                confirmed,
            });
        }
        // A later creation bounds PID validity, without inventing an OS termination timestamp.
        if confirmed {
            let next = self
                .slots
                .iter()
                .filter(|s| s.host == *host && s.pid == pid && s.confirmed && s.start > started)
                .map(|s| s.start)
                .min();
            for slot in &mut self.slots {
                if slot.host == *host
                    && slot.pid == pid
                    && slot.confirmed
                    && slot.start < started
                    && slot.end.is_none_or(|e| e > started)
                {
                    slot.end = Some(started);
                }
                if slot.id == identity
                    && let Some(next) = next
                    && slot.end.is_none_or(|e| e > next)
                {
                    slot.end = Some(next);
                }
            }
        }
        let parent = if ppid == pid {
            None
        } else if let Some(guid) = valid_guid(parent_guid) {
            Some(stable(&(host, "guid", guid)))
        } else if ppid > 0 {
            self.unique_pid(host, ppid, started)
        } else {
            None
        };
        if let Some(parent) = parent
            && !self.would_cycle(&identity, &parent)
        {
            self.parents.entry(identity.clone()).or_insert(parent);
        }
        let parent_id = self.parents.get(&identity).cloned().unwrap_or_default();
        Resolution {
            instance_id: identity,
            missing_parent: ppid > 0
                && (parent_id.is_empty() || !self.slots.iter().any(|s| s.id == parent_id)),
            parent_id,
            ambiguous_pid: false,
            new_instance: is_new,
        }
    }
    fn unique_pid(&self, host: &str, pid: i64, at: i64) -> Option<String> {
        let mut matches = self.slots.iter().filter(|s| {
            s.host == host
                && s.pid == pid
                && s.confirmed
                && s.start <= at
                && s.end.is_none_or(|e| at <= e)
        });
        let first = matches.next()?;
        matches.next().is_none().then(|| first.id.clone())
    }
    fn would_cycle(&self, child: &str, parent: &str) -> bool {
        let mut current = parent;
        for _ in 0..=self.parents.len() {
            if current == child {
                return true;
            }
            match self.parents.get(current) {
                Some(next) => current = next,
                None => return false,
            }
        }
        true
    }
    pub fn hydrate<'a>(&mut self, events: impl IntoIterator<Item = &'a PersistInput>) {
        for input in events {
            // Recompute only identities defined by this contract. Historical ambiguous
            // R2 identities never become authoritative PID evidence after restart.
            let resolution = self.observe(&input.normalized);
            if resolution.instance_id != input.process_instance_id {
                self.slots.retain(|s| s.id != resolution.instance_id);
                self.parents.remove(&resolution.instance_id);
            }
        }
    }
}
fn valid_guid(value: &str) -> Option<String> {
    Uuid::parse_str(value.trim().trim_matches(['{', '}']))
        .ok()
        .filter(|v| !v.is_nil())
        .map(|v| v.to_string())
}
fn stable(value: &impl serde::Serialize) -> String {
    Uuid::new_v5(
        &Uuid::NAMESPACE_OID,
        &serde_json::to_vec(value).expect("identity tuple serializes"),
    )
    .to_string()
}

#[cfg(test)]
mod r4_reproduction {
    use super::*;
    #[test]
    fn distinct_guids_must_not_merge_reused_pid() {
        let mut graph = ProcessGraph::default();
        let a = graph.resolve(
            42,
            "11111111-1111-1111-1111-111111111111",
            0,
            "",
            100,
            false,
        );
        let b = graph.resolve(
            42,
            "22222222-2222-2222-2222-222222222222",
            0,
            "",
            200,
            false,
        );
        assert_ne!(a.instance_id, b.instance_id);
    }

    fn event(pid: i64, time: i64, action: &str) -> Normalized {
        Normalized {
            agent_id: "host".into(),
            event_id: format!("{pid}:{time}:{action}"),
            event_time: chrono::DateTime::from_timestamp_millis(time).unwrap(),
            process: Some(crate::Model::ProcessFacts {
                pid,
                action: Some(action.into()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }
    #[test]
    fn creation_evidence_pid_reuse_and_delayed_termination() {
        let mut g = ProcessGraph::default();
        let old = g.observe(&event(4, 100, "create"));
        let new = g.observe(&event(4, 300, "create"));
        assert_ne!(old.instance_id, new.instance_id);
        assert_eq!(
            g.observe(&event(4, 200, "terminate")).instance_id,
            old.instance_id
        );
        assert_eq!(
            g.observe(&event(4, 200, "terminate")).instance_id,
            old.instance_id
        );
        assert_eq!(
            g.observe(&event(4, 400, "terminate")).instance_id,
            new.instance_id
        );
    }
    #[test]
    fn parent_pid_reuse_and_unknown_parent() {
        let mut g = ProcessGraph::default();
        let old = g.observe(&event(4, 100, "create"));
        let new = g.observe(&event(4, 300, "create"));
        let mut child = event(5, 200, "create");
        child.process.as_mut().unwrap().ppid = 4;
        assert_eq!(g.observe(&child).parent_id, old.instance_id);
        let mut child2 = event(6, 400, "create");
        child2.process.as_mut().unwrap().ppid = 4;
        assert_eq!(g.observe(&child2).parent_id, new.instance_id);
        child2.process.as_mut().unwrap().ppid = 999;
        child2.process.as_mut().unwrap().pid = 7;
        assert!(g.observe(&child2).parent_id.is_empty());
    }
    #[test]
    fn guid_parent_out_of_order_and_cycles() {
        let mut g = ProcessGraph::default();
        let child = g.resolve(
            2,
            "22222222-2222-2222-2222-222222222222",
            1,
            "11111111-1111-1111-1111-111111111111",
            200,
            false,
        );
        let parent = g.resolve(
            1,
            "11111111-1111-1111-1111-111111111111",
            2,
            "22222222-2222-2222-2222-222222222222",
            100,
            false,
        );
        assert_eq!(child.parent_id, parent.instance_id);
        assert!(parent.parent_id.is_empty());
        assert!(
            g.resolve(
                3,
                "33333333-3333-3333-3333-333333333333",
                3,
                "33333333-3333-3333-3333-333333333333",
                300,
                false
            )
            .parent_id
            .is_empty()
        );
    }
    #[test]
    fn restart_hydration_preserves_identity_without_commands() {
        let mut original = ProcessGraph::default();
        let n = event(42, 100, "create");
        let id = original.observe(&n).instance_id;
        let persisted = PersistInput {
            normalized: n,
            process_instance_id: id.clone(),
            ..Default::default()
        };
        let mut restored = ProcessGraph::default();
        restored.hydrate([&persisted]);
        assert_eq!(
            restored.observe(&event(42, 200, "terminate")).instance_id,
            id
        );
    }
    #[test]
    fn network_requires_creation_or_guid_not_pid_alone() {
        let mut g = ProcessGraph::default();
        let n = event(42, 100, "create");
        let id = g.observe(&n).instance_id;
        let mut network = Normalized {
            agent_id: "host".into(),
            event_id: "network".into(),
            event_time: n.event_time,
            network: Some(crate::Model::NetworkFacts {
                pid: 42,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_ne!(g.observe(&network).instance_id, id);
        network.network.as_mut().unwrap().process_started_at = Some(n.event_time);
        assert_eq!(g.observe(&network).instance_id, id);
    }
}

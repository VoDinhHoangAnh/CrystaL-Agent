use crate::Model::{LineageNode, Normalized, PersistInput};
use std::collections::HashMap;
use uuid::Uuid;

#[derive(Clone, Debug, Default)]
pub struct SlotMetadata {
    pub instance_id: String,
    pub parent_id: String,
    pub pid: i64,
    pub ppid: i64,
    pub image_name: Option<String>,
    pub image_path: Option<String>,
    pub parent_image: Option<String>,
    pub sha256: Option<String>,
    pub logon_id: Option<String>,
    pub confirmed: bool,
}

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
    ppid: i64,
    image_name: Option<String>,
    image_path: Option<String>,
    parent_image: Option<String>,
    sha256: Option<String>,
    logon_id: Option<String>,
    start: chrono::DateTime<chrono::Utc>,
    end: Option<chrono::DateTime<chrono::Utc>>,
    successor: Option<chrono::DateTime<chrono::Utc>>,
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
        let at = n.event_time;
        let known_start =
            start.or_else(|| (action == "create" && !n.snapshot).then_some(n.event_time));
        let confirmed = known_start.is_some();
        let started = known_start.unwrap_or(at);
        let identity = if let Some(guid) = valid_guid(guid) {
            stable(&(host, "guid", guid))
        } else if let Some(start) = known_start {
            stable(&(host, "creation", pid, start.to_rfc3339()))
        } else if action == "terminate" {
            self.unique_pid(host, pid, at, true)
                .unwrap_or_else(|| stable(&(host, "unanchored", &n.event_id)))
        } else {
            stable(&(host, "unanchored", &n.event_id))
        };
        let proc_meta = n.process.as_ref();
        let image_path = proc_meta.and_then(|p| p.image_path.clone());
        let image_name = proc_meta
            .and_then(|p| p.image_name.clone())
            .or_else(|| image_path.as_deref().and_then(basename));
        let parent_image = proc_meta.and_then(|p| p.parent_image.clone());
        let sha256 = proc_meta.and_then(|p| p.sha256.clone());
        let logon_id = proc_meta.and_then(|p| p.logon_id.clone());

        let is_new = !self.slots.iter().any(|s| s.id == identity);
        if let Some(slot) = self.slots.iter_mut().find(|s| s.id == identity) {
            if confirmed {
                slot.start = started;
                slot.confirmed = true;
            }
            if ppid > 0 && slot.ppid == 0 {
                slot.ppid = ppid;
            }
            if slot.image_name.is_none() {
                slot.image_name = image_name;
            }
            if slot.image_path.is_none() {
                slot.image_path = image_path;
            }
            if slot.parent_image.is_none() {
                slot.parent_image = parent_image;
            }
            if slot.sha256.is_none() {
                slot.sha256 = sha256;
            }
            if slot.logon_id.is_none() {
                slot.logon_id = logon_id;
            }
            if matches!(action, "terminate" | "disappeared") {
                slot.end = Some(at);
            }
        } else {
            self.slots.push(Slot {
                id: identity.clone(),
                host: host.clone(),
                pid,
                ppid,
                image_name,
                image_path,
                parent_image,
                sha256,
                logon_id,
                start: started,
                end: matches!(action, "terminate" | "disappeared").then_some(at),
                successor: None,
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
                    && slot.successor.is_none_or(|e| e > started)
                {
                    slot.successor = Some(started);
                }
                if slot.id == identity
                    && let Some(next) = next
                    && slot.successor.is_none_or(|e| e > next)
                {
                    slot.successor = Some(next);
                }
            }
        }
        let parent = if ppid == pid {
            None
        } else if let Some(guid) = valid_guid(parent_guid) {
            Some(stable(&(host, "guid", guid)))
        } else if ppid > 0 {
            self.unique_pid(host, ppid, started, false)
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
    fn unique_pid(
        &self,
        host: &str,
        pid: i64,
        at: chrono::DateTime<chrono::Utc>,
        termination: bool,
    ) -> Option<String> {
        let mut matches = self.slots.iter().filter(|s| {
            s.host == host
                && s.pid == pid
                && s.confirmed
                && s.start <= at
                && s.end.is_none_or(|e| at <= e)
                && s.successor
                    .is_none_or(|e| at < e || (termination && at == e))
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
            let mut candidate = self.clone();
            let resolution = candidate.observe(&input.normalized);
            if resolution.instance_id == input.process_instance_id {
                *self = candidate;
            }
        }
    }

    /// Returns metadata for an observed process instance.
    pub fn slot_metadata(&self, instance_id: &str) -> Option<SlotMetadata> {
        let slot = self.slots.iter().find(|s| s.id == instance_id)?;
        Some(SlotMetadata {
            instance_id: slot.id.clone(),
            parent_id: self.parents.get(instance_id).cloned().unwrap_or_default(),
            pid: slot.pid,
            ppid: slot.ppid,
            image_name: slot.image_name.clone(),
            image_path: slot.image_path.clone(),
            parent_image: slot.parent_image.clone(),
            sha256: slot.sha256.clone(),
            logon_id: slot.logon_id.clone(),
            confirmed: slot.confirmed,
        })
    }

    /// Resolves the behavior-tree root for `instance_id`, stopping immediately at
    /// direct children of session-anchor processes (e.g. `explorer.exe`, `services.exe`)
    /// so unrelated user applications or services never merge risk scores.
    pub fn bounded_root_of<F>(&self, instance_id: &str, is_root_stopper: F) -> String
    where
        F: Fn(&str) -> bool,
    {
        if instance_id.is_empty() {
            return String::new();
        }
        let mut current = instance_id;
        for _ in 0..64 {
            let current_slot = self.slots.iter().find(|s| s.id == current);
            let Some(parent_id) = self.parents.get(current) else {
                break;
            };
            if parent_id.is_empty() || parent_id == current {
                break;
            }
            if let Some(parent_slot) = self.slots.iter().find(|s| s.id == *parent_id) {
                if parent_slot
                    .image_name
                    .as_deref()
                    .is_some_and(&is_root_stopper)
                {
                    break;
                }
                current = parent_id.as_str();
            } else {
                // Parent started before the agent (e.g. explorer.exe): stop if parent_image
                // is a root stopper, otherwise stop at the highest observed slot.
                if current_slot
                    .and_then(|s| s.parent_image.as_deref())
                    .and_then(basename)
                    .as_deref()
                    .is_some_and(&is_root_stopper)
                {
                    break;
                }
                break;
            }
        }
        current.to_owned()
    }

    /// Builds an oldest-to-newest call chain (`lineage`) up to `max_depth` nodes.
    pub fn lineage_of(&self, instance_id: &str, max_depth: usize) -> Vec<LineageNode> {
        if instance_id.is_empty() || max_depth == 0 {
            return Vec::new();
        }
        let mut chain = Vec::new();
        let mut current = instance_id;
        for _ in 0..max_depth {
            let Some(slot) = self.slots.iter().find(|s| s.id == current) else {
                break;
            };
            chain.push(LineageNode {
                pid: slot.pid,
                ppid: slot.ppid,
                image_name: slot.image_name.clone(),
                process_instance_id: slot.id.clone(),
            });
            let Some(parent_id) = self.parents.get(current) else {
                // Include synthetic parent hint if parent predates agent startup.
                if chain.len() < max_depth
                    && slot.ppid > 0
                    && let Some(parent_name) = slot.parent_image.as_deref().and_then(basename)
                {
                    chain.push(LineageNode {
                        pid: slot.ppid,
                        ppid: 0,
                        image_name: Some(parent_name),
                        process_instance_id: String::new(),
                    });
                }
                break;
            };
            if parent_id.is_empty() || parent_id == current {
                break;
            }
            if !self.slots.iter().any(|s| s.id == *parent_id) {
                if chain.len() < max_depth && slot.ppid > 0 {
                    chain.push(LineageNode {
                        pid: slot.ppid,
                        ppid: 0,
                        image_name: slot.parent_image.as_deref().and_then(basename),
                        process_instance_id: parent_id.clone(),
                    });
                }
                break;
            }
            current = parent_id.as_str();
        }
        chain.reverse();
        chain
    }

    /// Returns `true` when `instance_id` belongs to the agent process itself or any
    /// child/descendant spawned by `self_pid` (e.g. `wevtutil.exe`, snapshot scripts).
    pub fn is_self_or_descendant(&self, instance_id: &str, self_pid: i64) -> bool {
        if self_pid <= 0 || instance_id.is_empty() {
            return false;
        }
        let mut current = instance_id;
        for _ in 0..64 {
            if let Some(slot) = self.slots.iter().find(|s| s.id == current)
                && (slot.pid == self_pid || slot.ppid == self_pid)
            {
                return true;
            }
            let Some(parent_id) = self.parents.get(current) else {
                break;
            };
            if parent_id.is_empty() || parent_id == current {
                break;
            }
            current = parent_id.as_str();
        }
        false
    }
}
fn basename(path: &str) -> Option<String> {
    path.rsplit(['\\', '/'])
        .next()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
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
    fn targeted_r4_hydration_reject_is_transactional() {
        let mut original = ProcessGraph::default();
        let parent = original.observe(&event(1, 50, "create"));
        let mut create = event(4, 100, "create");
        create.process.as_mut().unwrap().ppid = 1;
        let valid = original.observe(&create);
        let inputs = [
            PersistInput {
                normalized: event(1, 50, "create"),
                process_instance_id: parent.instance_id,
                ..Default::default()
            },
            PersistInput {
                normalized: create,
                process_instance_id: valid.instance_id.clone(),
                ..Default::default()
            },
            PersistInput {
                normalized: event(4, 150, "terminate"),
                process_instance_id: "legacy".into(),
                ..Default::default()
            },
        ];
        let mut restored = ProcessGraph::default();
        restored.hydrate(&inputs);
        let result = restored.observe(&event(4, 200, "terminate"));
        assert_eq!(result.instance_id, valid.instance_id);
        assert_eq!(result.parent_id, valid.parent_id);
    }
    #[test]
    fn targeted_r4_successor_boundary() {
        let mut g = ProcessGraph::default();
        let old = g.observe(&event(4, 100, "create"));
        let new = g.observe(&event(4, 300, "create"));
        for (pid, at, parent) in [(5, 299, old.instance_id), (6, 300, new.instance_id)] {
            let mut child = event(pid, at, "create");
            child.process.as_mut().unwrap().ppid = 4;
            assert_eq!(g.observe(&child).parent_id, parent);
        }
        let at_boundary = g.observe(&event(4, 300, "terminate"));
        assert!(
            !g.slots
                .iter()
                .find(|s| s.id == at_boundary.instance_id)
                .unwrap()
                .confirmed
        );
        let mut same = event(4, 300, "create");
        same.process.as_mut().unwrap().process_guid =
            Some("33333333-3333-3333-3333-333333333333".into());
        g.observe(&same);
        let mut child = event(7, 301, "create");
        child.process.as_mut().unwrap().ppid = 4;
        assert!(g.observe(&child).parent_id.is_empty());
    }
    #[test]
    fn targeted_r4_precise_pid_bounds() {
        let mut g = ProcessGraph::default();
        let old = g.observe(&event(4, 100, "create"));
        let mut create = event(4, 300, "create");
        create.event_time += chrono::Duration::nanoseconds(500);
        let new = g.observe(&create);
        let mut child = event(5, 300, "create");
        child.process.as_mut().unwrap().ppid = 4;
        child.event_time += chrono::Duration::nanoseconds(499);
        assert_eq!(g.observe(&child).parent_id, old.instance_id);
        child.process.as_mut().unwrap().pid = 6;
        child.event_time += chrono::Duration::nanoseconds(1);
        assert_eq!(g.observe(&child).parent_id, new.instance_id);
    }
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

#[cfg(test)]
mod phase3_graph_tests {
    use super::*;

    fn proc_event(
        pid: i64,
        guid: &str,
        ppid: i64,
        parent_guid: &str,
        image_path: &str,
        parent_image: Option<&str>,
        time_ms: i64,
    ) -> Normalized {
        Normalized {
            agent_id: "host".into(),
            event_id: format!("ev-{pid}-{time_ms}"),
            event_time: chrono::DateTime::from_timestamp_millis(time_ms).unwrap(),
            process: Some(crate::Model::ProcessFacts {
                pid,
                ppid,
                process_guid: (!guid.is_empty()).then(|| guid.into()),
                parent_process_guid: (!parent_guid.is_empty()).then(|| parent_guid.into()),
                image_path: Some(image_path.into()),
                parent_image: parent_image.map(str::to_owned),
                action: Some("create".into()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn is_stopper(name: &str) -> bool {
        matches!(
            name.to_ascii_lowercase().as_str(),
            "explorer.exe" | "services.exe" | "svchost.exe"
        )
    }

    #[test]
    fn root_boundary_keeps_sibling_apps_under_explorer_separate() {
        let mut g = ProcessGraph::default();
        let explorer = g.observe(&proc_event(
            1200,
            "11111111-1111-1111-1111-111111111111",
            980,
            "",
            r"C:\Windows\explorer.exe",
            Some(r"C:\Windows\System32\userinit.exe"),
            100,
        ));
        let app_a = g.observe(&proc_event(
            4820,
            "22222222-2222-2222-2222-222222222222",
            1200,
            "11111111-1111-1111-1111-111111111111",
            r"C:\Users\Public\updater.exe",
            Some(r"C:\Windows\explorer.exe"),
            200,
        ));
        let child_a = g.observe(&proc_event(
            5104,
            "33333333-3333-3333-3333-333333333333",
            4820,
            "22222222-2222-2222-2222-222222222222",
            r"C:\Windows\System32\cmd.exe",
            Some(r"C:\Users\Public\updater.exe"),
            300,
        ));
        let app_b = g.observe(&proc_event(
            6000,
            "44444444-4444-4444-4444-444444444444",
            1200,
            "11111111-1111-1111-1111-111111111111",
            r"C:\Program Files\Google\Chrome\chrome.exe",
            Some(r"C:\Windows\explorer.exe"),
            400,
        ));

        assert_eq!(
            g.bounded_root_of(&child_a.instance_id, is_stopper),
            app_a.instance_id
        );
        assert_eq!(
            g.bounded_root_of(&app_b.instance_id, is_stopper),
            app_b.instance_id
        );
        assert_ne!(
            g.bounded_root_of(&child_a.instance_id, is_stopper),
            g.bounded_root_of(&app_b.instance_id, is_stopper)
        );
        assert_ne!(
            g.bounded_root_of(&app_a.instance_id, is_stopper),
            explorer.instance_id
        );

        let lineage = g.lineage_of(&child_a.instance_id, 8);
        assert_eq!(lineage.len(), 4);
        assert_eq!(lineage[0].image_name.as_deref(), Some("userinit.exe"));
        assert_eq!(lineage[0].pid, 980);
        assert_eq!(lineage[1].image_name.as_deref(), Some("explorer.exe"));
        assert_eq!(lineage[1].pid, 1200);
        assert_eq!(lineage[2].image_name.as_deref(), Some("updater.exe"));
        assert_eq!(lineage[2].pid, 4820);
        assert_eq!(lineage[2].ppid, 1200);
        assert_eq!(lineage[3].image_name.as_deref(), Some("cmd.exe"));
        assert_eq!(lineage[3].pid, 5104);
        assert_eq!(lineage[3].ppid, 4820);
    }

    #[test]
    fn root_boundary_and_lineage_work_when_explorer_started_before_agent() {
        let mut g = ProcessGraph::default();
        let app = g.observe(&proc_event(
            4820,
            "22222222-2222-2222-2222-222222222222",
            1200,
            "11111111-1111-1111-1111-111111111111",
            r"C:\Users\Public\updater.exe",
            Some(r"C:\Windows\explorer.exe"),
            200,
        ));
        let child = g.observe(&proc_event(
            5104,
            "33333333-3333-3333-3333-333333333333",
            4820,
            "22222222-2222-2222-2222-222222222222",
            r"C:\Windows\System32\cmd.exe",
            Some(r"C:\Users\Public\updater.exe"),
            300,
        ));

        assert_eq!(
            g.bounded_root_of(&child.instance_id, is_stopper),
            app.instance_id
        );
        let lineage = g.lineage_of(&child.instance_id, 8);
        assert_eq!(lineage.len(), 3);
        assert_eq!(lineage[0].image_name.as_deref(), Some("explorer.exe"));
        assert_eq!(lineage[0].pid, 1200);
        assert_eq!(lineage[2].image_name.as_deref(), Some("cmd.exe"));
    }

    #[test]
    fn self_exclusion_catches_agent_direct_children_and_grandchildren() {
        let mut g = ProcessGraph::default();
        let agent_pid = 7777;
        // Agent itself started before Sysmon collection; first observed child is wevtutil.
        let wevtutil = g.observe(&proc_event(
            8001,
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            agent_pid,
            "",
            r"C:\Windows\System32\wevtutil.exe",
            Some(r"C:\Program Files\CrystaL\crystal-agent.exe"),
            100,
        ));
        let conhost = g.observe(&proc_event(
            8002,
            "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
            8001,
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            r"C:\Windows\System32\conhost.exe",
            Some(r"C:\Windows\System32\wevtutil.exe"),
            120,
        ));
        let unrelated = g.observe(&proc_event(
            9000,
            "cccccccc-cccc-cccc-cccc-cccccccccccc",
            1200,
            "",
            r"C:\Users\Public\other.exe",
            Some(r"C:\Windows\explorer.exe"),
            150,
        ));

        assert!(g.is_self_or_descendant(&wevtutil.instance_id, agent_pid));
        assert!(g.is_self_or_descendant(&conhost.instance_id, agent_pid));
        assert!(!g.is_self_or_descendant(&unrelated.instance_id, agent_pid));
    }
}

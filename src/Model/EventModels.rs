use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};

pub const AGENT_VERSION: &str = "0.3.0-rust";
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct RawEnvelope {
    pub event_id: String,
    pub agent_id: String,
    pub source: String,
    pub source_event_key: String,
    pub event_time: DateTime<Utc>,
    pub observed_at: DateTime<Utc>,
    pub schema_version: u32,
    pub kind: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub snapshot: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xml: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ProcessFacts {
    pub pid: i64,
    #[serde(default)]
    pub ppid: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_guid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_process_guid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_line: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_file_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity_level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logon_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct NetworkFacts {
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_ip: Option<String>,
    #[serde(default)]
    pub local_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_ip: Option<String>,
    #[serde(default)]
    pub remote_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default)]
    pub pid: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_guid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_started_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct WindowsFacts {
    pub provider: String,
    pub channel: String,
    pub event_code: i64,
    #[serde(default)]
    pub record_id: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub computer: Option<String>,
    #[serde(default)]
    pub event_data: HashMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct DnsFacts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_status: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ServiceFacts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_name: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct OsOpFacts {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_pid: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_process_guid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub granted_access: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Normalized {
    pub event_id: String,
    pub agent_id: String,
    pub event_type: String,
    pub source: String,
    pub source_event_key: String,
    pub event_time: DateTime<Utc>,
    pub observed_at: DateTime<Utc>,
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub snapshot: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<ProcessFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<ServiceFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_op: Option<OsOpFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows: Option<WindowsFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentication: Option<super::AuthenticationFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rdp: Option<super::RdpFacts>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub secret_indicator: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Finding {
    pub finding_id: String,
    pub rule_id: String,
    pub points: i32,
    pub severity: String,
    pub reason: String,
    #[serde(default)]
    pub event_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_quality: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_points: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_flags: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Assessment {
    pub assessment_id: String,
    pub score: i32,
    pub severity: String,
    pub confidence: f64,
    pub track: bool,
    #[serde(default)]
    pub findings: Vec<Finding>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct PersistInput {
    pub normalized: Normalized,
    #[serde(default)]
    pub process_instance_id: String,
    #[serde(default)]
    pub parent_process_instance_id: String,
    pub assessment: Assessment,
    #[serde(default)]
    pub track_process: bool,
    #[serde(default)]
    pub track_ip: bool,
    #[serde(default)]
    pub ip_key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct TrackedEntity {
    pub entity_id: String,
    pub agent_id: String,
    pub entity_type: String,
    pub entity_key: String,
    pub status: String,
    pub severity: String,
    pub score: i32,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    #[serde(default)]
    pub findings: Vec<Finding>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Checkpoint {
    pub record_id: i64,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct CollectorHealth {
    pub collector_id: String,
    pub status: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub events_seen: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub committed_events: u64,
    #[serde(default)]
    pub consecutive_failures: u64,
    #[serde(default)]
    pub checkpoint_position: i64,
    #[serde(default)]
    pub last_success: Option<DateTime<Utc>>,
    #[serde(default)]
    pub retry_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejected_record_id: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ProcessNode {
    pub process_instance_id: String,
    #[serde(default)]
    pub parent_process_instance_id: String,
    pub process: ProcessFacts,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct TraceEvent {
    pub event_id: String,
    pub event_type: String,
    pub source: String,
    pub event_time: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<ServiceFacts>,
    pub risk_score: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspicious_behavior_score: Option<f64>,
    pub severity: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<RawEnvelope>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct TcpFlow {
    pub protocol: String,
    #[serde(default)]
    pub local_ip: Option<String>,
    #[serde(default)]
    pub local_port: u16,
    #[serde(default)]
    pub remote_ip: Option<String>,
    #[serde(default)]
    pub remote_port: u16,
    #[serde(default)]
    pub events: Vec<TraceEvent>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ProcessTrace {
    pub selector: String,
    #[serde(default)]
    pub process_tree: Vec<ProcessNode>,
    #[serde(default)]
    pub events: Vec<TraceEvent>,
    #[serde(default)]
    pub tcp_flows: Vec<TcpFlow>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct SuspiciousProcessSummary {
    pub pid: i64,
    #[serde(default)]
    pub ppid: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_image: Option<String>,
    #[serde(default)]
    pub process_instance_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parent_process_instance_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logon_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct LineageNode {
    pub pid: i64,
    #[serde(default)]
    pub ppid: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_name: Option<String>,
    pub process_instance_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct MatchedRuleContribution {
    pub rule_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rule_version: String,
    pub group: String,
    pub base_points: f64,
    pub effective_points: f64,
    pub link_type: String,
    pub event_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_flags: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct EvidenceRef {
    pub event_id: String,
    #[serde(default)]
    pub pid: i64,
    #[serde(default)]
    pub ppid: i64,
    pub category: String,
    #[serde(default)]
    pub record_id: i64,
    pub link_type: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct SuspiciousMark {
    pub mark_id: String,
    pub dedupe_key: String,
    pub detected_at: DateTime<Utc>,
    pub event_time: DateTime<Utc>,
    pub agent_id: String,
    pub status: String,
    pub suspicious_behavior_score: f64,
    pub severity: String,
    pub rule_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rule_version: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub summary: String,
    #[serde(default)]
    pub matched_rules: Vec<MatchedRuleContribution>,
    #[serde(default)]
    pub diversity_bonus: f64,
    pub root_process_instance_id: String,
    pub process: SuspiciousProcessSummary,
    #[serde(default)]
    pub lineage: Vec<LineageNode>,
    #[serde(default)]
    pub evidence_refs: Vec<EvidenceRef>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct EventDetail {
    pub event_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub process_instance_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized: Option<Normalized>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assessment: Option<Assessment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_record: Option<Value>,
    pub raw_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<RawEnvelope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context_events: Vec<TraceEvent>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ReplayCalibrationSummary {
    pub rule_pack_version: String,
    pub events_replayed: usize,
    pub suspicious_marks_emitted: usize,
    #[serde(default)]
    pub rule_hit_counts: BTreeMap<String, usize>,
    #[serde(default)]
    pub severity_counts: BTreeMap<String, usize>,
    #[serde(default)]
    pub marks: Vec<SuspiciousMark>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum RdpEvidenceType {
    AuthenticationObserved,
    AuthenticationFailure,
    SessionLogon,
    ShellStart,
    Disconnect,
    Reconnect,
    Logoff,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RdpFacts {
    pub evidence: RdpEvidenceType,
    pub source_event_id: String,
    pub source_event_key: String,
    #[serde(default)]
    pub source_generation: Option<String>,
    pub timestamp: DateTime<Utc>,
    pub reporting_host: Option<String>,
    pub account: Option<String>,
    pub domain: Option<String>,
    pub source_ip: Option<String>,
    pub session_id: Option<u32>,
    pub session_name: Option<String>,
    pub logon_id: Option<String>,
    pub activity_id: Option<String>,
    // LSM also reports console sessions; absent address does not prove RDP.
    pub remote_transport_observed: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RdpSessionAnalysis {
    pub anchor_event_id: Option<String>,
    pub evidence: Vec<RdpFacts>,
    pub association: String,
    pub desktop_observed: bool,
    pub last_evidence: RdpEvidenceType,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RdpAnalysis {
    pub sessions: Vec<RdpSessionAnalysis>,
    pub truncated: bool,
}

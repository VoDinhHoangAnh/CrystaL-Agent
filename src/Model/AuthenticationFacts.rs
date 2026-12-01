use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum AuthenticationOutcome {
    Success,
    Failure,
    #[default]
    Unknown,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum AuthenticationEvidence {
    SuccessfulLogon,
    FailedLogon,
    ExplicitCredentials,
    TicketRequest,
    CredentialValidation,
    #[default]
    Lockout,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AuthenticationFacts {
    pub source_event_id: String,
    pub source_event_key: String,
    pub event_code: i64,
    pub timestamp: DateTime<Utc>,
    pub reporting_host: Option<String>,
    pub subject_account: Option<String>,
    pub subject_domain: Option<String>,
    pub subject_sid: Option<String>,
    pub target_account: Option<String>,
    pub target_domain: Option<String>,
    pub target_sid: Option<String>,
    pub logon_type: Option<u32>,
    pub subject_logon_id: Option<String>,
    pub logon_id: Option<String>,
    pub logon_guid: Option<String>,
    pub authentication_package: Option<String>,
    pub source_ip: Option<String>,
    pub source_port: Option<u16>,
    pub workstation: Option<String>,
    pub outcome: AuthenticationOutcome,
    pub status: Option<String>,
    pub substatus: Option<String>,
    pub evidence: AuthenticationEvidence,
    pub established_network_session: bool,
    pub remote_interactive: bool,
}

use crate::Model::{
    AuthenticationEvidence as Evidence, AuthenticationFacts, AuthenticationOutcome as Outcome,
    Normalized,
};
use std::{collections::HashMap, net::IpAddr};

pub(crate) fn field(data: &HashMap<String, String>, key: &str) -> Option<String> {
    data.get(key)
        .filter(|s| !s.trim().is_empty() && s.as_str() != "-")
        .cloned()
}
pub(crate) fn ip(value: Option<String>) -> Option<String> {
    let address = value?.parse::<IpAddr>().ok()?;
    if address.is_unspecified() {
        return None;
    }
    Some(match address {
        IpAddr::V6(v) => v
            .to_ipv4_mapped()
            .map_or_else(|| v.to_string(), |v| v.to_string()),
        v => v.to_string(),
    })
}
pub(crate) fn map_auth(
    out: &mut Normalized,
    system: &HashMap<String, String>,
    data: &HashMap<String, String>,
    id: i64,
) {
    if system.get("Channel").map(String::as_str) != Some("Security")
        || system.get("Provider").map(String::as_str) != Some("Microsoft-Windows-Security-Auditing")
    {
        return;
    }
    let evidence = match id {
        4624 => Evidence::SuccessfulLogon,
        4625 => Evidence::FailedLogon,
        4648 => Evidence::ExplicitCredentials,
        4740 => Evidence::Lockout,
        4768 | 4769 | 4771 => Evidence::TicketRequest,
        4776 => Evidence::CredentialValidation,
        _ => return,
    };
    let status = field(data, "Status");
    let outcome = match id {
        4624 => Outcome::Success,
        4625 | 4771 => Outcome::Failure,
        4768 | 4769 | 4776 => match status.as_deref().map(str::trim).and_then(|s| {
            u32::from_str_radix(
                s.strip_prefix("0x")
                    .or_else(|| s.strip_prefix("0X"))
                    .unwrap_or(s),
                16,
            )
            .ok()
        }) {
            Some(0) => Outcome::Success,
            Some(_) => Outcome::Failure,
            None => Outcome::Unknown,
        },
        _ => Outcome::Unknown,
    };
    let logon_type = field(data, "LogonType").and_then(|s| s.parse().ok());
    out.authentication = Some(AuthenticationFacts {
        source_event_id: out.event_id.clone(),
        source_event_key: out.source_event_key.clone(),
        event_code: id,
        timestamp: field(system, "SystemTime")
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(&s).ok())
            .map(|t| t.with_timezone(&chrono::Utc))
            .unwrap_or(out.event_time),
        reporting_host: field(system, "Computer"),
        subject_account: field(data, "SubjectUserName"),
        subject_domain: field(data, "SubjectDomainName"),
        subject_sid: field(data, "SubjectUserSid"),
        target_account: field(data, "TargetUserName"),
        target_domain: if id == 4740 {
            None
        } else {
            field(data, "TargetDomainName")
        },
        target_sid: field(data, "TargetUserSid").or_else(|| field(data, "TargetSid")),
        logon_type,
        subject_logon_id: field(data, "SubjectLogonId"),
        logon_id: field(data, "TargetLogonId"),
        logon_guid: field(data, "LogonGuid"),
        authentication_package: field(data, "AuthenticationPackageName")
            .or_else(|| field(data, "PackageName")),
        source_ip: ip(field(data, "IpAddress")),
        source_port: field(data, "IpPort").and_then(|s| s.parse().ok()),
        workstation: field(data, "WorkstationName")
            .or_else(|| field(data, "Workstation"))
            .or_else(|| field(data, "CallerComputerName"))
            .or_else(|| {
                if id == 4740 {
                    field(data, "TargetDomainName")
                } else {
                    None
                }
            }),
        outcome,
        status,
        substatus: field(data, "SubStatus"),
        evidence,
        established_network_session: id == 4624 && matches!(logon_type, Some(3 | 8 | 10)),
        remote_interactive: logon_type == Some(10),
    });
    out.event_type = "authentication".into();
}

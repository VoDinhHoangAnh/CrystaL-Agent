use crate::{Config::EventGroup, Model::RawEnvelope};
use chrono::Utc;
use std::{process::Command, sync::atomic::AtomicBool};
use windows_sys::Win32::{Foundation::GetLastError, System::EventLog::*};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceError {
    Missing,
    Disabled,
    AccessDenied,
    Query,
    PrivacyValidation,
    InvalidIdentity,
    InvalidTime,
    Reset,
    Gap,
}
impl SourceError {
    pub fn code(self) -> &'static str {
        match self {
            Self::Missing => "channel_absent",
            Self::Disabled => "channel_disabled",
            Self::AccessDenied => "access_denied",
            Self::Query => "query_failed",
            Self::PrivacyValidation => "privacy_validation",
            Self::InvalidIdentity => "invalid_source_identity",
            Self::InvalidTime => "invalid_source_time",
            Self::Reset => "source_generation_changed",
            Self::Gap => "possible_source_gap",
        }
    }
}
pub fn provider(channel: &str, id: u32) -> Option<&'static str> {
    match (channel, id) {
        (
            "Security",
            4624 | 4625 | 4648 | 4688 | 4689 | 4740 | 4768 | 4769 | 4771 | 4776 | 5156,
        ) => Some("Microsoft-Windows-Security-Auditing"),
        ("Microsoft-Windows-Sysmon/Operational", 1 | 3 | 5 | 22) => {
            Some("Microsoft-Windows-Sysmon")
        }
        ("Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", 1149) => {
            Some("Microsoft-Windows-TerminalServices-RemoteConnectionManager")
        }
        ("System", 7036 | 7045) => Some("Service Control Manager"),
        _ => None,
    }
}
pub fn valid_group(group: &EventGroup) -> bool {
    !group.event_ids.is_empty()
        && group
            .event_ids
            .iter()
            .all(|id| provider(&group.channel, *id).is_some())
}
pub fn query_filter(channel: &str, ids: &[u32], checkpoint: i64) -> Result<String, SourceError> {
    let terms = ids
        .iter()
        .map(|id| {
            let p = provider(channel, *id).ok_or(SourceError::InvalidIdentity)?;
            Ok(format!("(EventID={id} and Provider[@Name='{p}'])"))
        })
        .collect::<Result<Vec<_>, SourceError>>()?;
    if terms.is_empty() {
        return Err(SourceError::InvalidIdentity);
    }
    Ok(format!(
        "*[System[(EventRecordID > {checkpoint}) and ({})]]",
        terms.join(" or ")
    ))
}
struct Handle(EVT_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            EvtClose(self.0);
        }
    }
}
fn last_error() -> SourceError {
    classify_error(unsafe { GetLastError() })
}
pub fn classify_error(code: u32) -> SourceError {
    match code {
        5 => SourceError::AccessDenied,
        15007 | 2 => SourceError::Missing,
        _ => SourceError::Query,
    }
}
// Read-only native APIs give locale-independent error codes and file creation evidence.
pub fn source_generation(channel: &str) -> Result<String, SourceError> {
    inspect_source(channel).generation
}

pub struct SourceInspection {
    pub present: Option<bool>,
    pub enabled: Option<bool>,
    pub generation: Result<String, SourceError>,
}
impl From<Result<String, SourceError>> for SourceInspection {
    fn from(generation: Result<String, SourceError>) -> Self {
        let present = match &generation {
            Ok(_) | Err(SourceError::Disabled) => Some(true),
            Err(SourceError::Missing) => Some(false),
            _ => None,
        };
        let enabled = match &generation {
            Ok(_) => Some(true),
            Err(SourceError::Disabled) => Some(false),
            _ => None,
        };
        Self {
            present,
            enabled,
            generation,
        }
    }
}
pub fn inspect_source(channel: &str) -> SourceInspection {
    let mut present = None;
    let mut enabled = None;
    let generation = (|| {
        if channel.contains('\0') {
            return Err(SourceError::InvalidIdentity);
        }
        let wide: Vec<u16> = channel.encode_utf16().chain(Some(0)).collect();
        unsafe {
            let config = EvtOpenChannelConfig(0, wide.as_ptr(), 0);
            if config == 0 {
                let error = last_error();
                if error == SourceError::Missing {
                    present = Some(false);
                }
                return Err(error);
            }
            present = Some(true);
            let config = Handle(config);
            let mut value = EVT_VARIANT::default();
            let mut used = 0;
            if EvtGetChannelConfigProperty(
                config.0,
                EvtChannelConfigEnabled,
                0,
                size_of::<EVT_VARIANT>() as u32,
                &mut value,
                &mut used,
            ) == 0
            {
                return Err(last_error());
            }
            if value.Type != EvtVarTypeBoolean as u32 {
                return Err(SourceError::Query);
            }
            enabled = Some(value.Anonymous.BooleanVal != 0);
            if enabled == Some(false) {
                return Err(SourceError::Disabled);
            }
            let log = EvtOpenLog(0, wide.as_ptr(), EvtOpenChannelPath);
            if log == 0 {
                return Err(last_error());
            }
            let log = Handle(log);
            if EvtGetLogInfo(
                log.0,
                EvtLogCreationTime,
                size_of::<EVT_VARIANT>() as u32,
                &mut value,
                &mut used,
            ) == 0
            {
                return Err(last_error());
            }
            if value.Type != EvtVarTypeFileTime as u32 || value.Anonymous.FileTimeVal == 0 {
                return Err(SourceError::Query);
            }
            Ok(format!("{:016x}", value.Anonymous.FileTimeVal))
        }
    })();
    SourceInspection {
        present,
        enabled,
        generation,
    }
}
pub fn query(
    channel: &str,
    filter: &str,
    newest: bool,
    count: usize,
    stop: &AtomicBool,
) -> Result<Vec<String>, SourceError> {
    let mut command = Command::new("wevtutil.exe");
    command.args([
        "qe",
        channel,
        &format!("/q:{filter}"),
        if newest { "/rd:true" } else { "/rd:false" },
        &format!("/c:{count}"),
        "/f:xml",
    ]);
    let output = super::WindowsEventCollector::run_command_interruptible(command, stop)
        .map_err(|_| SourceError::Query)?;
    if !output.status.success() {
        return Err(classify_error(output.status.code().unwrap_or(1) as u32));
    }
    let text = String::from_utf8(output.stdout).map_err(|_| SourceError::Query)?;
    super::WindowsEventCollector::split_events(&text).map_err(|_| SourceError::PrivacyValidation)
}
pub fn metadata_identity(xml: &str) -> Result<String, SourceError> {
    let (system, _) =
        crate::Normalize::parse_event_xml(xml).map_err(|_| SourceError::InvalidIdentity)?;
    let fields = [
        "Computer",
        "Channel",
        "Provider",
        "EventID",
        "EventRecordID",
        "SystemTime",
    ];
    let values = fields
        .iter()
        .map(|key| {
            system
                .get(*key)
                .filter(|s| !s.trim().is_empty())
                .cloned()
                .ok_or(SourceError::InvalidIdentity)
        })
        .collect::<Result<Vec<_>, _>>()?;
    // Identity material must survive the privacy boundary unchanged. Do not
    // retain a digest of a recognized credential hidden in source metadata.
    if crate::Privacy::PrivacyPolicy::default()
        .sanitize(&values)
        .map_err(|_| SourceError::PrivacyValidation)?
        != values
    {
        return Err(SourceError::InvalidIdentity);
    }
    Ok(uuid::Uuid::new_v5(
        &uuid::Uuid::NAMESPACE_OID,
        &serde_json::to_vec(&values).map_err(|_| SourceError::InvalidIdentity)?,
    )
    .to_string())
}
pub fn envelope(
    xml: String,
    channel: &str,
    ids: &[u32],
    generation: &str,
    agent: &str,
) -> Result<RawEnvelope, SourceError> {
    let (code, record, time) =
        crate::Normalize::event_metadata(&xml).map_err(|error| match error {
            crate::Normalize::MetadataError::InvalidIdentity => SourceError::InvalidIdentity,
            crate::Normalize::MetadataError::InvalidTime => SourceError::InvalidTime,
        })?;
    let (system, _) =
        crate::Normalize::parse_event_xml(&xml).map_err(|_| SourceError::InvalidIdentity)?;
    let id = u32::try_from(code).map_err(|_| SourceError::InvalidIdentity)?;
    if !ids.contains(&id)
        || system.get("Channel").map(String::as_str) != Some(channel)
        || system.get("Provider").map(String::as_str) != provider(channel, id)
        || provider(channel, id).is_none()
    {
        return Err(SourceError::InvalidIdentity);
    }
    let fingerprint = metadata_identity(&xml)?;
    let identity_material = (agent.to_owned(), generation.to_owned());
    if crate::Privacy::PrivacyPolicy::default()
        .sanitize(&identity_material)
        .map_err(|_| SourceError::PrivacyValidation)?
        != identity_material
    {
        return Err(SourceError::InvalidIdentity);
    }
    let identity = uuid::Uuid::new_v5(
        &uuid::Uuid::NAMESPACE_OID,
        &serde_json::to_vec(&(agent, generation, &fingerprint))
            .map_err(|_| SourceError::InvalidIdentity)?,
    )
    .to_string();
    Ok(RawEnvelope {
        event_id: identity.clone(),
        agent_id: agent.into(),
        source: channel.into(),
        source_event_key: format!("v2:{identity}|{record}"),
        event_time: time.ok_or(SourceError::InvalidTime)?,
        observed_at: Utc::now(),
        schema_version: 2,
        kind: "winevent".into(),
        snapshot: false,
        xml: Some(xml),
        payload: Some(
            serde_json::json!({"source_generation": generation, "source_fingerprint": fingerprint}),
        ),
    })
}
pub fn verify_anchor(
    saved_generation: &str,
    generation: &str,
    saved_fingerprint: &str,
    anchor: &[String],
) -> Result<(), SourceError> {
    if saved_generation != generation {
        return Err(SourceError::Reset);
    }
    if anchor.is_empty() {
        return Err(SourceError::Gap);
    }
    if anchor.len() != 1 || metadata_identity(&anchor[0])? != saved_fingerprint {
        return Err(SourceError::Reset);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn targeted_r3_metadata_errors() {
        let make = |xml| {
            envelope(
                xml,
                "Microsoft-Windows-Sysmon/Operational",
                &[1],
                "g",
                "host",
            )
        };
        assert_eq!(make(xml(0)).unwrap_err(), SourceError::InvalidIdentity);
        assert_eq!(
            make(xml(1).replace("2026-11-29T00:00:00Z", "bad")).unwrap_err(),
            SourceError::InvalidTime
        );
        assert_eq!(
            make("<Event><System>".into()).unwrap_err(),
            SourceError::InvalidIdentity
        );
    }
    fn xml(record: i64) -> String {
        format!(
            "<Event><System><Provider Name=\"Microsoft-Windows-Sysmon\"/><EventID>1</EventID><EventRecordID>{record}</EventRecordID><TimeCreated SystemTime=\"2026-11-29T00:00:00Z\"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>test-host</Computer></System></Event>"
        )
    }
    #[test]
    fn identity_and_generations() {
        let make = |g| {
            envelope(
                xml(7),
                "Microsoft-Windows-Sysmon/Operational",
                &[1],
                g,
                "host",
            )
            .unwrap()
        };
        assert_eq!(make("a").event_id, make("a").event_id);
        assert_ne!(make("a").event_id, make("b").event_id);
        assert!(
            metadata_identity(&xml(7).replace("test-host", "password=SYNTHETIC_METADATA")).is_err()
        );
        assert!(envelope(xml(7), "Security", &[1], "a", "host").is_err());
        assert!(
            envelope(
                xml(7).replace("Microsoft-Windows-Sysmon\"", "fake\""),
                "Microsoft-Windows-Sysmon/Operational",
                &[1],
                "a",
                "host"
            )
            .is_err()
        );
    }
    #[test]
    fn replay_reset_and_retention_are_explicit() {
        let fingerprint = metadata_identity(&xml(7)).unwrap();
        assert_eq!(verify_anchor("a", "a", &fingerprint, &[xml(7)]), Ok(()));
        assert_eq!(
            verify_anchor("a", "b", &fingerprint, &[xml(7)]),
            Err(SourceError::Reset)
        );
        assert_eq!(
            verify_anchor("a", "a", &fingerprint, &[]),
            Err(SourceError::Gap)
        );
        assert_eq!(
            verify_anchor("a", "a", &fingerprint, &[xml(8)]),
            Err(SourceError::Reset)
        );
        assert!(query_filter("Security", &[1], 0).is_err());
        assert!(
            query_filter("Security", &[4688], 7)
                .unwrap()
                .contains("EventRecordID > 7")
        );
    }
    #[test]
    fn native_errors_are_not_empty_success() {
        assert_eq!(classify_error(5), SourceError::AccessDenied);
        assert_eq!(classify_error(15007), SourceError::Missing);
        assert_eq!(classify_error(1), SourceError::Query);
    }
}

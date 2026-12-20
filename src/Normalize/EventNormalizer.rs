use chrono::{DateTime, Utc};
use quick_xml::{Reader, events::Event};
use std::collections::HashMap;

use crate::{
    Config::Config,
    Model::{
        DnsFacts, NetworkFacts, Normalized, OsOpFacts, ProcessFacts, RawEnvelope, SCHEMA_VERSION,
        ServiceFacts, WindowsFacts,
    },
    Privacy,
};

type EventFields = HashMap<String, String>;
type ParsedEvent = (EventFields, EventFields);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MetadataError {
    InvalidIdentity,
    InvalidTime,
}

pub(crate) fn event_metadata(
    xml: &str,
) -> Result<(i64, i64, Option<DateTime<Utc>>), MetadataError> {
    let (system, _) = parse_event_xml(xml).map_err(|_| MetadataError::InvalidIdentity)?;
    let record = num(&system, "EventRecordID");
    if record <= 0 || num(&system, "EventID") <= 0 {
        return Err(MetadataError::InvalidIdentity);
    }
    Ok((
        num(&system, "EventID"),
        record,
        Some(parse_time(get(&system, "SystemTime")).ok_or(MetadataError::InvalidTime)?),
    ))
}

pub fn normalize(raw: &RawEnvelope, cfg: &Config) -> Result<Normalized, String> {
    // Validate every raw carrier, even when normalization does not map it to typed facts.
    let protected: RawEnvelope = cfg.privacy_policy().sanitize(raw)?;
    let mut original_command_secret = false;
    let mut out = Normalized {
        event_id: raw.event_id.clone(),
        agent_id: raw.agent_id.clone(),
        event_type: raw.kind.clone(),
        source: raw.source.clone(),
        source_event_key: raw.source_event_key.clone(),
        event_time: raw.event_time,
        observed_at: raw.observed_at,
        schema_version: raw.schema_version.max(SCHEMA_VERSION),
        snapshot: raw.snapshot,
        ..Default::default()
    };
    if let Some(xml) = protected.xml.as_deref() {
        // Only derive the boolean risk signal from the original. Mapping values
        // must use protected XML: flattening original nested fields loses labels.
        if cfg.collect_command_line {
            let (_, original_data) = parse_event_xml(raw.xml.as_deref().unwrap_or_default())
                .map_err(|_| "privacy: invalid event XML; event not committed")?;
            original_command_secret = original_data
                .get("CommandLine")
                .is_some_and(|command| Privacy::contains_secret(command));
        }
        let (system, data) =
            parse_event_xml(xml).map_err(|_| "privacy: invalid event XML; event not committed")?;
        let event_id = parse_number(system.get("EventID").map(String::as_str).unwrap_or(""));
        let event_fields = data
            .iter()
            .map(|(k, v)| (k.clone(), Privacy::redact(v).0))
            .collect();
        out.windows = Some(WindowsFacts {
            provider: system.get("Provider").cloned().unwrap_or_default(),
            channel: system.get("Channel").cloned().unwrap_or_default(),
            event_code: event_id,
            record_id: parse_number(
                system
                    .get("EventRecordID")
                    .map(String::as_str)
                    .unwrap_or(""),
            ),
            computer: system.get("Computer").cloned(),
            event_data: event_fields,
        });
        out.event_type = "winevent".into();
        if system.get("Channel").map(String::as_str) == Some("Security")
            && system.get("Provider").map(String::as_str)
                == Some("Microsoft-Windows-Security-Auditing")
            && matches!(
                event_id,
                4624 | 4625 | 4648 | 4740 | 4768 | 4769 | 4771 | 4776
            )
        {
            event_metadata(xml).map_err(|_| "invalid authentication source metadata")?;
        }
        map_event(&mut out, &system, &data, event_id);
        crate::Service::NetworkLogin::map_auth(&mut out, &system, &data, event_id);
        crate::Service::NetworkLogin::map_rdp(&mut out, &system, &data, event_id)?;
        if let Some(rdp) = out.rdp.as_mut() {
            rdp.source_generation = protected
                .payload
                .as_ref()
                .and_then(|p| p.get("source_generation"))
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
    }
    if let Some(payload) = &protected.payload {
        if let Some(value) = payload.get("process") {
            original_command_secret = cfg.collect_command_line
                && raw
                    .payload
                    .as_ref()
                    .and_then(|payload| payload.get("process"))
                    .and_then(|process| process.get("command_line"))
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(Privacy::contains_secret);
            let p = serde_json::from_value::<ProcessFacts>(value.clone())
                .map_err(|_| "privacy: invalid process payload; event not committed")?;
            out.process = Some(p);
            out.event_type = "process".into();
        }
        if let Some(value) = payload.get("network") {
            let n = serde_json::from_value::<NetworkFacts>(value.clone())
                .map_err(|_| "privacy: invalid network payload; event not committed")?;
            out.network = Some(n);
            if out.event_type.is_empty() {
                out.event_type = "network".into();
            }
        }
    }
    if let Some(p) = out.process.as_mut() {
        if !cfg.collect_command_line {
            p.command_line = None;
        }
        if let Some(cmd) = p.command_line.as_deref() {
            let (safe, found) = Privacy::redact(cmd);
            if cfg.redact_command_line || found {
                p.command_line = Some(safe);
            }
            out.secret_indicator = found || original_command_secret;
        }
        if p.image_name.is_none() {
            p.image_name = p
                .image_path
                .as_deref()
                .and_then(|s| s.rsplit(['\\', '/']).next())
                .map(str::to_owned);
        }
    }
    cfg.privacy_policy().sanitize(&out)
}

pub(crate) fn parse_event_xml(xml: &str) -> Result<ParsedEvent, Box<dyn std::error::Error>> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut stack = Vec::<String>::new();
    let mut system = HashMap::new();
    let mut data = HashMap::new();
    let mut current_name = None;
    loop {
        let event = reader.read_event()?;
        if let Event::Start(e) | Event::Empty(e) = &event
            && stack == ["Event", "System"]
            && e.local_name().as_ref() == b"Correlation"
        {
            for attr in e.attributes() {
                let attr = attr?;
                if attr.key.local_name().as_ref() == b"ActivityID" {
                    system.insert(
                        "ActivityID".into(),
                        attr.decode_and_unescape_value(reader.decoder())?
                            .into_owned(),
                    );
                }
            }
        }
        match event {
            Event::Start(e) => {
                let tag = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if stack == ["Event", "System"]
                    && tag == "Provider"
                    && let Some(attr) = e
                        .attributes()
                        .flatten()
                        .find(|a| a.key.local_name().as_ref() == b"Name")
                {
                    system.insert(
                        "Provider".into(),
                        attr.decode_and_unescape_value(reader.decoder())?
                            .into_owned(),
                    );
                }
                if tag == "Data" {
                    current_name = e
                        .attributes()
                        .flatten()
                        .find(|a| a.key.local_name().as_ref() == b"Name")
                        .map(|a| {
                            a.decode_and_unescape_value(reader.decoder())
                                .map(|v| v.into_owned())
                        })
                        .transpose()?;
                }
                if stack == ["Event", "System"]
                    && tag == "TimeCreated"
                    && let Some(attr) = e
                        .attributes()
                        .flatten()
                        .find(|a| a.key.local_name().as_ref() == b"SystemTime")
                {
                    system.insert(
                        "SystemTime".into(),
                        attr.decode_and_unescape_value(reader.decoder())?
                            .into_owned(),
                    );
                }
                stack.push(tag);
            }
            Event::Empty(e) => {
                let tag = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if stack == ["Event", "System"]
                    && tag == "Provider"
                    && let Some(attr) = e
                        .attributes()
                        .flatten()
                        .find(|a| a.key.local_name().as_ref() == b"Name")
                {
                    system.insert(
                        "Provider".into(),
                        attr.decode_and_unescape_value(reader.decoder())?
                            .into_owned(),
                    );
                }
                if stack == ["Event", "System"]
                    && tag == "TimeCreated"
                    && let Some(attr) = e
                        .attributes()
                        .flatten()
                        .find(|a| a.key.local_name().as_ref() == b"SystemTime")
                {
                    system.insert(
                        "SystemTime".into(),
                        attr.decode_and_unescape_value(reader.decoder())?
                            .into_owned(),
                    );
                }
            }
            Event::Text(e) => {
                let text = e.xml_content()?.into_owned();
                append_field(&stack, &current_name, &mut system, &mut data, &text);
            }
            Event::CData(e) => {
                append_field(&stack, &current_name, &mut system, &mut data, &e.decode()?)
            }
            Event::GeneralRef(e) => {
                let entity = format!("&{};", e.decode()?);
                let text = quick_xml::escape::unescape(&entity)?;
                append_field(&stack, &current_name, &mut system, &mut data, &text);
            }
            Event::End(e) => {
                let tag = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if tag == "Data" {
                    current_name = None;
                }
                stack.pop();
            }
            Event::Eof => break,
            _ => {}
        }
    }
    Ok((system, data))
}

fn append_field(
    stack: &[String],
    name: &Option<String>,
    system: &mut EventFields,
    data: &mut EventFields,
    text: &str,
) {
    if stack.iter().any(|s| s == "EventData")
        && let Some(key) = name
    {
        data.entry(key.clone()).or_default().push_str(text);
    } else if stack.len() == 4
        && stack[0] == "Event"
        && stack[1] == "UserData"
        && stack[2] == "EventXML"
    {
        data.entry(stack[3].clone()).or_default().push_str(text);
    } else if stack.len() == 3
        && stack[0] == "Event"
        && stack[1] == "System"
        && let Some(key) = stack.last()
    {
        system.entry(key.clone()).or_default().push_str(text);
    }
}

fn map_event(
    out: &mut Normalized,
    system: &HashMap<String, String>,
    data: &HashMap<String, String>,
    id: i64,
) {
    let provider = system
        .get("Provider")
        .map(String::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let channel = system
        .get("Channel")
        .map(String::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(provider.as_str(), "microsoft-windows-sysmon" | "sysmon")
        || matches!(
            channel.as_str(),
            "microsoft-windows-sysmon/operational" | "sysmon"
        )
    {
        match id {
            1 => {
                out.event_type = "process".into();
                out.process = Some(ProcessFacts {
                    pid: num(data, "ProcessId"),
                    ppid: num(data, "ParentProcessId"),
                    process_guid: opt(data, "ProcessGuid"),
                    parent_process_guid: opt(data, "ParentProcessGuid"),
                    image_path: opt(data, "Image"),
                    command_line: opt(data, "CommandLine"),
                    user: opt(data, "User"),
                    started_at: parse_sysmon_time(get(data, "UtcTime"))
                        .or_else(|| parse_time(get(system, "SystemTime"))),
                    action: Some("create".into()),
                    sha256: opt(data, "Hashes").and_then(|s| extract_sha(&s)),
                    parent_image: opt(data, "ParentImage"),
                    original_file_name: opt(data, "OriginalFileName"),
                    integrity_level: opt(data, "IntegrityLevel"),
                    logon_id: normalize_logon_id(opt(data, "LogonId")),
                    ..Default::default()
                });
            }
            5 => {
                out.event_type = "process".into();
                out.process = Some(ProcessFacts {
                    pid: num(data, "ProcessId"),
                    process_guid: opt(data, "ProcessGuid"),
                    image_path: opt(data, "Image"),
                    ended_at: parse_sysmon_time(get(data, "UtcTime"))
                        .or_else(|| parse_time(get(system, "SystemTime"))),
                    action: Some("terminate".into()),
                    ..Default::default()
                });
            }
            3 => {
                let mut n = NetworkFacts {
                    protocol: get(data, "Protocol").to_ascii_lowercase(),
                    direction: Some(
                        match get(data, "Initiated") {
                            "true" => "outbound",
                            "false" => "inbound",
                            _ => "unknown",
                        }
                        .into(),
                    ),
                    lifecycle: Some("connection_reported".into()),
                    local_ip: address(data, "SourceIp"),
                    local_port: port(data, "SourcePort"),
                    remote_ip: address(data, "DestinationIp"),
                    remote_port: port(data, "DestinationPort"),
                    pid: num(data, "ProcessId"),
                    process_guid: opt(data, "ProcessGuid"),
                    ..Default::default()
                };
                orient_network(&mut n);
                out.process = Some(ProcessFacts {
                    pid: n.pid,
                    process_guid: n.process_guid.clone(),
                    image_path: opt(data, "Image"),
                    action: Some("network".into()),
                    ..Default::default()
                });
                out.network = Some(n);
                out.event_type = "network".into();
            }
            8 => {
                out.event_type = "os_op".into();
                out.process = Some(ProcessFacts {
                    pid: num(data, "SourceProcessId"),
                    process_guid: opt(data, "SourceProcessGuid"),
                    image_path: opt(data, "SourceImage"),
                    user: opt(data, "SourceUser"),
                    action: Some("create_remote_thread".into()),
                    ..Default::default()
                });
                out.os_op = Some(OsOpFacts {
                    kind: "create_remote_thread".into(),
                    target_image: opt(data, "TargetImage"),
                    target_pid: parse_opt_num(data, "TargetProcessId"),
                    target_process_guid: opt(data, "TargetProcessGuid"),
                    ..Default::default()
                });
            }
            10 => {
                out.event_type = "os_op".into();
                out.process = Some(ProcessFacts {
                    pid: num(data, "SourceProcessId"),
                    process_guid: opt(data, "SourceProcessGUID")
                        .or_else(|| opt(data, "SourceProcessGuid")),
                    image_path: opt(data, "SourceImage"),
                    user: opt(data, "SourceUser"),
                    action: Some("process_access".into()),
                    ..Default::default()
                });
                out.os_op = Some(OsOpFacts {
                    kind: "process_access".into(),
                    target_image: opt(data, "TargetImage"),
                    target_pid: parse_opt_num(data, "TargetProcessId"),
                    target_process_guid: opt(data, "TargetProcessGUID")
                        .or_else(|| opt(data, "TargetProcessGuid")),
                    granted_access: opt(data, "GrantedAccess").map(|v| v.to_ascii_lowercase()),
                    ..Default::default()
                });
            }
            11 => {
                out.event_type = "os_op".into();
                out.process = Some(ProcessFacts {
                    pid: num(data, "ProcessId"),
                    process_guid: opt(data, "ProcessGuid"),
                    image_path: opt(data, "Image"),
                    user: opt(data, "User"),
                    action: Some("file_create".into()),
                    ..Default::default()
                });
                out.os_op = Some(OsOpFacts {
                    kind: "file_create".into(),
                    target_path: opt(data, "TargetFilename"),
                    ..Default::default()
                });
            }
            12 | 13 => {
                out.event_type = "os_op".into();
                out.process = Some(ProcessFacts {
                    pid: num(data, "ProcessId"),
                    process_guid: opt(data, "ProcessGuid"),
                    image_path: opt(data, "Image"),
                    user: opt(data, "User"),
                    action: Some("registry_set".into()),
                    ..Default::default()
                });
                out.os_op = Some(OsOpFacts {
                    kind: "registry_set".into(),
                    target_path: opt(data, "TargetObject"),
                    details: opt(data, "Details"),
                    ..Default::default()
                });
            }
            22 => {
                out.event_type = "network".into();
                let n = NetworkFacts {
                    protocol: "dns".into(),
                    pid: num(data, "ProcessId"),
                    process_guid: opt(data, "ProcessGuid"),
                    ..Default::default()
                };
                out.process = Some(ProcessFacts {
                    pid: n.pid,
                    process_guid: n.process_guid.clone(),
                    image_path: opt(data, "Image"),
                    action: Some("dns_query".into()),
                    ..Default::default()
                });
                out.network = Some(n);
                out.dns = Some(DnsFacts {
                    query_name: opt(data, "QueryName").map(|q| q.to_ascii_lowercase()),
                    resolved_ips: extract_dns_ips(get(data, "QueryResults")),
                    query_status: opt(data, "QueryStatus"),
                });
            }
            _ => {}
        }
    } else if (channel == "security" || provider == "microsoft-windows-security-auditing")
        && (id == 4688 || id == 4689)
    {
        let create = id == 4688;
        out.event_type = "process".into();
        out.process = Some(ProcessFacts {
            pid: parse_number(
                data.get(if create { "NewProcessId" } else { "ProcessId" })
                    .map(String::as_str)
                    .unwrap_or(""),
            ),
            ppid: if create { num(data, "ProcessId") } else { 0 },
            image_path: opt(
                data,
                if create {
                    "NewProcessName"
                } else {
                    "ProcessName"
                },
            ),
            parent_image: if create {
                opt(data, "ParentProcessName")
            } else {
                None
            },
            command_line: opt(data, "CommandLine"),
            user: opt(data, "SubjectUserName"),
            logon_id: normalize_logon_id(opt(data, "SubjectLogonId")),
            started_at: if create {
                parse_time(get(system, "SystemTime"))
            } else {
                None
            },
            ended_at: if create {
                None
            } else {
                parse_time(get(system, "SystemTime"))
            },
            action: Some(if create { "create" } else { "terminate" }.into()),
            ..Default::default()
        });
    } else if (channel == "security" || provider == "microsoft-windows-security-auditing")
        && id == 5156
    {
        out.event_type = "network".into();
        let mut n = NetworkFacts {
            protocol: match get(data, "Protocol") {
                "6" => "tcp",
                "17" => "udp",
                x => x,
            }
            .into(),
            direction: Some(
                match get(data, "Direction") {
                    "%%14592" | "Inbound" => "inbound",
                    "%%14593" | "Outbound" => "outbound",
                    _ => "unknown",
                }
                .into(),
            ),
            lifecycle: Some("permitted".into()),
            local_ip: address(data, "SourceAddress"),
            local_port: port(data, "SourcePort"),
            remote_ip: address(data, "DestAddress"),
            remote_port: port(data, "DestPort"),
            pid: num(data, "ProcessId"),
            ..Default::default()
        };
        orient_network(&mut n);
        out.network = Some(n);
    } else if (channel == "system" || provider == "service control manager") && id == 7045 {
        out.event_type = "service".into();
        out.service = Some(ServiceFacts {
            service_name: opt(data, "ServiceName"),
            image_path: opt(data, "ImagePath"),
            service_type: opt(data, "ServiceType"),
            start_type: opt(data, "StartType"),
            account_name: opt(data, "AccountName"),
        });
    }
}
fn get<'a>(m: &'a HashMap<String, String>, k: &str) -> &'a str {
    m.get(k).map(String::as_str).unwrap_or("")
}
fn opt(m: &HashMap<String, String>, k: &str) -> Option<String> {
    m.get(k).filter(|s| !s.is_empty()).cloned()
}
fn num(m: &HashMap<String, String>, k: &str) -> i64 {
    parse_number(get(m, k))
}
fn parse_number(s: &str) -> i64 {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i64::from_str_radix(h, 16).unwrap_or(0)
    } else {
        s.parse().unwrap_or(0)
    }
}
fn parse_opt_num(m: &HashMap<String, String>, k: &str) -> Option<i64> {
    let raw = m.get(k)?.trim();
    if raw.is_empty() {
        return None;
    }
    let val = parse_number(raw);
    (val > 0).then_some(val)
}
pub(crate) fn normalize_logon_id(raw: Option<String>) -> Option<String> {
    let text = raw?;
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return None;
    }
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let value = u64::from_str_radix(hex, 16).ok()?;
    if value == 0 {
        return None;
    }
    Some(format!("0x{value:x}"))
}
fn extract_dns_ips(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(';') {
        let token = part.trim();
        if token.is_empty() || token.to_ascii_lowercase().starts_with("type:") {
            continue;
        }
        let candidate = token
            .strip_prefix("::ffff:")
            .or_else(|| token.strip_prefix("::FFFF:"))
            .unwrap_or(token);
        let Some(parsed) = parse_address(candidate) else {
            continue;
        };
        let canonical = parsed
            .parse::<std::net::IpAddr>()
            .ok()
            .map(|ip| match ip {
                std::net::IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map(|v4| v4.to_string())
                    .unwrap_or_else(|| v6.to_string()),
                std::net::IpAddr::V4(v4) => v4.to_string(),
            })
            .unwrap_or(parsed);
        if !out.contains(&canonical) {
            out.push(canonical);
        }
    }
    out
}
fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s.trim())
        .ok()
        .map(|v| v.with_timezone(&Utc))
}
fn extract_sha(h: &str) -> Option<String> {
    h.split(',').find_map(|p| {
        let (k, v) = p.trim().split_once('=')?;
        k.eq_ignore_ascii_case("SHA256")
            .then(|| v.to_ascii_lowercase())
    })
}

#[cfg(test)]
mod r3_tests {
    use super::*;
    #[test]
    fn r3_source_time_is_required() {
        for time in ["", "not-a-date"] {
            let xml = format!(
                "<Event><System><EventID>1</EventID><EventRecordID>7</EventRecordID><TimeCreated SystemTime=\"{time}\"/></System></Event>"
            );
            assert!(
                event_metadata(&xml).is_err(),
                "invalid time must not become collection time"
            );
        }
    }
    #[test]
    fn r3_timestamp_forms_are_utc() {
        for end in ["/>", "></TimeCreated>"] {
            let xml = format!(
                "<Event><System><EventID>1</EventID><EventRecordID>7</EventRecordID><TimeCreated SystemTime=\"2026-11-29T10:11:12.1234567+07:00\"{end}</System></Event>"
            );
            let (_, _, time) = event_metadata(&xml).unwrap();
            assert_eq!(
                time.unwrap().to_rfc3339(),
                "2026-11-29T03:11:12.123456700+00:00"
            );
        }
    }
}

#[cfg(test)]
mod r4_tests {
    use super::*;
    #[test]
    fn sysmon_and_security_endpoints_follow_direction() {
        for (provider, channel, id, direction_key, inbound, outbound) in [
            (
                "Microsoft-Windows-Sysmon",
                "Microsoft-Windows-Sysmon/Operational",
                3,
                "Initiated",
                "false",
                "true",
            ),
            (
                "Microsoft-Windows-Security-Auditing",
                "Security",
                5156,
                "Direction",
                "%%14592",
                "%%14593",
            ),
        ] {
            for (direction, local) in [(inbound, "::1"), (outbound, "192.0.2.1")] {
                let system = HashMap::from([
                    ("Provider".into(), provider.into()),
                    ("Channel".into(), channel.into()),
                ]);
                let mut data = HashMap::new();
                for key in ["SourceIp", "SourceAddress"] {
                    data.insert(key.into(), "192.0.2.1".into());
                }
                for key in ["DestinationIp", "DestAddress"] {
                    data.insert(key.into(), "::1".into());
                }
                for key in ["DestinationPort", "DestPort"] {
                    data.insert(key.into(), "443".into());
                }
                data.insert("SourcePort".into(), "1234".into());
                data.insert(direction_key.into(), direction.into());
                data.insert("Protocol".into(), if id == 3 { "tcp" } else { "6" }.into());
                let mut n = Normalized::default();
                map_event(&mut n, &system, &data, id);
                let network = n.network.unwrap();
                assert_eq!(network.local_ip.as_deref(), Some(local));
                assert_eq!(network.protocol, "tcp");
                assert_eq!(
                    network.local_port,
                    if direction == inbound { 443 } else { 1234 }
                );
                assert_eq!(
                    network.lifecycle.as_deref(),
                    Some(if id == 3 {
                        "connection_reported"
                    } else {
                        "permitted"
                    })
                );
            }
        }
    }
    #[test]
    fn sysmon_time_and_lifecycle_are_source_evidence() {
        let system = HashMap::from([
            ("Provider".into(), "Microsoft-Windows-Sysmon".into()),
            (
                "Channel".into(),
                "Microsoft-Windows-Sysmon/Operational".into(),
            ),
        ]);
        let data = HashMap::from([
            ("UtcTime".into(), "2026-11-29 03:00:00.123".into()),
            ("ProcessId".into(), "42".into()),
        ]);
        for (id, action) in [(1, "create"), (5, "terminate")] {
            let mut n = Normalized::default();
            map_event(&mut n, &system, &data, id);
            let p = n.process.unwrap();
            assert_eq!(p.action.as_deref(), Some(action));
            assert!(p.started_at.or(p.ended_at).is_some());
        }
    }
    #[test]
    fn unknown_direction_does_not_invent_endpoints() {
        let mut n = NetworkFacts {
            local_ip: Some("192.0.2.1".into()),
            remote_ip: Some("::1".into()),
            ..Default::default()
        };
        orient_network(&mut n);
        assert!(n.local_ip.is_none() && n.remote_ip.is_none());
    }
}

#[cfg(test)]
mod phase2_context_tests {
    use super::*;
    use crate::Model::{Finding, SuspiciousMark};

    #[test]
    fn sysmon_1_extracts_original_filename_integrity_and_logon_id() {
        let system = HashMap::from([
            ("Provider".into(), "Microsoft-Windows-Sysmon".into()),
            (
                "Channel".into(),
                "Microsoft-Windows-Sysmon/Operational".into(),
            ),
        ]);
        let data = HashMap::from([
            ("ProcessId".into(), "4820".into()),
            ("ParentProcessId".into(), "1200".into()),
            ("Image".into(), r"C:\Users\Public\updater.exe".into()),
            ("ParentImage".into(), r"C:\Windows\explorer.exe".into()),
            ("OriginalFileName".into(), "PowerShell.EXE".into()),
            ("IntegrityLevel".into(), "System".into()),
            ("LogonId".into(), "0x000003E7".into()),
        ]);
        let mut n = Normalized::default();
        map_event(&mut n, &system, &data, 1);
        let p = n.process.unwrap();
        assert_eq!(p.original_file_name.as_deref(), Some("PowerShell.EXE"));
        assert_eq!(p.integrity_level.as_deref(), Some("System"));
        assert_eq!(p.logon_id.as_deref(), Some("0x3e7"));
    }

    #[test]
    fn sysmon_22_extracts_dns_query_and_deduped_canonical_ips() {
        let system = HashMap::from([
            ("Provider".into(), "Microsoft-Windows-Sysmon".into()),
            (
                "Channel".into(),
                "Microsoft-Windows-Sysmon/Operational".into(),
            ),
        ]);
        let data = HashMap::from([
            ("ProcessId".into(), "1500".into()),
            ("Image".into(), r"C:\Windows\System32\svchost.exe".into()),
            ("QueryName".into(), "API.Example.COM".into()),
            ("QueryStatus".into(), "0".into()),
            (
                "QueryResults".into(),
                "type: 5 edge.example.com;::ffff:93.184.216.34;93.184.216.34;2606:2800:220:1:248:1893:25c8:1946;".into(),
            ),
        ]);
        let mut n = Normalized::default();
        map_event(&mut n, &system, &data, 22);
        let dns = n.dns.unwrap();
        assert_eq!(dns.query_name.as_deref(), Some("api.example.com"));
        assert_eq!(
            dns.resolved_ips,
            vec!["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]
        );
        assert_eq!(dns.query_status.as_deref(), Some("0"));
    }

    #[test]
    fn security_4688_extracts_parent_image_and_logon_id() {
        let system = HashMap::from([
            (
                "Provider".into(),
                "Microsoft-Windows-Security-Auditing".into(),
            ),
            ("Channel".into(), "Security".into()),
        ]);
        let data = HashMap::from([
            ("NewProcessId".into(), "0x12d4".into()),
            ("ProcessId".into(), "0x4b0".into()),
            (
                "NewProcessName".into(),
                r"C:\Windows\System32\cmd.exe".into(),
            ),
            (
                "ParentProcessName".into(),
                r"C:\Program Files\Microsoft Office\WINWORD.EXE".into(),
            ),
            ("SubjectLogonId".into(), "0x000A4F10".into()),
        ]);
        let mut n = Normalized::default();
        map_event(&mut n, &system, &data, 4688);
        let p = n.process.unwrap();
        assert_eq!(p.pid, 0x12d4);
        assert_eq!(p.ppid, 0x4b0);
        assert_eq!(
            p.parent_image.as_deref(),
            Some(r"C:\Program Files\Microsoft Office\WINWORD.EXE")
        );
        assert_eq!(p.logon_id.as_deref(), Some("0xa4f10"));
    }

    #[test]
    fn system_7045_extracts_service_facts() {
        let system = HashMap::from([
            ("Provider".into(), "Service Control Manager".into()),
            ("Channel".into(), "System".into()),
        ]);
        let data = HashMap::from([
            ("ServiceName".into(), "UpdaterSvc".into()),
            (
                "ImagePath".into(),
                r"cmd.exe /c C:\Users\Public\svc.exe".into(),
            ),
            ("ServiceType".into(), "user mode service".into()),
            ("StartType".into(), "auto start".into()),
            ("AccountName".into(), "LocalSystem".into()),
        ]);
        let mut n = Normalized::default();
        map_event(&mut n, &system, &data, 7045);
        assert_eq!(n.event_type, "service");
        let svc = n.service.unwrap();
        assert_eq!(svc.service_name.as_deref(), Some("UpdaterSvc"));
        assert_eq!(
            svc.image_path.as_deref(),
            Some(r"cmd.exe /c C:\Users\Public\svc.exe")
        );
        assert_eq!(svc.account_name.as_deref(), Some("LocalSystem"));
    }

    #[test]
    fn optional_sysmon_8_10_11_13_extract_os_op_facts() {
        let system = HashMap::from([
            ("Provider".into(), "Microsoft-Windows-Sysmon".into()),
            (
                "Channel".into(),
                "Microsoft-Windows-Sysmon/Operational".into(),
            ),
        ]);

        let mut n10 = Normalized::default();
        map_event(
            &mut n10,
            &system,
            &HashMap::from([
                ("SourceProcessId".into(), "5001".into()),
                ("SourceImage".into(), r"C:\Users\Public\dump.exe".into()),
                ("TargetProcessId".into(), "712".into()),
                (
                    "TargetImage".into(),
                    r"C:\Windows\System32\lsass.exe".into(),
                ),
                ("GrantedAccess".into(), "0x1010".into()),
            ]),
            10,
        );
        assert_eq!(n10.process.as_ref().unwrap().pid, 5001);
        let op10 = n10.os_op.unwrap();
        assert_eq!(op10.kind, "process_access");
        assert_eq!(op10.granted_access.as_deref(), Some("0x1010"));
        assert_eq!(op10.target_pid, Some(712));

        let mut n8 = Normalized::default();
        map_event(
            &mut n8,
            &system,
            &HashMap::from([
                ("SourceProcessId".into(), "5002".into()),
                ("SourceImage".into(), r"C:\Users\Public\inj.exe".into()),
                ("TargetProcessId".into(), "1200".into()),
                ("TargetImage".into(), r"C:\Windows\explorer.exe".into()),
            ]),
            8,
        );
        assert_eq!(n8.os_op.unwrap().kind, "create_remote_thread");

        let mut n11 = Normalized::default();
        map_event(
            &mut n11,
            &system,
            &HashMap::from([
                ("ProcessId".into(), "5003".into()),
                ("Image".into(), r"C:\Users\Public\drop.exe".into()),
                (
                    "TargetFilename".into(),
                    r"C:\Users\Alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\run.exe".into(),
                ),
            ]),
            11,
        );
        assert_eq!(n11.os_op.unwrap().kind, "file_create");

        let mut n13 = Normalized::default();
        map_event(
            &mut n13,
            &system,
            &HashMap::from([
                ("ProcessId".into(), "5004".into()),
                ("Image".into(), r"C:\Users\Public\persist.exe".into()),
                (
                    "TargetObject".into(),
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater".into(),
                ),
                ("Details".into(), r"C:\Users\Public\persist.exe".into()),
            ]),
            13,
        );
        let op13 = n13.os_op.unwrap();
        assert_eq!(op13.kind, "registry_set");
        assert_eq!(
            op13.details.as_deref(),
            Some(r"C:\Users\Public\persist.exe")
        );
    }

    #[test]
    fn legacy_normalized_and_finding_json_remain_backward_compatible() {
        let legacy_norm = r#"{
            "event_id": "e1",
            "agent_id": "a1",
            "event_type": "process",
            "source": "Sysmon",
            "source_event_key": "Sysmon|1",
            "event_time": "2026-11-29T00:00:00Z",
            "observed_at": "2026-11-29T00:00:01Z",
            "schema_version": 1,
            "process": { "pid": 42, "ppid": 10 }
        }"#;
        let parsed: Normalized = serde_json::from_str(legacy_norm).unwrap();
        assert!(parsed.dns.is_none() && parsed.service.is_none() && parsed.os_op.is_none());
        assert!(parsed.process.unwrap().original_file_name.is_none());

        let legacy_finding = r#"{
            "finding_id": "f1",
            "rule_id": "powershell_encoded",
            "points": 30,
            "severity": "high",
            "reason": "legacy",
            "event_ids": ["e1"]
        }"#;
        let finding: Finding = serde_json::from_str(legacy_finding).unwrap();
        assert!(finding.rule_version.is_none() && finding.matched_flags.is_empty());

        let mark = SuspiciousMark {
            mark_id: "mk-1".into(),
            dedupe_key: "suspicious:root-1:rev1".into(),
            suspicious_behavior_score: 7.4,
            severity: "high".into(),
            status: "SUSPICIOUS".into(),
            ..Default::default()
        };
        let serialized = serde_json::to_string(&mark).unwrap();
        assert!(serialized.contains("\"suspicious_behavior_score\":7.4"));
        assert!(!serialized.contains("score_scale"));
    }
}

fn parse_sysmon_time(s: &str) -> Option<DateTime<Utc>> {
    parse_time(s).or_else(|| {
        chrono::NaiveDateTime::parse_from_str(s.trim(), "%Y-%m-%d %H:%M:%S%.f")
            .ok()
            .map(|t| t.and_utc())
    })
}
fn address(data: &HashMap<String, String>, key: &str) -> Option<String> {
    parse_address(get(data, key))
}
pub(crate) fn parse_address(value: &str) -> Option<String> {
    let value = value.trim();
    let value = if value.starts_with('[') {
        value.strip_prefix('[')?.strip_suffix(']')?
    } else {
        value
    };
    if let Some((ip, scope)) = value.split_once('%') {
        let ip = ip.parse::<std::net::Ipv6Addr>().ok()?;
        let scope = scope.parse::<u32>().ok()?;
        Some(format!("{ip}%{scope}"))
    } else {
        value
            .parse::<std::net::IpAddr>()
            .ok()
            .map(|ip| ip.to_string())
    }
}
fn port(data: &HashMap<String, String>, key: &str) -> u16 {
    u16::try_from(num(data, key)).unwrap_or(0)
}
fn orient_network(n: &mut NetworkFacts) {
    match n.direction.as_deref() {
        Some("inbound") => {
            std::mem::swap(&mut n.local_ip, &mut n.remote_ip);
            std::mem::swap(&mut n.local_port, &mut n.remote_port);
        }
        Some("outbound") => {}
        _ => {
            n.local_ip = None;
            n.remote_ip = None;
            n.local_port = 0;
            n.remote_port = 0;
        }
    }
}

use chrono::{DateTime, Utc};
use quick_xml::{Reader, events::Event};
use std::collections::HashMap;

use crate::{
    Config::Config,
    Model::{NetworkFacts, Normalized, ProcessFacts, RawEnvelope, SCHEMA_VERSION, WindowsFacts},
    Privacy,
};

type EventFields = HashMap<String, String>;
type ParsedEvent = (EventFields, EventFields);

pub(crate) fn event_metadata(xml: &str) -> Result<(i64, i64, Option<DateTime<Utc>>), String> {
    let (system, _) = parse_event_xml(xml).map_err(|_| "invalid event XML metadata")?;
    let record = num(&system, "EventRecordID");
    if record <= 0 {
        return Err("invalid event record ID; batch not acknowledged".into());
    }
    Ok((
        num(&system, "EventID"),
        record,
        Some(parse_time(get(&system, "SystemTime")).ok_or("invalid source timestamp")?),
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
        schema_version: SCHEMA_VERSION,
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
        map_event(&mut out, &system, &data, event_id);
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
        match reader.read_event()? {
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
    if provider.contains("sysmon") || channel.contains("sysmon") {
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
                    started_at: parse_time(get(data, "UtcTime")),
                    action: Some("create".into()),
                    sha256: opt(data, "Hashes").and_then(|s| extract_sha(&s)),
                    parent_image: opt(data, "ParentImage"),
                    ..Default::default()
                });
            }
            5 => {
                out.event_type = "process".into();
                out.process = Some(ProcessFacts {
                    pid: num(data, "ProcessId"),
                    process_guid: opt(data, "ProcessGuid"),
                    image_path: opt(data, "Image"),
                    ended_at: parse_time(get(data, "UtcTime")),
                    action: Some("terminate".into()),
                    ..Default::default()
                });
            }
            3 => {
                let n = NetworkFacts {
                    protocol: get(data, "Protocol").to_ascii_lowercase(),
                    direction: Some(
                        match get(data, "Initiated") {
                            "true" => "outbound",
                            "false" => "inbound",
                            _ => "unknown",
                        }
                        .into(),
                    ),
                    local_ip: opt(data, "SourceIp"),
                    local_port: num(data, "SourcePort") as u16,
                    remote_ip: opt(data, "DestinationIp"),
                    remote_port: num(data, "DestinationPort") as u16,
                    pid: num(data, "ProcessId"),
                    process_guid: opt(data, "ProcessGuid"),
                    ..Default::default()
                };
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
                    ..Default::default()
                });
                out.network = Some(n);
            }
            _ => {}
        }
    } else if id == 4688 || id == 4689 {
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
            command_line: opt(data, "CommandLine"),
            user: opt(data, "SubjectUserName"),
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
    } else if id == 5156 {
        out.event_type = "network".into();
        let n = NetworkFacts {
            protocol: match get(data, "Protocol") {
                "6" => "tcp",
                "17" => "udp",
                x => x,
            }
            .into(),
            direction: Some(get(data, "Direction").into()),
            local_ip: opt(data, "SourceAddress"),
            local_port: num(data, "SourcePort") as u16,
            remote_ip: opt(data, "DestAddress"),
            remote_port: num(data, "DestPort") as u16,
            pid: num(data, "ProcessId"),
            ..Default::default()
        };
        out.network = Some(n);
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
    if let Some(h) = s.strip_prefix("0x") {
        i64::from_str_radix(h, 16).unwrap_or(0)
    } else {
        s.parse().unwrap_or(0)
    }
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

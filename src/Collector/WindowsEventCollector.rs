use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    io::Read,
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    sync::{Mutex, OnceLock},
    thread,
    time::{Duration, Instant},
};

use crate::{
    Config::Config,
    Model::{NetworkFacts, ProcessFacts, RawEnvelope, SCHEMA_VERSION},
    Store::JsonStore,
};

static PREVIOUS_PROCESSES: OnceLock<Mutex<HashMap<i64, ProcessFacts>>> = OnceLock::new();

#[derive(Clone, Copy, Debug)]
pub enum CollectionFailure {
    PrivacyValidation,
    Collection,
}

pub struct ChannelBatch {
    pub channel: String,
    pub records: Result<Vec<RawEnvelope>, CollectionFailure>,
}

pub fn collect_event_logs(
    cfg: &Config,
    store: &JsonStore,
    agent_id: &str,
    stop: &AtomicBool,
    eligible: impl Fn(&str) -> bool,
) -> Vec<ChannelBatch> {
    let mut channels: HashMap<String, Vec<u32>> = HashMap::new();
    for group in &cfg.event_groups {
        let ids = channels.entry(group.channel.clone()).or_default();
        for id in &group.event_ids {
            if !ids.contains(id) {
                ids.push(*id);
            }
        }
    }
    let mut out = Vec::new();
    for (channel, ids) in channels {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if !eligible(&channel) {
            continue;
        }
        let records = collect_channel(&channel, &ids, store.checkpoint(&channel), agent_id, stop);
        out.push(ChannelBatch { channel, records });
    }
    out
}

fn collect_channel(
    channel: &str,
    ids: &[u32],
    checkpoint: i64,
    agent_id: &str,
    stop: &AtomicBool,
) -> Result<Vec<RawEnvelope>, CollectionFailure> {
    let mut out = Vec::new();
    let id_query = ids
        .iter()
        .map(|id| format!("EventID={id}"))
        .collect::<Vec<_>>()
        .join(" or ");
    let xpath = if checkpoint > 0 {
        format!("*[System[(EventRecordID > {checkpoint}) and ({id_query})]]")
    } else {
        format!("*[System[({id_query})]]")
    };
    let query = format!("/q:{xpath}");
    let mut command = Command::new("wevtutil.exe");
    command.args(["qe", channel, &query, "/rd:false", "/c:500", "/f:xml"]);
    let output =
        run_command_interruptible(command, stop).map_err(|_| CollectionFailure::Collection)?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        if detail.to_ascii_lowercase().contains("no events")
            || detail.to_ascii_lowercase().contains("no matching events")
        {
            return Ok(out);
        }
        if detail.contains("15007") {
            return Ok(out);
        }
        if detail.to_ascii_lowercase().contains("access is denied") {
            return Err(CollectionFailure::Collection);
        }
        return Err(CollectionFailure::Collection);
    }
    let text = String::from_utf8(output.stdout).map_err(|_| CollectionFailure::Collection)?;
    for xml in split_events(&text).map_err(|_| CollectionFailure::PrivacyValidation)? {
        let (event_code, record_id, timestamp) = crate::Normalize::event_metadata(&xml)
            .map_err(|_| CollectionFailure::PrivacyValidation)?;
        if record_id <= checkpoint {
            continue;
        }
        let event_time = timestamp.unwrap_or_else(Utc::now);
        let event_uid = format!("{channel}:{record_id}:{event_code}");
        out.push(RawEnvelope {
            event_id: event_uid.clone(),
            agent_id: agent_id.into(),
            source: channel.into(),
            source_event_key: format!("{channel}|{record_id}"),
            event_time,
            observed_at: Utc::now(),
            schema_version: SCHEMA_VERSION,
            kind: "winevent".into(),
            snapshot: false,
            xml: Some(xml),
            payload: None,
        });
    }
    Ok(out)
}

pub fn collect_snapshots(
    cfg: &Config,
    agent_id: &str,
    stop: &AtomicBool,
) -> Result<Vec<RawEnvelope>, String> {
    let process_fields = if cfg.collect_command_line {
        "ProcessId,ParentProcessId,ExecutablePath,CommandLine"
    } else {
        "ProcessId,ParentProcessId,ExecutablePath"
    };
    let script = format!(
        "$p=@(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Select-Object {process_fields}); $n=@(Get-NetTCPConnection -ErrorAction SilentlyContinue | Select-Object OwningProcess,LocalAddress,LocalPort,RemoteAddress,RemotePort,State); @{{processes=$p;tcp=$n}} | ConvertTo-Json -Depth 5 -Compress"
    );
    let mut command = Command::new("powershell.exe");
    command.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        &script,
    ]);
    let output = run_command_interruptible(command, stop)?;
    if !output.status.success() {
        return Err("snapshot command failed; stderr omitted by privacy policy".into());
    }
    let value: Value = serde_json::from_slice(&output.stdout)
        .map_err(|_| "invalid snapshot JSON; details omitted by privacy policy")?;
    let now = Utc::now();
    let processes = parse_processes(value.get("processes"), cfg);
    let network = parse_network(value.get("tcp"));
    let mut out = Vec::new();
    let state = PREVIOUS_PROCESSES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut previous = state.lock().map_err(|_| "process snapshot lock poisoned")?;
    if !previous.is_empty() {
        for (pid, p) in &processes {
            if !previous.contains_key(pid) {
                let mut p = p.clone();
                p.action = Some("create".into());
                out.push(snapshot_process(agent_id, &p, now));
            }
        }
        for (pid, p) in previous.iter() {
            if !processes.contains_key(pid) {
                let mut p = p.clone();
                p.action = Some("terminate".into());
                p.ended_at = Some(now);
                out.push(snapshot_process(agent_id, &p, now));
            }
        }
    }
    *previous = processes;
    drop(previous);
    for n in network {
        let key = format!(
            "snapshot|tcp|{}|{}|{}|{}|{}|{}",
            n.pid,
            n.local_ip.as_deref().unwrap_or(""),
            n.local_port,
            n.remote_ip.as_deref().unwrap_or(""),
            n.remote_port,
            n.state.as_deref().unwrap_or("")
        );
        out.push(RawEnvelope {
            event_id: uuid::Uuid::new_v4().to_string(),
            agent_id: agent_id.into(),
            source: "snapshot.network".into(),
            source_event_key: key,
            event_time: now,
            observed_at: now,
            schema_version: SCHEMA_VERSION,
            kind: "network".into(),
            snapshot: true,
            xml: None,
            payload: Some(json!({"network":n})),
        });
    }
    Ok(out)
}

fn run_command_interruptible(mut command: Command, stop: &AtomicBool) -> Result<Output, String> {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("start collector command: {error}"))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "collector stdout pipe is unavailable".to_owned())?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| "collector stderr pipe is unavailable".to_owned())?;
    let stdout_reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout.read_to_end(&mut bytes).map(|_| bytes)
    });
    let stderr_reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        stderr.read_to_end(&mut bytes).map(|_| bytes)
    });
    let started = Instant::now();
    let timeout = Duration::from_secs(120);

    let status = loop {
        if stop.load(Ordering::Relaxed) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_reader.join();
            let _ = stderr_reader.join();
            return Err("collector command interrupted by service shutdown".into());
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_reader.join();
            let _ = stderr_reader.join();
            return Err("collector command exceeded the 120-second timeout".into());
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => thread::sleep(Duration::from_millis(100)),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(format!("wait for collector command: {error}"));
            }
        }
    };
    let stdout = stdout_reader
        .join()
        .map_err(|_| "collector stdout reader stopped unexpectedly".to_owned())?
        .map_err(|error| format!("read collector stdout: {error}"))?;
    let stderr = stderr_reader
        .join()
        .map_err(|_| "collector stderr reader stopped unexpectedly".to_owned())?
        .map_err(|error| format!("read collector stderr: {error}"))?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn parse_processes(value: Option<&Value>, cfg: &Config) -> HashMap<i64, ProcessFacts> {
    as_array(value)
        .into_iter()
        .filter_map(|v| {
            let pid = v.get("ProcessId")?.as_i64()?;
            let image = v
                .get("ExecutablePath")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let cmd = v
                .get("CommandLine")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            Some((
                pid,
                ProcessFacts {
                    pid,
                    ppid: v
                        .get("ParentProcessId")
                        .and_then(Value::as_i64)
                        .unwrap_or(0),
                    image_name: image
                        .as_deref()
                        .and_then(|s| s.rsplit(['\\', '/']).next())
                        .map(str::to_owned),
                    image_path: image,
                    command_line: if cfg.collect_command_line { cmd } else { None },
                    ..Default::default()
                },
            ))
        })
        .collect()
}
fn parse_network(value: Option<&Value>) -> Vec<NetworkFacts> {
    as_array(value)
        .into_iter()
        .filter_map(|v| {
            Some(NetworkFacts {
                protocol: "tcp".into(),
                direction: None,
                local_ip: v.get("LocalAddress")?.as_str().map(str::to_owned),
                local_port: v.get("LocalPort").and_then(Value::as_u64).unwrap_or(0) as u16,
                remote_ip: v
                    .get("RemoteAddress")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                remote_port: v.get("RemotePort").and_then(Value::as_u64).unwrap_or(0) as u16,
                state: v.get("State").and_then(Value::as_str).map(str::to_owned),
                pid: v.get("OwningProcess").and_then(Value::as_i64).unwrap_or(0),
                ..Default::default()
            })
        })
        .collect()
}
fn as_array(value: Option<&Value>) -> Vec<Value> {
    match value {
        Some(Value::Array(a)) => a.clone(),
        Some(Value::Object(_)) => vec![value.unwrap().clone()],
        _ => vec![],
    }
}
fn snapshot_process(agent_id: &str, p: &ProcessFacts, now: DateTime<Utc>) -> RawEnvelope {
    RawEnvelope {
        event_id: uuid::Uuid::new_v4().to_string(),
        agent_id: agent_id.into(),
        source: "snapshot.process".into(),
        source_event_key: format!(
            "snapshot|process|{}|{}|{}",
            p.pid,
            p.action.as_deref().unwrap_or(""),
            now.timestamp()
        ),
        event_time: now,
        observed_at: now,
        schema_version: SCHEMA_VERSION,
        kind: "process".into(),
        snapshot: true,
        xml: None,
        payload: Some(json!({"process":p})),
    }
}
fn split_events(text: &str) -> Result<Vec<String>, String> {
    use quick_xml::{Reader, events::Event};
    const INVALID: &str = "invalid event XML batch; batch not acknowledged";
    let mut reader = Reader::from_str(text);
    let mut depth = 0usize;
    let mut active = None;
    let mut result = Vec::new();
    loop {
        let position = reader.buffer_position() as usize;
        match reader.read_event().map_err(|_| INVALID)? {
            Event::Start(e) => {
                if e.local_name().as_ref() == b"Event" {
                    if active.is_some() {
                        return Err(INVALID.into());
                    }
                    active = Some((position, depth));
                } else if active.is_none() && (depth != 0 || e.local_name().as_ref() != b"Events") {
                    return Err(INVALID.into());
                }
                depth += 1;
                if depth > 64 {
                    return Err(INVALID.into());
                }
            }
            Event::End(e) => {
                depth = depth.checked_sub(1).ok_or(INVALID)?;
                if e.local_name().as_ref() == b"Event" {
                    let (start, level) = active.take().ok_or(INVALID)?;
                    if level != depth {
                        return Err(INVALID.into());
                    }
                    let xml = &text[start..reader.buffer_position() as usize];
                    // Validate attributes, entities, DTD policy and all carriers before returning a batch.
                    crate::Privacy::PrivacyPolicy {
                        collect_command_line: true,
                    }
                    .xml(xml, 0)?;
                    result.push(xml.to_owned());
                }
            }
            Event::Empty(e) if active.is_none() => {
                if e.local_name().as_ref() != b"Events" || depth != 0 {
                    return Err(INVALID.into());
                }
            }
            Event::Text(e) if active.is_none() => {
                if !e.xml_content().map_err(|_| INVALID)?.trim().is_empty() {
                    return Err(INVALID.into());
                }
            }
            Event::DocType(_) => return Err(INVALID.into()),
            Event::Eof => break,
            _ => {}
        }
    }
    if depth != 0 || active.is_some() {
        return Err(INVALID.into());
    }
    Ok(result)
}

#[cfg(test)]
mod privacy_tests {
    use super::*;

    #[test]
    fn r2_truncated_or_malformed_batch_is_not_silently_skipped() {
        let event = "<Event><System><EventRecordID>42</EventRecordID></System></Event>";
        assert_eq!(
            split_events(&format!("<Events>{event}{event}</Events>"))
                .unwrap()
                .len(),
            2
        );
        assert_eq!(split_events(&format!("{event}{event}")).unwrap().len(), 2);
        for tail in ["<Event>", "<Event><A></Event>", "<Unexpected/>"] {
            assert!(split_events(&format!("{event}{tail}")).is_err());
        }
        assert!(crate::Normalize::event_metadata("<Event/>").is_err());
    }
}

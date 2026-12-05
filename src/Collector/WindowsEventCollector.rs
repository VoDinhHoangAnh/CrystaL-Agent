use chrono::Utc;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    io::Read,
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

use crate::{Config::Config, Model::RawEnvelope, Store::JsonStore};

#[derive(Clone, Debug)]
pub enum CollectionFailure {
    PrivacyValidation,
    Collection,
    Source(super::source::SourceError),
    RejectedPrefix(Vec<RawEnvelope>, super::source::SourceError),
}

pub struct ChannelBatch {
    pub channel: String,
    pub records: Result<Vec<RawEnvelope>, CollectionFailure>,
}

fn next_turn(
    count: usize,
    turn: &mut usize,
    mut eligible: impl FnMut(usize) -> bool,
) -> Option<usize> {
    for _ in 0..count {
        let index = *turn % count;
        *turn = turn.wrapping_add(1);
        if eligible(index) {
            return Some(index);
        }
    }
    None
}

pub fn collect_event_logs(
    cfg: &Config,
    store: &JsonStore,
    agent_id: &str,
    stop: &AtomicBool,
    turn: &mut usize,
    eligible: impl Fn(&str) -> bool,
) -> Vec<ChannelBatch> {
    let mut channels: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    for group in &cfg.event_groups {
        let ids = channels.entry(group.channel.clone()).or_default();
        for id in &group.event_ids {
            if !ids.contains(id) {
                ids.push(*id);
            }
        }
    }
    let mut out = Vec::new();
    let channels: Vec<_> = channels.into_iter().collect();
    if let Some(index) = next_turn(channels.len(), turn, |i| {
        eligible(&channels[i].0) && !stop.load(Ordering::Relaxed)
    }) {
        let (channel, ids) = &channels[index];
        let records = collect_channel(
            channel,
            ids,
            store,
            agent_id,
            stop,
            cfg.queue_size.clamp(1, crate::Store::BATCH_COUNT),
        );
        out.push(ChannelBatch {
            channel: channel.clone(),
            records,
        });
        // One source turn, then the runtime services due snapshots before the
        // next source. Backlog size cannot monopolize the whole channel list.
    }
    out
}

fn collect_channel(
    channel: &str,
    ids: &[u32],
    store: &JsonStore,
    agent_id: &str,
    stop: &AtomicBool,
    batch_limit: usize,
) -> Result<Vec<RawEnvelope>, CollectionFailure> {
    use super::source::*;
    let collect = || -> Result<_, SourceError> {
        let generation = source_generation(channel)?;
        let checkpoint = store.checkpoint(channel);
        if checkpoint > 0 {
            let (saved_generation, fingerprint) =
                store.source_anchor(channel).ok_or(SourceError::Gap)?;
            let anchor = query(
                channel,
                &format!("*[System[EventRecordID={checkpoint}]]"),
                false,
                1,
                stop,
            )?;
            verify_anchor(
                if saved_generation.is_empty() {
                    &generation
                } else {
                    &saved_generation
                },
                &generation,
                &fingerprint,
                &anchor,
            )?;
        }
        let (events, framing_rejection) = query_prefix(
            channel,
            &query_filter(channel, ids, checkpoint)?,
            false,
            batch_limit,
            stop,
        )?;
        let mut previous = checkpoint;
        let mut records = Vec::new();
        let mut rejection = framing_rejection;
        for xml in events {
            let raw = match envelope(xml, channel, ids, &generation, agent_id) {
                Ok(raw) => raw,
                Err(error) => {
                    rejection = Some(error);
                    break;
                }
            };
            let (_, record, _) = crate::Normalize::event_metadata(raw.xml.as_deref().unwrap())
                .map_err(|_| SourceError::InvalidTime)?;
            if record <= previous {
                rejection = Some(SourceError::InvalidIdentity);
                break;
            }
            previous = record;
            records.push(raw);
        }
        if source_generation(channel)? != generation {
            return Err(SourceError::Reset);
        }
        Ok((records, rejection))
    };
    let (records, rejection) = collect().map_err(|error| match error {
        SourceError::PrivacyValidation => CollectionFailure::PrivacyValidation,
        error => CollectionFailure::Source(error),
    })?;
    match rejection {
        Some(error) => Err(CollectionFailure::RejectedPrefix(records, error)),
        None => Ok(records),
    }
}

pub fn collect_snapshots(
    cfg: &Config,
    agent_id: &str,
    stop: &AtomicBool,
    state: &super::snapshot::SnapshotState,
) -> Result<super::snapshot::SnapshotBatch, String> {
    let command_field = if cfg.collect_command_line {
        ",CommandLine"
    } else {
        ""
    };
    let fields = format!(
        "ProcessId,ParentProcessId,ExecutablePath{command_field},@{{Name='CreationTime';Expression={{if ($_.CreationDate) {{$_.CreationDate.ToUniversalTime().ToString('o')}} else {{$null}}}}}}"
    );
    let script = format!(
        "$ErrorActionPreference='Stop'; try {{ $p=@(Get-CimInstance Win32_Process -ErrorAction Stop | Select-Object {fields}); $n=@(Get-NetTCPConnection -ErrorAction Stop | Select-Object OwningProcess,LocalAddress,LocalPort,RemoteAddress,RemotePort,@{{Name='State';Expression={{$_.State.ToString()}}}}); $a=@(Get-CimInstance Win32_Process -ErrorAction Stop | Select-Object ProcessId,ParentProcessId,@{{Name='CreationTime';Expression={{if ($_.CreationDate) {{$_.CreationDate.ToUniversalTime().ToString('o')}} else {{$null}}}}}}); @{{processes=$p;processes_after=$a;tcp=$n}} | ConvertTo-Json -Depth 5 -Compress }} catch {{ exit 1 }}"
    );
    let mut command = Command::new("powershell.exe");
    command.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
    let output = run_command_interruptible(command, stop)?;
    if !output.status.success() {
        return Err("snapshot command failed".into());
    }
    let value: Value =
        serde_json::from_slice(&output.stdout).map_err(|_| "invalid snapshot JSON")?;
    state.prepare(&value, agent_id, Utc::now(), cfg.collect_command_line)
}
fn read_limited(reader: impl Read, limit: usize) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(std::io::Error::other(
            "collector output capacity exceeded; batch not acknowledged",
        ));
    }
    Ok(bytes)
}

pub(crate) fn run_command_interruptible(
    mut command: Command,
    stop: &AtomicBool,
) -> Result<Output, String> {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("start collector command: {error}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "collector stdout pipe is unavailable".to_owned())?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "collector stderr pipe is unavailable".to_owned())?;
    let stdout_reader = thread::spawn(move || read_limited(stdout, 64 * 1024 * 1024));
    let stderr_reader = thread::spawn(move || read_limited(stderr, 1024 * 1024));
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

#[cfg(test)]
pub(crate) fn split_events(text: &str) -> Result<Vec<String>, String> {
    let (events, error) = split_event_prefix(text);
    match error {
        Some(error) => Err(error),
        None => Ok(events),
    }
}

pub(crate) fn split_event_prefix(text: &str) -> (Vec<String>, Option<String>) {
    use quick_xml::{Reader, events::Event};
    const INVALID: &str = "invalid event XML batch; batch not acknowledged";
    let mut reader = Reader::from_str(text);
    let mut depth = 0usize;
    let mut active = None;
    let mut result = Vec::new();
    let validation = (|| -> Result<(), String> {
        loop {
            let position = reader.buffer_position() as usize;
            match reader.read_event().map_err(|_| INVALID)? {
                Event::Start(e) => {
                    if e.local_name().as_ref() == b"Event" {
                        if active.is_some() {
                            return Err(INVALID.into());
                        }
                        active = Some((position, depth));
                    } else if active.is_none()
                        && (depth != 0 || e.local_name().as_ref() != b"Events")
                    {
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
                        // Framing only. The runtime validates each structural carrier and
                        // sanitizes telemetry with its actual policy before any sink.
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
        Ok(())
    })();
    (result, validation.err())
}

#[cfg(test)]
mod privacy_tests {
    use super::*;

    #[test]
    fn r10_channel_turns_are_fair_and_hold_excludes_only_its_source() {
        let mut turn = 0;
        assert_eq!(next_turn(0, &mut turn, |_| true), None);
        for i in 0..1000 {
            assert_eq!(next_turn(5, &mut turn, |_| true), Some(i % 5));
        }
        for i in 0..1000 {
            assert_eq!(
                next_turn(5, &mut turn, |j| j != 2),
                Some([0, 1, 3, 4][i % 4])
            );
        }
        assert_eq!(next_turn(5, &mut turn, |_| false), None);
    }

    #[test]
    fn r9_output_capacity_rejects_whole_batch_without_returning_prefix() {
        assert_eq!(
            read_limited(std::io::Cursor::new(b"1234"), 4).unwrap(),
            b"1234"
        );
        assert!(
            read_limited(std::io::Cursor::new(b"12345"), 4)
                .unwrap_err()
                .to_string()
                .contains("not acknowledged")
        );
    }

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
        for tail in ["<Event>", "<Event><A></Event>", "<Unexpected/>"] {
            let (prefix, rejection) = split_event_prefix(&format!("{event}{tail}"));
            assert_eq!(prefix, vec![event.to_owned()]);
            assert!(rejection.is_some());
        }
    }
}

//! Harness-only deterministic replacement for the wevtutil.exe query process.
//! It is copied beside the original baseline/candidate probe for replay runs.
//! The production collector and its native channel-generation checks are unchanged.

#[path = "../lab/phase2/metrics.rs"]
mod metrics;

use std::{
    env,
    fs::{self, OpenOptions},
    io::{self, Write},
    path::Path,
};

use serde::Deserialize;
use serde_json::json;

const MAX_FIXTURE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_EVENT_BYTES: usize = 256 * 1024;
const MAX_EVENTS: usize = 10_000;

#[derive(Clone, Debug, Deserialize)]
struct Fixture {
    schema_version: u32,
    workload_sha256: String,
    channels: Vec<FixtureChannel>,
}

#[derive(Clone, Debug, Deserialize)]
struct FixtureChannel {
    channel: String,
    event_ids: Vec<u32>,
    record_ids: Vec<i64>,
    records: Vec<FixtureEvent>,
}

#[derive(Clone, Debug, Deserialize)]
struct FixtureEvent {
    record_id: i64,
    event_id: u32,
    provider: String,
    xml: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Query {
    Anchor(i64),
    Batch {
        after: i64,
        criteria: Vec<(u32, String)>,
    },
}

fn safe_channel(channel: &str) -> bool {
    !channel.is_empty()
        && channel.len() <= 160
        && channel
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"./_-".contains(&byte))
}

fn provider_for(channel: &str, event_id: u32) -> Option<&'static str> {
    match (channel, event_id) {
        (
            "Security",
            4624 | 4625 | 4648 | 4688 | 4689 | 4740 | 4768 | 4769 | 4771 | 4776 | 4778 | 4779
            | 5156,
        ) => Some("Microsoft-Windows-Security-Auditing"),
        ("System", 7036 | 7045) => Some("Service Control Manager"),
        ("Microsoft-Windows-Sysmon/Operational", 1 | 3 | 5 | 22) => {
            Some("Microsoft-Windows-Sysmon")
        }
        ("Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", 1149) => {
            Some("Microsoft-Windows-TerminalServices-RemoteConnectionManager")
        }
        ("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", 21..=25) => {
            Some("Microsoft-Windows-TerminalServices-LocalSessionManager")
        }
        _ => None,
    }
}

fn validate_fixture(fixture: &Fixture) -> Result<(), &'static str> {
    if fixture.schema_version != 1
        || fixture.workload_sha256.len() != 64
        || !fixture
            .workload_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || fixture.channels.is_empty()
        || fixture.channels.len() > 4
    {
        return Err("invalid replay fixture header");
    }
    let mut total = 0usize;
    for channel in &fixture.channels {
        if !safe_channel(&channel.channel)
            || channel.event_ids.is_empty()
            || channel.event_ids.len() > 16
            || channel.record_ids.is_empty()
            || channel.record_ids.len() != channel.records.len()
        {
            return Err("invalid replay fixture channel");
        }
        let mut previous = 0i64;
        for (id, event) in channel.record_ids.iter().zip(&channel.records) {
            if *id <= previous
                || event.record_id != *id
                || !channel.event_ids.contains(&event.event_id)
                || event.provider.is_empty()
                || event.provider.len() > 256
                || event.xml.is_empty()
                || event.xml.len() > MAX_EVENT_BYTES
                || !event.xml.contains("<Event")
                || !event.xml.contains(&format!(
                    "<EventRecordID>{}</EventRecordID>",
                    event.record_id
                ))
            {
                return Err("invalid replay fixture record");
            }
            previous = *id;
            total += 1;
            if total > MAX_EVENTS {
                return Err("replay fixture record limit exceeded");
            }
        }
    }
    Ok(())
}

fn parse_count(args: &[String]) -> Result<usize, &'static str> {
    let value = args
        .iter()
        .find_map(|arg| arg.strip_prefix("/c:"))
        .ok_or("missing count")?;
    let count = value.parse::<usize>().map_err(|_| "invalid count")?;
    if count == 0 || count > MAX_EVENTS {
        return Err("count out of bounds");
    }
    Ok(count)
}

fn parse_query(filter: &str) -> Result<Query, &'static str> {
    if let Some(value) = filter
        .strip_prefix("*[System[EventRecordID=")
        .and_then(|value| value.strip_suffix("]]"))
    {
        return value
            .parse::<i64>()
            .map(Query::Anchor)
            .map_err(|_| "invalid anchor query");
    }

    let rest = filter
        .strip_prefix("*[System[(EventRecordID > ")
        .and_then(|value| value.strip_suffix(")]]"))
        .ok_or("unsupported query filter")?;
    let (after, terms) = rest.split_once(") and (").ok_or("invalid batch query")?;
    let after = after.parse::<i64>().map_err(|_| "invalid checkpoint")?;
    let mut criteria = Vec::new();
    for term in terms.split(" or ") {
        let term = term
            .strip_prefix("(EventID=")
            .and_then(|value| value.strip_suffix(')'))
            .ok_or("invalid event predicate")?;
        let (id, provider) = term
            .split_once(" and Provider[@Name='")
            .ok_or("invalid provider predicate")?;
        let provider = provider
            .strip_suffix("']")
            .ok_or("invalid provider predicate")?;
        let id = id.parse::<u32>().map_err(|_| "invalid event id")?;
        if provider.is_empty()
            || criteria
                .iter()
                .any(|(known, name)| *known == id && name == provider)
        {
            return Err("duplicate or empty event predicate");
        }
        criteria.push((id, provider.to_owned()));
    }
    if criteria.is_empty() || criteria.len() > 16 {
        return Err("event predicate count out of bounds");
    }
    Ok(Query::Batch { after, criteria })
}

fn query_records<'a>(
    channel: &'a FixtureChannel,
    query: &Query,
    count: usize,
) -> Result<Vec<&'a FixtureEvent>, &'static str> {
    match query {
        Query::Anchor(record_id) => Ok(channel
            .records
            .iter()
            .filter(|event| event.record_id == *record_id)
            .take(count)
            .collect()),
        Query::Batch { after, criteria } => {
            for (event_id, provider) in criteria {
                if !channel.event_ids.contains(event_id)
                    || provider_for(&channel.channel, *event_id) != Some(provider.as_str())
                {
                    return Err("query predicate does not match replay workload");
                }
            }
            Ok(channel
                .records
                .iter()
                .filter(|event| {
                    event.record_id > *after
                        && criteria.iter().any(|(id, provider)| {
                            event.event_id == *id && event.provider == *provider
                        })
                })
                .take(count)
                .collect())
        }
    }
}

fn utf16le_xml(events: &[&FixtureEvent]) -> Vec<u8> {
    let mut xml = String::from("<Events>");
    for event in events {
        xml.push_str(&event.xml);
    }
    xml.push_str("</Events>");
    let mut bytes = vec![0xff, 0xfe];
    for unit in xml.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

fn dispatch(
    args: &[String],
    fixture: &Fixture,
) -> Result<(Vec<u8>, serde_json::Value), &'static str> {
    if args.len() != 7
        || args[0] != "qe"
        || args[3] != "/rd:false"
        || args[5] != "/f:xml"
        || args[6] != "/uni:true"
    {
        return Err("unsupported query invocation");
    }
    let channel_name = &args[1];
    let filter = args[2].strip_prefix("/q:").ok_or("missing query filter")?;
    let query = parse_query(filter)?;
    let count = parse_count(args)?;
    let channel = fixture
        .channels
        .iter()
        .find(|source| source.channel == *channel_name)
        .ok_or("query channel not in fixture")?;
    let records = query_records(channel, &query, count)?;
    let bytes = utf16le_xml(&records);
    if bytes.len() > MAX_FIXTURE_BYTES as usize {
        return Err("query output limit exceeded");
    }
    let (kind, checkpoint) = match query {
        Query::Anchor(id) => ("anchor", id),
        Query::Batch { after, .. } => ("batch", after),
    };
    let audit = json!({
        "kind": kind,
        "channel": channel_name,
        "checkpoint": checkpoint,
        "record_ids": records.iter().map(|event| event.record_id).collect::<Vec<_>>(),
        "fixture_workload_sha256": fixture.workload_sha256,
    });
    Ok((bytes, audit))
}

fn append_audit(path: &Path, audit: &serde_json::Value) -> Result<(), &'static str> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|_| "cannot open replay audit")?;
    serde_json::to_writer(&mut file, audit).map_err(|_| "cannot serialize replay audit")?;
    file.write_all(b"\n")
        .map_err(|_| "cannot write replay audit")?;
    file.flush().map_err(|_| "cannot flush replay audit")?;
    Ok(())
}

fn run() -> Result<(), &'static str> {
    let fixture_path = env::var_os("PBRA_REPLAY_FIXTURE").ok_or("fixture path missing")?;
    let audit_path = env::var_os("PBRA_REPLAY_AUDIT_PATH").ok_or("audit path missing")?;
    let metadata = fs::metadata(&fixture_path).map_err(|_| "fixture unavailable")?;
    if metadata.len() == 0 || metadata.len() > MAX_FIXTURE_BYTES {
        return Err("fixture byte limit exceeded");
    }
    let started_metrics = metrics::read();
    let bytes = fs::read(&fixture_path).map_err(|_| "fixture unavailable")?;
    let fixture: Fixture = serde_json::from_slice(&bytes).map_err(|_| "invalid fixture JSON")?;
    validate_fixture(&fixture)?;
    let args: Vec<String> = env::args().skip(1).collect();
    let (output, mut audit) = dispatch(&args, &fixture)?;
    io::stdout()
        .write_all(&output)
        .map_err(|_| "cannot write replay XML")?;
    let finished_metrics = metrics::read();
    let cpu_ms = finished_metrics["cpu_ms"]
        .as_f64()
        .zip(started_metrics["cpu_ms"].as_f64())
        .map(|(after, before)| (after - before).max(0.0));
    audit["adapter_executable"] = serde_json::json!(
        env::current_exe()
            .map_err(|_| "cannot identify replay shim")?
            .to_string_lossy()
    );
    audit["adapter_pid"] = serde_json::json!(std::process::id());
    audit["adapter_cpu_ms"] = serde_json::json!(cpu_ms);
    audit["adapter_peak_bytes"] = finished_metrics["peak_bytes"].clone();
    append_audit(Path::new(&audit_path), &audit)?;
    Ok(())
}

fn main() {
    if run().is_err() {
        let _ = io::stderr().write_all(b"replay adapter rejected query\n");
        std::process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Fixture {
        Fixture {
            schema_version: 1,
            workload_sha256: "a".repeat(64),
            channels: vec![FixtureChannel {
                channel: "Security".into(),
                event_ids: vec![4624],
                record_ids: vec![100, 104],
                records: vec![
                    FixtureEvent {
                        record_id: 100,
                        event_id: 4624,
                        provider: "Microsoft-Windows-Security-Auditing".into(),
                        xml: "<Event><System><EventRecordID>100</EventRecordID></System></Event>"
                            .into(),
                    },
                    FixtureEvent {
                        record_id: 104,
                        event_id: 4624,
                        provider: "Microsoft-Windows-Security-Auditing".into(),
                        xml: "<Event><System><EventRecordID>104</EventRecordID></System></Event>"
                            .into(),
                    },
                ],
            }],
        }
    }

    fn args(filter: &str, channel: &str, count: usize) -> Vec<String> {
        vec![
            "qe".into(),
            channel.into(),
            format!("/q:{filter}"),
            "/rd:false".into(),
            format!("/c:{count}"),
            "/f:xml".into(),
            "/uni:true".into(),
        ]
    }

    #[test]
    fn deterministic_query_returns_exact_sorted_record_subset() {
        let fixture = fixture();
        let query = "*[System[(EventRecordID > 0) and ((EventID=4624 and Provider[@Name='Microsoft-Windows-Security-Auditing']))]]";
        let (output, audit) = dispatch(&args(query, "Security", 1024), &fixture).unwrap();
        assert_eq!(audit["record_ids"], serde_json::json!([100, 104]));
        assert_eq!(audit["kind"], "batch");
        assert_eq!(&output[..2], &[0xff, 0xfe]);
        assert!(
            String::from_utf16(
                &output[2..]
                    .chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                    .collect::<Vec<_>>()
            )
            .unwrap()
            .contains("<EventRecordID>104</EventRecordID>")
        );
    }

    #[test]
    fn anchor_recovery_and_empty_batch_are_distinct() {
        let fixture = fixture();
        let (anchor, audit) = dispatch(
            &args("*[System[EventRecordID=104]]", "Security", 1),
            &fixture,
        )
        .unwrap();
        assert_eq!(audit["kind"], "anchor");
        assert_eq!(audit["record_ids"], serde_json::json!([104]));
        assert!(!anchor.is_empty());
        let query = "*[System[(EventRecordID > 104) and ((EventID=4624 and Provider[@Name='Microsoft-Windows-Security-Auditing']))]]";
        let (empty, audit) = dispatch(&args(query, "Security", 1024), &fixture).unwrap();
        assert_eq!(audit["kind"], "batch");
        assert_eq!(audit["record_ids"], serde_json::json!([]));
        assert!(empty.len() > 2);
    }

    #[test]
    fn invalid_channel_provider_and_invocation_fail_closed() {
        let fixture = fixture();
        let wrong_channel = args("*[System[EventRecordID=104]]", "System", 1);
        assert!(dispatch(&wrong_channel, &fixture).is_err());
        let wrong_provider =
            "*[System[(EventRecordID > 0) and ((EventID=4624 and Provider[@Name='Other']))]]";
        assert!(dispatch(&args(wrong_provider, "Security", 100), &fixture).is_err());
        let mut invalid = args("*[System[EventRecordID=104]]", "Security", 1);
        invalid[3] = "/rd:true".into();
        assert!(dispatch(&invalid, &fixture).is_err());
    }

    #[test]
    fn duplicate_and_oversized_fixture_records_are_rejected() {
        let mut duplicate_fixture = fixture();
        duplicate_fixture.channels[0].records[1].record_id = 100;
        duplicate_fixture.channels[0].record_ids[1] = 100;
        assert!(validate_fixture(&duplicate_fixture).is_err());
        let mut oversized_fixture = fixture();
        oversized_fixture.channels[0].records[0].xml = "x".repeat(MAX_EVENT_BYTES + 1);
        assert!(validate_fixture(&oversized_fixture).is_err());
    }
}

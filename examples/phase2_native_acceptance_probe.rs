//! Lab-only driver for checkpoint-bounded native Windows Event Log acceptance.
//! It runs the unchanged production Collector Runtime and emits sanitized health only.
#![cfg(windows)]

use std::{
    fs,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use crystal_agent::{Agent, Collector::source, Config::Config};
use serde::Deserialize;
use serde_json::{Value, json};
use windows_sys::Win32::Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash};

const OBSERVATION_LIMIT: Duration = Duration::from_secs(90);

#[derive(Deserialize)]
struct Boundary {
    schema: u32,
    phase: String,
    channels: Vec<Channel>,
}

#[derive(Deserialize)]
struct Channel {
    channel: String,
    event_ids: Vec<u32>,
    initial_checkpoint: i64,
    target_checkpoint: i64,
}

#[derive(Deserialize)]
struct PrivacyHashInput {
    records: Vec<PrivacyHashRecord>,
}

#[derive(Deserialize)]
struct PrivacyHashRecord {
    channel: String,
    event_id: u32,
    record_id: i64,
    xml: String,
}

fn privacy_hashes(input: PrivacyHashInput) -> Result<Value, &'static str> {
    if input.records.len() > 10_000 {
        return Err("native_privacy_hash_record_limit");
    }
    let policy = crystal_agent::Privacy::PrivacyPolicy::default();
    let records = input
        .records
        .into_iter()
        .map(|record| {
            let sanitized = policy
                .sanitize(&json!({"xml": record.xml}))
                .map_err(|_| "native_privacy_hash_failed")?;
            let xml = sanitized["xml"]
                .as_str()
                .ok_or("native_privacy_hash_failed")?;
            let bytes = xml.as_bytes();
            let size = u32::try_from(bytes.len()).map_err(|_| "native_privacy_hash_failed")?;
            let mut digest = [0u8; 32];
            // SAFETY: built-in SHA-256 handle, valid input slice and fixed-size output buffer.
            let status = unsafe {
                BCryptHash(
                    BCRYPT_SHA256_ALG_HANDLE,
                    std::ptr::null(),
                    0,
                    bytes.as_ptr(),
                    size,
                    digest.as_mut_ptr(),
                    digest.len() as u32,
                )
            };
            if status < 0 {
                return Err("native_privacy_hash_failed");
            }
            Ok(json!({
                "channel": record.channel,
                "event_id": record.event_id,
                "record_id": record.record_id,
                "sanitized_xml_sha256": digest.iter().map(|byte| format!("{byte:02x}")).collect::<String>()
            }))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({"schema":1,"records":records}))
}

fn read_state(path: &Path) -> Option<Value> {
    if fs::metadata(path).ok()?.len() > 256 * 1024 * 1024 {
        return None;
    }
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}

fn checkpoint(state: &Value, channel: &str) -> Option<i64> {
    match &state["checkpoints"][channel]["record_id"] {
        Value::Null => Some(0),
        value => value.as_i64(),
    }
}

fn successful_current_run(state: &Value, item: &Channel, started: DateTime<Utc>) -> bool {
    let current = match checkpoint(state, &item.channel) {
        Some(value) => value,
        None => return false,
    };
    let health = &state["collectors"][&item.channel];
    let health_checkpoint = health["checkpoint_position"].as_i64().unwrap_or(-1);
    let last_success = health["last_success"]
        .as_str()
        .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
        .map(|value| value.with_timezone(&Utc));
    current >= item.target_checkpoint
        && health_checkpoint == current
        && health["status"] == "healthy"
        && matches!(
            health["reason"].as_str(),
            Some("query_succeeded" | "recovered")
        )
        && health["consecutive_failures"].as_u64() == Some(0)
        && last_success.is_some_and(|time| time > started)
}

fn complete(state: &Value, boundary: &Boundary, started: DateTime<Utc>) -> bool {
    boundary
        .channels
        .iter()
        .all(|item| successful_current_run(state, item, started))
}

fn validate_state_start(
    phase: &str,
    state_file_exists: bool,
    parsed_state_exists: bool,
) -> Result<bool, &'static str> {
    match phase {
        "initial" if !state_file_exists && !parsed_state_exists => Ok(true),
        "initial" => Err("initial_state_not_fresh"),
        "post_restart" if state_file_exists && parsed_state_exists => Ok(false),
        "post_restart" => Err("runtime_state_unavailable"),
        _ => Err("invalid_boundary_phase"),
    }
}

fn validate_config(boundary: &Boundary, cfg: &Config) -> Result<(), &'static str> {
    if boundary.schema != 1 || boundary.channels.is_empty() {
        return Err("invalid_boundary_manifest");
    }
    for item in &boundary.channels {
        if item.initial_checkpoint < 0
            || item.target_checkpoint < item.initial_checkpoint
            || item.event_ids.is_empty()
        {
            return Err("invalid_boundary_values");
        }
        let configured = cfg
            .event_groups
            .iter()
            .filter(|group| group.channel == item.channel)
            .flat_map(|group| group.event_ids.iter().copied())
            .collect::<std::collections::BTreeSet<_>>();
        let requested = item
            .event_ids
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>();
        if requested != configured {
            return Err("selector_config_mismatch");
        }
        if item
            .event_ids
            .iter()
            .any(|id| source::provider(&item.channel, *id).is_none())
        {
            return Err("unsupported_native_selector");
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.len() == 2 && args[0] == "--privacy-hash" {
        let path = Path::new(&args[1]);
        if fs::metadata(path)?.len() > 128 * 1024 * 1024 {
            return Err("native privacy input size limit exceeded".into());
        }
        let input: PrivacyHashInput = serde_json::from_slice(&fs::read(path)?)?;
        println!("phase2_native_privacy_hashes={}", privacy_hashes(input)?);
        return Ok(());
    }
    if args.len() != 1 {
        return Err("expected one boundary manifest or --privacy-hash input path".into());
    }
    let manifest_path = Path::new(&args[0]);
    let manifest_bytes = fs::read(manifest_path)?;
    let boundary: Boundary = serde_json::from_slice(&manifest_bytes)?;
    let cfg = Config::load()?;
    validate_config(&boundary, &cfg)?;
    if !matches!(boundary.phase.as_str(), "initial" | "post_restart") {
        return Err("invalid_boundary_phase".into());
    }
    let state_file_exists = cfg.json_path.exists();
    let initial_state = read_state(&cfg.json_path);
    let initializes_fresh_state =
        validate_state_start(&boundary.phase, state_file_exists, initial_state.is_some())?;
    for item in &boundary.channels {
        let current_checkpoint = initial_state
            .as_ref()
            .and_then(|state| checkpoint(state, &item.channel))
            .unwrap_or(0);
        if current_checkpoint != item.initial_checkpoint && !initializes_fresh_state {
            return Err("initial_checkpoint_changed".into());
        }
    }
    let generations = boundary
        .channels
        .iter()
        .map(|item| {
            source::source_generation(&item.channel)
                .map(|value| (item.channel.clone(), value))
                .map_err(|_| "source_identity_unavailable")
        })
        .collect::<Result<std::collections::BTreeMap<_, _>, _>>()?;
    let started_at = Utc::now();
    let started = Instant::now();
    let stop = Arc::new(AtomicBool::new(false));
    let monitor_stop = Arc::clone(&stop);
    let state_path = cfg.json_path.clone();
    let monitor_boundary = &boundary;
    let runtime = thread::scope(|scope| {
        let task = scope.spawn(|| {
            while !monitor_stop.load(Ordering::Acquire) && started.elapsed() < OBSERVATION_LIMIT {
                if let Some(state) = read_state(&state_path)
                    && complete(&state, monitor_boundary, started_at)
                {
                    monitor_stop.store(true, Ordering::Release);
                    return true;
                }
                thread::sleep(Duration::from_millis(100));
            }
            monitor_stop.store(true, Ordering::Release);
            false
        });
        let runtime_result = Agent::run_until(cfg, Arc::clone(&stop));
        stop.store(true, Ordering::Release);
        let reached_boundary = task.join().unwrap_or(false);
        (runtime_result, reached_boundary)
    });
    let final_state = read_state(&state_path).ok_or("final_runtime_state_unavailable")?;
    let mut final_generations = std::collections::BTreeMap::new();
    for item in &boundary.channels {
        final_generations.insert(
            item.channel.clone(),
            source::source_generation(&item.channel).map_err(|_| "source_identity_unavailable")?,
        );
    }
    let generation_stable = generations == final_generations;
    let channels = boundary
        .channels
        .iter()
        .map(|item| {
            let health = &final_state["collectors"][&item.channel];
            json!({
                "channel": item.channel,
                "initial_checkpoint": item.initial_checkpoint,
                "target_checkpoint": item.target_checkpoint,
                "final_checkpoint": checkpoint(&final_state, &item.channel),
                "status": health["status"],
                "reason": health["reason"],
                "last_success": health["last_success"],
                "consecutive_failures": health["consecutive_failures"],
                "current_run_query_success": successful_current_run(&final_state, item, started_at)
            })
        })
        .collect::<Vec<_>>();
    let runtime_ok = runtime.0.is_ok();
    let verdict = if runtime_ok && runtime.1 && generation_stable {
        "PASS"
    } else {
        "FAIL"
    };
    println!(
        "phase2_native_probe_result={}",
        json!({
            "schema": 1,
            "phase": boundary.phase,
            "verdict": verdict,
            "runtime_returned": runtime_ok,
            "boundary_reached": runtime.1,
            "initialized_fresh_state": initializes_fresh_state,
            "generation_stable": generation_stable,
            "started_at": started_at.to_rfc3339(),
            "elapsed_ms": started.elapsed().as_secs_f64() * 1000.0,
            "channels": channels
        })
    );
    if verdict != "PASS" {
        return Err("native_acceptance_probe_failed".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_state_is_created_only_for_initial_phase() {
        assert_eq!(validate_state_start("initial", false, false), Ok(true));
        assert_eq!(
            validate_state_start("initial", true, true),
            Err("initial_state_not_fresh")
        );
        assert_eq!(
            validate_state_start("initial", true, false),
            Err("initial_state_not_fresh")
        );
    }

    #[test]
    fn restart_requires_existing_parseable_state() {
        assert_eq!(validate_state_start("post_restart", true, true), Ok(false));
        assert_eq!(
            validate_state_start("post_restart", false, false),
            Err("runtime_state_unavailable")
        );
        assert_eq!(
            validate_state_start("post_restart", true, false),
            Err("runtime_state_unavailable")
        );
        assert_eq!(
            validate_state_start("other", false, false),
            Err("invalid_boundary_phase")
        );
    }

    fn boundary(target: i64) -> Boundary {
        Boundary {
            schema: 1,
            phase: "synthetic".into(),
            channels: vec![Channel {
                channel: "Security".into(),
                event_ids: vec![4625],
                initial_checkpoint: 100,
                target_checkpoint: target,
            }],
        }
    }

    fn state(checkpoint: i64, last_success: &str, reason: &str, failures: u64) -> Value {
        json!({
            "checkpoints": {"Security":{"record_id":checkpoint}},
            "collectors": {"Security":{
                "status":"healthy", "reason":reason, "checkpoint_position":checkpoint,
                "last_success":last_success,"consecutive_failures":failures
            }}
        })
    }

    #[test]
    fn native_probe_requires_current_run_success_and_target_boundary() {
        let start = DateTime::parse_from_rfc3339("2026-12-28T00:00:10Z")
            .unwrap()
            .with_timezone(&Utc);
        let valid = state(104, "2026-12-28T00:00:11Z", "query_succeeded", 0);
        assert!(complete(&valid, &boundary(104), start));
        let stale = state(104, "2026-12-28T00:00:09Z", "query_succeeded", 0);
        assert!(!complete(&stale, &boundary(104), start));
        let short = state(103, "2026-12-28T00:00:11Z", "query_succeeded", 0);
        assert!(!complete(&short, &boundary(104), start));
    }

    #[test]
    fn successful_empty_query_preserves_starting_checkpoint() {
        let start = DateTime::parse_from_rfc3339("2026-12-28T00:00:10Z")
            .unwrap()
            .with_timezone(&Utc);
        let empty = state(0, "2026-12-28T00:00:11Z", "query_succeeded", 0);
        assert!(complete(&empty, &boundary(0), start));
        let failed = state(0, "2026-12-28T00:00:11Z", "query_failed", 1);
        assert!(!complete(&failed, &boundary(0), start));
    }

    #[test]
    fn native_probe_allows_checkpoint_overshoot_for_explicit_tail_accounting() {
        let start = DateTime::parse_from_rfc3339("2026-12-28T00:00:10Z")
            .unwrap()
            .with_timezone(&Utc);
        let overshoot = state(107, "2026-12-28T00:00:11Z", "query_succeeded", 0);
        assert!(complete(&overshoot, &boundary(104), start));
    }

    #[test]
    fn native_probe_rejects_retrying_or_failed_current_health() {
        let start = DateTime::parse_from_rfc3339("2026-12-28T00:00:10Z")
            .unwrap()
            .with_timezone(&Utc);
        assert!(!complete(
            &state(104, "2026-12-28T00:00:11Z", "query_failed", 1),
            &boundary(104),
            start
        ));
    }

    #[test]
    fn native_privacy_digest_applies_agent_xml_redaction_without_emitting_xml() {
        let input = PrivacyHashInput {
            records: vec![PrivacyHashRecord {
                channel: "Security".into(),
                event_id: 4625,
                record_id: 104,
                xml: "<Event><System><EventID>4625</EventID></System><EventData><Data Name=\"Password\">not-for-output</Data></EventData></Event>".into(),
            }],
        };
        let output = privacy_hashes(input).unwrap().to_string();
        assert!(output.contains("sanitized_xml_sha256"));
        assert!(!output.contains("not-for-output"));
    }
}

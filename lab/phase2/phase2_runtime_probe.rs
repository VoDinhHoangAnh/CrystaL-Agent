//! Lab-only runner that drives the production Collector Runtime to fixture checkpoints.
#[path = "phase2_lab/metrics.rs"]
mod metrics;

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use chrono::Utc;
use crystal_agent::{Agent, Config::Config};
use serde::Deserialize;
use serde_json::{Value, json};

const RECOVERY_MINIMUM: Duration = Duration::from_secs(3);
const DIAGNOSTIC_MINIMUM: Duration = Duration::from_secs(45);

#[derive(Deserialize)]
struct Expected {
    channels: Vec<Channel>,
}
#[derive(Deserialize)]
struct Channel {
    channel: String,
    record_ids: Vec<i64>,
}

fn progress(path: &Path, channels: &[Channel]) -> Option<(bool, bool)> {
    if fs::metadata(path).ok()?.len() > 128 * 1024 * 1024 {
        return None;
    }
    let state: Value = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    let mut active = false;
    let mut done = true;
    for source in channels {
        let checkpoint = state["checkpoints"][&source.channel]["record_id"]
            .as_i64()
            .unwrap_or(0);
        active |= checkpoint > 0;
        done &= checkpoint == *source.record_ids.last()?;
    }
    Some((active, done))
}

// Diagnostic-only observations. Persist only the selected channels' health fields,
// and omit event content, source keys, and last_error text.
fn observed_health(path: &Path, channels: &[Channel]) -> Option<Value> {
    if fs::metadata(path).ok()?.len() > 128 * 1024 * 1024 {
        return None;
    }
    let state: Value = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    let reasons = [
        "query_failed",
        "query_succeeded",
        "recovered",
        "privacy_validation",
        "archive_error",
        "access_denied",
        "channel_absent",
        "channel_disabled",
        "invalid_source_identity",
        "invalid_source_time",
        "source_generation_changed",
        "possible_source_gap",
    ];
    Some(Value::Array(
        channels
            .iter()
            .map(|source| {
                let health = &state["collectors"][&source.channel];
                let reason = health["reason"]
                    .as_str()
                    .filter(|reason| reasons.contains(reason));
                let retry_at = health["retry_at"].as_str().and_then(|value| {
                    chrono::DateTime::parse_from_rfc3339(value)
                        .ok()
                        .map(|value| value.to_rfc3339())
                });
                json!({ "source": source.channel, "reason": reason,
            "failures": health["consecutive_failures"].as_u64(), "retry_at": retry_at })
            })
            .collect(),
    ))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [fixture, marker, mode] = args.as_slice() else {
        return Err("fixture path, progress marker and fresh/recovery mode are required".into());
    };
    let observe_retry = mode == "diagnostic-observe-retry";
    if mode != "fresh" && mode != "recovery" && !observe_retry {
        return Err("unknown probe mode".into());
    }
    let recovery = mode == "recovery" || observe_retry;
    let minimum = if observe_retry {
        DIAGNOSTIC_MINIMUM
    } else {
        RECOVERY_MINIMUM
    };
    let expected: Expected = serde_json::from_slice(&fs::read(fixture)?)?;
    if expected.channels.is_empty()
        || expected
            .channels
            .iter()
            .any(|item| item.record_ids.is_empty())
    {
        return Err("empty fixture manifest".into());
    }
    let cfg = Config::load()?;
    let stop = Arc::new(AtomicBool::new(false));
    let monitor_stop = Arc::clone(&stop);
    let json = cfg.json_path.clone();
    let marker = PathBuf::from(marker);
    let started_at = Utc::now();
    let started = Instant::now();
    let monitor = thread::spawn(move || {
        let mut active_written = false;
        let mut previous = None;
        let mut timeline = Vec::new();
        let mut next_sample = Duration::ZERO;
        while !monitor_stop.load(Ordering::Acquire) && started.elapsed() < Duration::from_secs(180)
        {
            let elapsed = started.elapsed();
            if observe_retry && elapsed >= next_sample {
                next_sample = elapsed + Duration::from_millis(250);
                if let Some(health) = observed_health(&json, &expected.channels) {
                    if previous.as_ref() != Some(&health) && timeline.len() < 256 {
                        timeline.push(
                            json!({ "observed_at": Utc::now().to_rfc3339(), "health": health }),
                        );
                        previous = Some(health);
                    }
                }
            }
            if let Some((active, done)) = progress(&json, &expected.channels) {
                if done && (!recovery || started.elapsed() >= minimum) {
                    monitor_stop.store(true, Ordering::Release);
                    return Some((Utc::now(), started.elapsed(), timeline));
                }
                if active && !done && !active_written {
                    if fs::write(&marker, b"fixture_checkpoint_in_progress\n").is_err() {
                        break;
                    }
                    active_written = true;
                }
            }
            thread::sleep(Duration::from_millis(40));
        }
        monitor_stop.store(true, Ordering::Release);
        None
    });
    let runtime = Agent::run_until(cfg, Arc::clone(&stop));
    stop.store(true, Ordering::Release);
    let observed = monitor.join().map_err(|_| "monitor failed")?;
    runtime?;
    let (finished, elapsed, timeline) =
        observed.ok_or("fixture terminal checkpoint not observed")?;
    if observe_retry {
        println!("phase2_recovery_observation={}", json!(timeline));
    }
    println!(
        "phase2_runtime_result={}",
        json!({
            "started_at": started_at.to_rfc3339(),
            "fixture_completed_at": finished.to_rfc3339(),
            "runtime_ms": elapsed.as_secs_f64() * 1000.0,
            "graceful_stop_ms": started.elapsed().as_secs_f64() * 1000.0,
            "resources": metrics::read()
        })
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_observation_excludes_payload_and_error_text() {
        let path = std::env::temp_dir().join(format!("phase2-probe-{}.json", uuid::Uuid::new_v4()));
        fs::write(&path, br#"{"collectors":{"Security":{"reason":"query_failed","last_error":"private fixture","consecutive_failures":1,"retry_at":"2026-12-27T00:00:33Z"}},"raw_events":["fixture payload"]}"#).unwrap();
        let states = observed_health(
            &path,
            &[Channel {
                channel: "Security".into(),
                record_ids: vec![14045],
            }],
        )
        .unwrap();
        fs::remove_file(path).unwrap();
        assert_eq!(states[0]["reason"], "query_failed");
        assert_eq!(states[0]["failures"], 1);
        assert!(states[0]["retry_at"].is_string());
        assert_eq!(states[0].as_object().unwrap().len(), 4);
        assert!(!states.to_string().contains("fixture"));
    }
}

//! Lab-only runner that drives the production Collector Runtime to fixture checkpoints.
#[path = "phase2_lab/metrics.rs"]
mod metrics;

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, atomic::{AtomicBool, Ordering}},
    thread,
    time::{Duration, Instant},
};

use chrono::Utc;
use crystal_agent::{Agent, Config::Config};
use serde::Deserialize;
use serde_json::{Value, json};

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
        let checkpoint = state["checkpoints"][&source.channel]["record_id"].as_i64().unwrap_or(0);
        active |= checkpoint > 0;
        done &= checkpoint == *source.record_ids.last()?;
    }
    Some((active, done))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [fixture, marker, mode] = args.as_slice() else {
        return Err("fixture path, progress marker and fresh/recovery mode are required".into());
    };
    if mode != "fresh" && mode != "recovery" {
        return Err("unknown probe mode".into());
    }
    let recovery = mode == "recovery";
    let expected: Expected = serde_json::from_slice(&fs::read(fixture)?)?;
    if expected.channels.is_empty() || expected.channels.iter().any(|item| item.record_ids.is_empty()) {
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
        while !monitor_stop.load(Ordering::Acquire) && started.elapsed() < Duration::from_secs(180) {
            if let Some((active, done)) = progress(&json, &expected.channels) {
                if done && (!recovery || started.elapsed() >= Duration::from_secs(3)) {
                    monitor_stop.store(true, Ordering::Release);
                    return Some((Utc::now(), started.elapsed()));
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
    let (finished, elapsed) = observed.ok_or("fixture terminal checkpoint not observed")?;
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

//! Replay-specific probe, built identically from both accepted source revisions.
//! The original baseline and candidate probe binaries remain untouched.

#[path = "../lab/phase2/metrics.rs"]
mod metrics;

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

use chrono::Utc;
use crystal_agent::{Agent, Config::Config};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
struct Expected {
    workload_sha256: String,
    channels: Vec<Channel>,
}

#[derive(Deserialize)]
struct Channel {
    channel: String,
    record_ids: Vec<i64>,
    #[serde(default)]
    initial_checkpoint: Option<i64>,
    #[serde(default)]
    recovery_record_ids: Option<Vec<i64>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Fresh,
    Recovery,
}

fn state_progress(
    path: &Path,
    channels: &[Channel],
    started_at: chrono::DateTime<Utc>,
) -> Option<(bool, bool, bool)> {
    if fs::metadata(path).ok()?.len() > 128 * 1024 * 1024 {
        return None;
    }
    let state: Value = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    let mut active = false;
    let mut complete = true;
    for channel in channels {
        let terminal = *channel.record_ids.last()?;
        let position = state["checkpoints"][&channel.channel]["record_id"].as_i64()?;
        if position > terminal {
            return Some((true, false, true));
        }
        active |= position > 0;
        complete &= position == terminal;
        let health = &state["collectors"][&channel.channel];
        let last_success = health["last_success"].as_str().and_then(|value| {
            chrono::DateTime::parse_from_rfc3339(value)
                .ok()
                .map(|time| time.with_timezone(&Utc))
        });
        let expected_committed = channel.record_ids.len() as u64;
        complete &= health["status"].as_str() == Some("healthy")
            && health["reason"].as_str() == Some("query_succeeded")
            && health["checkpoint_position"].as_i64() == Some(terminal)
            && health["committed_events"].as_u64() == Some(expected_committed)
            && last_success.is_some_and(|time| time >= started_at);
    }
    Some((active, complete, false))
}

fn audit_complete(
    path: &Path,
    expected: &Expected,
    phase: Phase,
    shim_path: &Path,
) -> Option<bool> {
    if fs::metadata(path).ok()?.len() > 4 * 1024 * 1024 {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    let rows: Vec<Value> = text
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()
        .ok()?;
    if rows.is_empty() {
        return Some(false);
    }
    for row in &rows {
        let source = row["channel"].as_str()?;
        if !expected.channels.iter().any(|item| item.channel == source) {
            return Some(false);
        }
        if row["fixture_workload_sha256"].as_str() != Some(expected.workload_sha256.as_str())
            || row["adapter_executable"].as_str().is_none_or(|path| {
                !Path::new(path)
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&shim_path.to_string_lossy())
            })
            || row["adapter_pid"].as_u64().is_none()
            || row["adapter_cpu_ms"]
                .as_f64()
                .is_none_or(|value| !value.is_finite() || value < 0.0)
            || row["adapter_peak_bytes"]
                .as_u64()
                .is_none_or(|value| value == 0)
        {
            return Some(false);
        }
    }
    match phase {
        Phase::Fresh => {
            for channel in &expected.channels {
                let source_rows: Vec<_> = rows
                    .iter()
                    .filter(|row| row["channel"].as_str() == Some(channel.channel.as_str()))
                    .collect();
                let mut cursor = 0i64;
                let mut delivered = Vec::new();
                for row in source_rows {
                    let kind = row["kind"].as_str()?;
                    let checkpoint = row["checkpoint"].as_i64()?;
                    let ids = row["record_ids"].as_array()?;
                    match kind {
                        "anchor" => {
                            if cursor == 0
                                || checkpoint != cursor
                                || ids.len() != 1
                                || ids[0].as_i64() != Some(cursor)
                            {
                                return Some(false);
                            }
                        }
                        "batch" => {
                            if checkpoint != cursor {
                                return Some(false);
                            }
                            let batch =
                                ids.iter().map(Value::as_i64).collect::<Option<Vec<_>>>()?;
                            if batch.windows(2).any(|pair| pair[0] >= pair[1])
                                || batch
                                    .iter()
                                    .any(|id| *id <= cursor || !channel.record_ids.contains(id))
                            {
                                return Some(false);
                            }
                            if batch.is_empty() && cursor != *channel.record_ids.last()? {
                                return Some(false);
                            }
                            if let Some(last) = batch.last() {
                                cursor = *last;
                                delivered.extend(batch);
                            }
                        }
                        _ => return Some(false),
                    }
                }
                if delivered != channel.record_ids || cursor != *channel.record_ids.last()? {
                    return Some(false);
                }
            }
        }
        Phase::Recovery => {
            for channel in &expected.channels {
                let initial = channel.initial_checkpoint?;
                let terminal = *channel.record_ids.last()?;
                let recovery_ids = channel.recovery_record_ids.as_ref()?;
                let source_rows: Vec<_> = rows
                    .iter()
                    .filter(|row| row["channel"].as_str() == Some(channel.channel.as_str()))
                    .collect();
                if source_rows.is_empty() {
                    return Some(false);
                }
                let mut cursor = initial;
                let mut delivered = Vec::new();
                for row in source_rows {
                    let checkpoint = row["checkpoint"].as_i64()?;
                    let ids = row["record_ids"].as_array()?;
                    match row["kind"].as_str()? {
                        "anchor" => {
                            if checkpoint != cursor
                                || ids.len() != 1
                                || ids[0].as_i64() != Some(cursor)
                            {
                                return Some(false);
                            }
                        }
                        "batch" => {
                            if checkpoint != cursor {
                                return Some(false);
                            }
                            let batch =
                                ids.iter().map(Value::as_i64).collect::<Option<Vec<_>>>()?;
                            if batch.windows(2).any(|pair| pair[0] >= pair[1])
                                || batch
                                    .iter()
                                    .any(|id| *id <= cursor || !recovery_ids.contains(id))
                            {
                                return Some(false);
                            }
                            if batch.is_empty() && cursor != terminal {
                                return Some(false);
                            }
                            if let Some(last) = batch.last() {
                                cursor = *last;
                                delivered.extend(batch);
                            }
                        }
                        _ => return Some(false),
                    }
                }
                if delivered != *recovery_ids || cursor != terminal || terminal <= initial {
                    return Some(false);
                }
            }
        }
    }
    Some(true)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [fixture_path, marker, mode] = args.as_slice() else {
        return Err(
            "fixture, progress marker and replay-fresh/replay-recovery mode required".into(),
        );
    };
    let phase = match mode.to_string_lossy().as_ref() {
        "replay-fresh" => Phase::Fresh,
        "replay-recovery" => Phase::Recovery,
        _ => return Err("unsupported replay mode".into()),
    };
    let fixture_bytes = fs::read(fixture_path)?;
    let fixture_value: Value = serde_json::from_slice(&fixture_bytes)?;
    let expected: Expected = serde_json::from_value(fixture_value.clone())?;
    // The PowerShell gate recomputes the workload digest from the validated
    // channel selectors, IDs and record-content aggregates before and after
    // every trial. The probe consumes only that hash-pinned fixture copy.
    if expected.channels.is_empty()
        || expected
            .channels
            .iter()
            .any(|item| item.record_ids.is_empty())
    {
        return Err("empty replay workload".into());
    }
    let audit_path =
        std::env::var_os("PBRA_REPLAY_AUDIT_PATH").ok_or("replay audit path missing")?;
    let shim_path = std::env::current_exe()?.with_file_name("wevtutil.exe");
    if !shim_path.is_file() {
        return Err("isolated replay shim missing beside probe".into());
    }
    let cfg = Config::load()?;
    let stop = Arc::new(AtomicBool::new(false));
    let monitor_stop = Arc::clone(&stop);
    let state_path = cfg.json_path.clone();
    let marker = std::path::PathBuf::from(marker);
    let started_at = Utc::now();
    let started = Instant::now();
    let monitor = thread::spawn(move || {
        let mut active_written = false;
        let mut health_written = false;
        let mut audit_written = false;
        while !monitor_stop.load(Ordering::Acquire) && started.elapsed() < Duration::from_secs(180)
        {
            if let Some((active, checkpoints_complete, overshot)) =
                state_progress(&state_path, &expected.channels, started_at)
            {
                if overshot {
                    monitor_stop.store(true, Ordering::Release);
                    return None;
                }
                if active && !active_written {
                    if fs::write(&marker, b"replay_checkpoint_in_progress\n").is_err() {
                        break;
                    }
                    active_written = true;
                }
                if checkpoints_complete && !health_written {
                    let _ = fs::write(
                        marker.with_extension("health-proof"),
                        b"current_run_health_ok\n",
                    );
                    health_written = true;
                }
                let audit_passed =
                    audit_complete(Path::new(&audit_path), &expected, phase, &shim_path)
                        == Some(true);
                if audit_passed && !audit_written {
                    let _ = fs::write(marker.with_extension("audit-proof"), b"query_audit_ok\n");
                    audit_written = true;
                }
                if checkpoints_complete && audit_passed {
                    let _ = fs::write(marker.with_extension("ready"), b"safe_shutdown_ready\n");
                    monitor_stop.store(true, Ordering::Release);
                    return Some((Utc::now(), started.elapsed()));
                }
            }
            thread::sleep(Duration::from_millis(25));
        }
        monitor_stop.store(true, Ordering::Release);
        None
    });
    let runtime = Agent::run_until(cfg, Arc::clone(&stop));
    stop.store(true, Ordering::Release);
    let observed = monitor.join().map_err(|_| "replay monitor failed")?;
    runtime?;
    let (finished, elapsed) = observed.ok_or("replay event/checkpoint/audit set not completed")?;
    println!(
        "phase2_runtime_result={}",
        json!({
            "started_at": started_at.to_rfc3339(),
            "fixture_completed_at": finished.to_rfc3339(),
            "runtime_ms": elapsed.as_secs_f64() * 1000.0,
            "graceful_stop_ms": started.elapsed().as_secs_f64() * 1000.0,
            "replay_phase": if phase == Phase::Fresh { "fresh" } else { "recovery" },
            "resource_scope": "probe_process_only; replay shim child measured separately in replay audit",
            "resources": metrics::read()
        })
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expected() -> Expected {
        Expected {
            workload_sha256: "a".repeat(64),
            channels: vec![Channel {
                channel: "Security".into(),
                record_ids: vec![100, 104],
                initial_checkpoint: None,
                recovery_record_ids: None,
            }],
        }
    }

    fn audit(kind: &str, checkpoint: i64, record_ids: &[i64]) -> Value {
        json!({
            "kind": kind,
            "channel": "Security",
            "checkpoint": checkpoint,
            "record_ids": record_ids,
            "fixture_workload_sha256": "a".repeat(64),
            "adapter_executable": "C:\\shim.exe",
            "adapter_pid": 11,
            "adapter_cpu_ms": 0.1,
            "adapter_peak_bytes": 1024
        })
    }

    fn write_rows(path: &Path, rows: &[Value]) {
        fs::write(
            path,
            rows.iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .unwrap();
    }

    #[test]
    fn checkpoint_overshoot_never_counts_as_complete() {
        let expected = expected();
        let path =
            std::env::temp_dir().join(format!("phase2-replay-state-{}.json", uuid::Uuid::new_v4()));
        fs::write(&path, br#"{"checkpoints":{"Security":{"record_id":105}}}"#).unwrap();
        assert_eq!(
            state_progress(
                &path,
                &expected.channels,
                chrono::DateTime::parse_from_rfc3339("2026-12-27T00:00:00Z")
                    .unwrap()
                    .with_timezone(&Utc)
            ),
            Some((true, false, true))
        );
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn checkpoint_exact_terminal_is_complete_without_overshoot() {
        let expected = expected();
        let path =
            std::env::temp_dir().join(format!("phase2-replay-state-{}.json", uuid::Uuid::new_v4()));
        fs::write(
            &path,
            br#"{"checkpoints":{"Security":{"record_id":104}},"collectors":{"Security":{"status":"healthy","reason":"query_succeeded","checkpoint_position":104,"committed_events":2,"last_success":"2026-12-27T00:00:01Z"}}}"#,
        )
        .unwrap();
        assert_eq!(
            state_progress(
                &path,
                &expected.channels,
                chrono::DateTime::parse_from_rfc3339("2026-12-27T00:00:00Z")
                    .unwrap()
                    .with_timezone(&Utc)
            ),
            Some((true, true, false))
        );
        fs::write(
            &path,
            br#"{"checkpoints":{"Security":{"record_id":104}},"collectors":{"Security":{"status":"healthy","reason":"query_succeeded","checkpoint_position":104,"committed_events":2,"last_success":"2026-12-26T23:59:59Z"}}}"#,
        )
        .unwrap();
        assert_eq!(
            state_progress(
                &path,
                &expected.channels,
                chrono::DateTime::parse_from_rfc3339("2026-12-27T00:00:00Z")
                    .unwrap()
                    .with_timezone(&Utc)
            ),
            Some((true, false, false))
        );
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn fresh_audit_detects_missing_duplicate_and_extra_events() {
        let expected = expected();
        let path = std::env::temp_dir().join(format!(
            "phase2-replay-audit-{}.jsonl",
            uuid::Uuid::new_v4()
        ));
        let shim = Path::new("c:\\SHIM.EXE");
        write_rows(
            &path,
            &[
                audit("batch", 0, &[100]),
                audit("anchor", 100, &[100]),
                audit("batch", 100, &[104]),
                audit("anchor", 104, &[104]),
                audit("batch", 104, &[]),
                audit("anchor", 104, &[104]),
                audit("batch", 104, &[]),
            ],
        );
        assert_eq!(
            audit_complete(&path, &expected, Phase::Fresh, shim),
            Some(true)
        );
        write_rows(&path, &[audit("batch", 0, &[100, 104, 104])]);
        assert_eq!(
            audit_complete(&path, &expected, Phase::Fresh, shim),
            Some(false)
        );
        write_rows(&path, &[audit("batch", 0, &[100, 103, 104])]);
        assert_eq!(
            audit_complete(&path, &expected, Phase::Fresh, shim),
            Some(false)
        );
        let mut native = audit("batch", 0, &[100, 104]);
        native["adapter_executable"] = json!("C:\\Windows\\System32\\wevtutil.exe");
        write_rows(&path, &[native]);
        assert_eq!(
            audit_complete(&path, &expected, Phase::Fresh, shim),
            Some(false)
        );
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn recovery_accepts_anchor_polling_and_one_exact_new_record() {
        let mut expected = expected();
        expected.channels[0].record_ids.push(105);
        expected.channels[0].initial_checkpoint = Some(104);
        expected.channels[0].recovery_record_ids = Some(vec![105]);
        let path = std::env::temp_dir().join(format!(
            "phase2-replay-recovery-{}.jsonl",
            uuid::Uuid::new_v4()
        ));
        write_rows(
            &path,
            &[
                audit("anchor", 104, &[104]),
                audit("anchor", 104, &[104]),
                audit("batch", 104, &[105]),
                audit("anchor", 105, &[105]),
                audit("batch", 105, &[]),
                audit("anchor", 105, &[105]),
                audit("batch", 105, &[]),
            ],
        );
        assert_eq!(
            audit_complete(&path, &expected, Phase::Recovery, Path::new("c:\\shim.exe")),
            Some(true)
        );
        write_rows(
            &path,
            &[audit("anchor", 104, &[104]), audit("batch", 104, &[])],
        );
        assert_eq!(
            audit_complete(&path, &expected, Phase::Recovery, Path::new("c:\\shim.exe")),
            Some(false)
        );
        write_rows(
            &path,
            &[
                audit("anchor", 104, &[104]),
                audit("batch", 104, &[105, 105]),
            ],
        );
        assert_eq!(
            audit_complete(&path, &expected, Phase::Recovery, Path::new("c:\\shim.exe")),
            Some(false)
        );
        fs::remove_file(path).unwrap();
    }
}

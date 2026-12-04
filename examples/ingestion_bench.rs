//! Reproducible synthetic durable ingestion; never connects to a Windows event source.
use crystal_agent::{
    Model::*,
    Repository::{LogArchive, RepositoryReader},
    Service::BruteForce::DetectionConfig,
    Store::{FileLogArchive, JsonSnapshot, JsonStore},
};
use std::{path::Path, time::Instant};

#[cfg(windows)]
fn resources() -> (f64, usize) {
    #[repr(C)]
    #[derive(Default)]
    struct Counters {
        cb: u32,
        faults: u32,
        peak: usize,
        working: usize,
        pool_peak: usize,
        pool: usize,
        nonpool_peak: usize,
        nonpool: usize,
        page: usize,
        page_peak: usize,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn K32GetProcessMemoryInfo(
            handle: *mut std::ffi::c_void,
            counters: *mut Counters,
            size: u32,
        ) -> i32;
    }
    use windows_sys::Win32::{
        Foundation::FILETIME,
        System::Threading::{GetCurrentProcess, GetProcessTimes},
    };
    let mut c = Counters {
        cb: std::mem::size_of::<Counters>() as u32,
        ..Default::default()
    };
    let mut times = [FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    }; 4];
    // SAFETY: valid process pseudo-handle, fixed-size output buffers, correct system ABI.
    unsafe {
        let process = GetCurrentProcess();
        assert_ne!(
            K32GetProcessMemoryInfo(process, &mut c, std::mem::size_of::<Counters>() as u32),
            0
        );
        let [creation, exit, kernel, user] = &mut times;
        assert_ne!(GetProcessTimes(process, creation, exit, kernel, user), 0);
    }
    let ticks = |t: FILETIME| ((t.dwHighDateTime as u64) << 32) | t.dwLowDateTime as u64;
    (
        (ticks(times[2]) + ticks(times[3])) as f64 / 10_000_000.0,
        c.peak,
    )
}
#[cfg(not(windows))]
fn resources() -> (f64, usize) {
    (0.0, 0)
}
fn bytes(root: &Path) -> u64 {
    std::fs::read_dir(root)
        .unwrap()
        .map(|e| {
            let p = e.unwrap().path();
            if p.is_dir() {
                bytes(&p)
            } else {
                std::fs::metadata(p).unwrap().len()
            }
        })
        .sum()
}
fn main() {
    let mut args = std::env::args().skip(1);
    let count: usize = args.next().expect("count").parse().unwrap();
    assert!([100, 500, 1000].contains(&count));
    let root = std::path::PathBuf::from(args.next().expect("new isolated directory"));
    assert!(!root.exists(), "benchmark requires a fresh directory");
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("state.json");
    let mut store = JsonStore::open(&path).unwrap();
    let mut archive = FileLogArchive::new(root.join("logs"), vec![], 0);
    let mut stage = [0.0; 3];
    let mut latencies = Vec::new();
    let mut state_written = 0u64;
    let started = Instant::now();
    for i in 1..=count {
        let time = chrono::DateTime::from_timestamp(1_800_000_000 + i as i64, 0).unwrap();
        let source = if i % 3 == 0 { "Security" } else { "Synthetic" };
        let key = format!("{source}|{i}");
        let id = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, key.as_bytes()).to_string();
        let raw = RawEnvelope {
            event_id: id.clone(),
            agent_id: "bench".into(),
            source: source.into(),
            source_event_key: key.clone(),
            event_time: time,
            observed_at: time,
            payload: Some(serde_json::json!({"token":"R9_SYNTHETIC_CANARY"})),
            ..Default::default()
        };
        let mut n = Normalized {
            event_id: id.clone(),
            agent_id: "bench".into(),
            source: source.into(),
            source_event_key: key.clone(),
            event_time: time,
            observed_at: time,
            ..Default::default()
        };
        match i % 3 {
            0 => {
                n.event_type = "authentication".into();
                n.authentication = Some(AuthenticationFacts {
                    source_event_id: id,
                    source_event_key: key,
                    event_code: 4625,
                    timestamp: time,
                    reporting_host: Some("bench-host".into()),
                    target_account: Some(format!("user{}", i % 15)),
                    target_domain: Some("LAB".into()),
                    source_ip: Some("192.0.2.1".into()),
                    logon_type: Some(3),
                    outcome: AuthenticationOutcome::Failure,
                    ..Default::default()
                });
            }
            1 => {
                n.event_type = "process".into();
                n.process = Some(ProcessFacts {
                    pid: i as i64,
                    image_path: Some("C:\\Synthetic\\fixture.exe".into()),
                    command_line: Some("fixture --token R9_SYNTHETIC_CANARY".into()),
                    action: Some("create".into()),
                    ..Default::default()
                });
            }
            _ => {
                n.event_type = "network".into();
                n.network = Some(NetworkFacts {
                    protocol: "tcp".into(),
                    remote_ip: Some("192.0.2.2".into()),
                    remote_port: 443,
                    pid: i as i64,
                    ..Default::default()
                });
            }
        }
        let input = PersistInput {
            normalized: n,
            ..Default::default()
        };
        let commit = Instant::now();
        let t = Instant::now();
        archive.append(&input).unwrap();
        stage[0] += t.elapsed().as_secs_f64();
        let t = Instant::now();
        store
            .commit_event(raw, input, Some((source.into(), i as i64)), true)
            .unwrap();
        stage[1] += t.elapsed().as_secs_f64();
        state_written += std::fs::metadata(&path).unwrap().len();
        let t = Instant::now();
        store
            .save_health(CollectorHealth {
                collector_id: source.into(),
                committed_events: i as u64,
                checkpoint_position: i as i64,
                status: "healthy".into(),
                ..Default::default()
            })
            .unwrap();
        stage[2] += t.elapsed().as_secs_f64();
        state_written += std::fs::metadata(&path).unwrap().len();
        latencies.push(commit.elapsed().as_secs_f64() * 1000.0);
    }
    let elapsed = started.elapsed().as_secs_f64();
    drop(store);
    drop(archive);
    let t = Instant::now();
    let store = JsonStore::open(&path).unwrap();
    let recovery = t.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(store.stats().analyzed_count, count);
    drop(store);
    let t = Instant::now();
    let snapshot = JsonSnapshot::open(&path).unwrap();
    let findings = snapshot
        .authentication_findings(&DetectionConfig::default())
        .unwrap();
    let analysis = t.elapsed().as_secs_f64() * 1000.0;
    assert!(!findings.findings.is_empty());
    fn verify(root: &Path) {
        for item in std::fs::read_dir(root).unwrap() {
            let p = item.unwrap().path();
            if p.is_dir() {
                verify(&p);
            } else {
                let b = std::fs::read(p).unwrap();
                assert!(
                    !b.windows(b"R9_SYNTHETIC_CANARY".len())
                        .any(|s| s == b"R9_SYNTHETIC_CANARY")
                );
            }
        }
    }
    verify(&root);
    latencies.sort_by(f64::total_cmp);
    let (cpu, peak) = resources();
    println!(
        "{}",
        serde_json::json!({"events":count,"seconds":elapsed,"events_per_second":count as f64/elapsed,"archive_seconds":stage[0],"state_seconds":stage[1],"health_seconds":stage[2],"commit_p50_ms":latencies[count/2],"commit_p95_ms":latencies[count*95/100],"commit_max_ms":latencies[count-1],"recovery_ms":recovery,"analysis_snapshot_ms":analysis,"cpu_seconds_process":cpu,"peak_working_set_bytes":peak,"state_bytes":std::fs::metadata(path).unwrap().len(),"archive_bytes":bytes(&root.join("logs")),"state_logical_bytes_written":state_written,"findings":findings.findings.len()})
    );
}

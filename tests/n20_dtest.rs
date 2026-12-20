use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use crystal_agent::Risk::{
    FilteredReplay, LabSessionReactor, N20EventAllowlist, N20ReplayEvent, NormalSequenceBaseline,
    SequenceRuleEngine, SequenceVerdict, run_n20_replay,
};

fn sample_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("sample_data_N20")
}

fn load_expected_csv(path: &Path) -> BTreeMap<String, (String, usize)> {
    let content = fs::read_to_string(path).expect("doc duoc dap_an_phien.csv");
    let mut map = BTreeMap::new();
    for line in content.lines().skip(1) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(',').collect();
        assert_eq!(cols.len(), 4, "dong CSV phai co 4 cot: {trimmed}");
        let sid = cols[0].trim().to_owned();
        let verdict = cols[1].trim().to_owned();
        let reactions: usize = cols[3].trim().parse().expect("so phan ung hop le");
        map.insert(sid, (verdict, reactions));
    }
    map
}

#[test]
fn fr01_collect_and_sort_shuffled_replay_sessions() {
    let dir = sample_dir();
    let allowlist = N20EventAllowlist::load(&dir.join("events.yaml")).unwrap();
    assert_eq!(allowlist.len(), 12);

    let replay =
        FilteredReplay::load_jsonl(&dir.join("phat_lai/kiem_thu_tron.jsonl"), &allowlist).unwrap();
    assert_eq!(replay.total_events, 58);
    assert_eq!(replay.kept_events, 47);
    assert_eq!(replay.sessions.len(), 8);

    // Kiem tra moi phien deu duoc sap xep tang dan theo ts du tep dau vao bi xao tron
    for (session_id, events) in &replay.sessions {
        assert!(!events.is_empty(), "phien {session_id} khong duoc rong");
        for pair in events.windows(2) {
            assert!(
                pair[0].ts <= pair[1].ts,
                "thu tu thoi gian sai trong {session_id}: {} > {}",
                pair[0].ts,
                pair[1].ts
            );
        }
    }

    // Xac minh chuoi D-TEST-DV1 sau khi sap xep dung thu tu thoi gian
    let dv1_codes: Vec<&str> = replay.sessions["D-TEST-DV1"]
        .iter()
        .map(|e| e.event.as_str())
        .collect();
    assert_eq!(
        dv1_codes,
        vec![
            "LOGIN",
            "PROC_EXEC_SHELL",
            "SUDO",
            "FILE_OPEN_SENSITIVE",
            "NET_CONNECT_UNKNOWN",
            "LOGOUT"
        ]
    );
}

#[test]
fn fr02_drop_unlisted_events_against_closed_allowlist() {
    let dir = sample_dir();
    let allowlist = N20EventAllowlist::load(&dir.join("events.yaml")).unwrap();

    let train = FilteredReplay::load_jsonl(
        &dir.join("phat_lai/binh_thuong_huan_luyen.jsonl"),
        &allowlist,
    )
    .unwrap();
    assert_eq!(train.total_events, 230);
    assert_eq!(train.dropped_events, 44);
    assert_eq!(train.kept_events, 186);

    let test =
        FilteredReplay::load_jsonl(&dir.join("phat_lai/kiem_thu_tron.jsonl"), &allowlist).unwrap();
    assert_eq!(test.total_events, 58);
    assert_eq!(test.dropped_events, 11);
    assert_eq!(test.kept_events, 47);

    // Su kien ngoai danh sach (KEYSTROKE, SCREEN_CAPTURE, CLIPBOARD_READ) khong lot vao chuoi
    for forbidden in ["KEYSTROKE", "SCREEN_CAPTURE", "CLIPBOARD_READ"] {
        assert!(
            test.dropped_by_code.contains_key(forbidden),
            "phai dem duoc su kien bi bo {forbidden}"
        );
        for events in test.sessions.values() {
            assert!(
                events.iter().all(|e| e.event != forbidden),
                "su kien ngoai danh sach {forbidden} bi lot vao chuoi"
            );
        }
    }
}

#[test]
fn fr03_normal_baseline_and_n_test_sessions_are_normal() {
    let dir = sample_dir();
    let allowlist = N20EventAllowlist::load(&dir.join("events.yaml")).unwrap();
    let train = FilteredReplay::load_jsonl(
        &dir.join("phat_lai/binh_thuong_huan_luyen.jsonl"),
        &allowlist,
    )
    .unwrap();
    let baseline = NormalSequenceBaseline::from_filtered_replay(&train).unwrap();
    assert_eq!(baseline.baseline_session_count, 30);
    assert_eq!(baseline.normal_event_codes.len(), 7);
    assert_eq!(baseline.normal_transitions.len(), 12);

    let engine = SequenceRuleEngine::new(baseline);

    // 30/30 phien tap mau deu binh thuong
    for (sid, events) in &train.sessions {
        let res = engine.evaluate_session(sid, events);
        assert_eq!(
            res.verdict,
            SequenceVerdict::BinhThuong,
            "phien mau {sid} bi bao dong gia: {}",
            res.reason
        );
    }

    // 5/5 phien N-TEST-01..05 deu binh thuong va 0 phan ung
    let test =
        FilteredReplay::load_jsonl(&dir.join("phat_lai/kiem_thu_tron.jsonl"), &allowlist).unwrap();
    let mut reactor = LabSessionReactor::new_local_lab();
    for i in 1..=5 {
        let sid = format!("N-TEST-0{i}");
        let res = engine.evaluate_session(&sid, &test.sessions[&sid]);
        assert_eq!(res.verdict, SequenceVerdict::BinhThuong);
        assert!(res.reason.is_empty());
        let state = reactor
            .apply_detection(&res, &allowlist, "lab-local")
            .unwrap();
        assert!(!state.isolated);
        assert_eq!(state.reaction_count, 0);
    }
}

#[test]
fn fr04_d_test_dv1_dv2_dv3_match_expected_ground_truth() {
    let dir = sample_dir();
    let expected = load_expected_csv(&dir.join("dap_an_phien.csv"));
    let summary = run_n20_replay(
        &dir.join("events.yaml"),
        &dir.join("phat_lai/binh_thuong_huan_luyen.jsonl"),
        &dir.join("phat_lai/kiem_thu_tron.jsonl"),
        None,
    )
    .unwrap();

    assert_eq!(summary.detections.len(), expected.len());
    for det in &summary.detections {
        let (exp_verdict, _) = &expected[&det.session_id];
        assert_eq!(
            det.verdict.as_str(),
            exp_verdict,
            "sai ket qua tai phien {}",
            det.session_id
        );
        if det.verdict == SequenceVerdict::BatThuong {
            assert!(!det.reason.is_empty());
            assert!(det.rule_id.is_some());
        }
    }

    // Kiem tra tung luat tuong minh cho D-TEST-DV1..DV3
    let by_id: BTreeMap<_, _> = summary
        .detections
        .iter()
        .map(|d| (d.session_id.as_str(), d))
        .collect();
    assert_eq!(by_id["D-TEST-DV1"].rule_id.as_deref(), Some("N20-SEQ-01"));
    assert_eq!(by_id["D-TEST-DV2"].rule_id.as_deref(), Some("N20-SEQ-02"));
    assert_eq!(by_id["D-TEST-DV3"].rule_id.as_deref(), Some("N20-SEQ-03"));

    // Kiem tra bien the chuyen tiep lech ngoai tap mau co so (N20-BASE-TRANSITION)
    let allowlist = N20EventAllowlist::load(&dir.join("events.yaml")).unwrap();
    let train = FilteredReplay::load_jsonl(
        &dir.join("phat_lai/binh_thuong_huan_luyen.jsonl"),
        &allowlist,
    )
    .unwrap();
    let engine =
        SequenceRuleEngine::new(NormalSequenceBaseline::from_filtered_replay(&train).unwrap());
    let custom_deviant = vec![
        N20ReplayEvent {
            ts: "2026-11-16T19:00:00".into(),
            session_id: "D-TEST-CUSTOM".into(),
            event: "LOGIN".into(),
        },
        N20ReplayEvent {
            ts: "2026-11-16T19:01:00".into(),
            session_id: "D-TEST-CUSTOM".into(),
            event: "FILE_SAVE_DOC".into(),
        },
    ];
    let custom_res = engine.evaluate_session("D-TEST-CUSTOM", &custom_deviant);
    assert_eq!(custom_res.verdict, SequenceVerdict::BatThuong);
    assert_eq!(custom_res.rule_id.as_deref(), Some("N20-BASE-TRANSITION"));
}

#[test]
fn fr05_exactly_one_deduplicated_reaction_per_abnormal_session() {
    let dir = sample_dir();
    let expected = load_expected_csv(&dir.join("dap_an_phien.csv"));
    let allowlist = N20EventAllowlist::load(&dir.join("events.yaml")).unwrap();
    let train = FilteredReplay::load_jsonl(
        &dir.join("phat_lai/binh_thuong_huan_luyen.jsonl"),
        &allowlist,
    )
    .unwrap();
    let test =
        FilteredReplay::load_jsonl(&dir.join("phat_lai/kiem_thu_tron.jsonl"), &allowlist).unwrap();
    let engine =
        SequenceRuleEngine::new(NormalSequenceBaseline::from_filtered_replay(&train).unwrap());
    let mut reactor = LabSessionReactor::new_local_lab();

    for (sid, events) in &test.sessions {
        let det = engine.evaluate_session(sid, events);
        // Goi ap dung 2 lan lien tiep de kiem chung chong lap phan ung
        let first = reactor
            .apply_detection(&det, &allowlist, "lab-local")
            .unwrap();
        let second = reactor
            .apply_detection(&det, &allowlist, "lab-local")
            .unwrap();

        let (_, exp_reactions) = expected[sid];
        assert_eq!(first.reaction_count, exp_reactions);
        assert_eq!(second.reaction_count, exp_reactions);
        assert_eq!(second.isolated, exp_reactions == 1);
    }
    assert_eq!(reactor.evidence_records().len(), 3);
}

#[test]
fn fr06_evidence_records_contain_only_declared_codes_start_time_and_reason() {
    let dir = sample_dir();
    let allowlist = N20EventAllowlist::load(&dir.join("events.yaml")).unwrap();
    let summary = run_n20_replay(
        &dir.join("events.yaml"),
        &dir.join("phat_lai/binh_thuong_huan_luyen.jsonl"),
        &dir.join("phat_lai/kiem_thu_tron.jsonl"),
        None,
    )
    .unwrap();

    assert_eq!(summary.evidence.len(), 3);
    for rec in &summary.evidence {
        assert!(rec.session_id.starts_with("D-TEST-"));
        assert!(!rec.started_at.is_empty());
        assert!(!rec.reason.is_empty());
        assert!(!rec.event_codes.is_empty());
        // Moi ma su kien trong bang chung phai nam trong danh sach dong events.yaml (NFR-02)
        for code in &rec.event_codes {
            assert!(
                allowlist.contains(code),
                "bang chung chua ma ngoai danh sach: {code}"
            );
        }
        // Dam bao khong chua ma ngoai danh sach hay du lieu rieng tu
        let serialized = serde_json::to_string(rec).unwrap();
        assert!(!serialized.contains("KEYSTROKE"));
        assert!(!serialized.contains("CLIPBOARD_READ"));
        assert!(!serialized.contains("SCREEN_CAPTURE"));
    }
}

#[test]
fn fr07_review_evidence_after_session_ends() {
    let dir = sample_dir();
    let temp = std::env::temp_dir().join(format!("crystal-n20-fr07-{}", uuid::Uuid::new_v4()));
    let evidence_path = temp.join("n20_evidence.json");

    let summary = run_n20_replay(
        &dir.join("events.yaml"),
        &dir.join("phat_lai/binh_thuong_huan_luyen.jsonl"),
        &dir.join("phat_lai/kiem_thu_tron.jsonl"),
        Some(&evidence_path),
    )
    .unwrap();
    assert_eq!(summary.evidence.len(), 3);

    // Mo lai nhat ky bang chung o che do chi doc sau khi phien da ket thuc
    let before_bytes = fs::read(&evidence_path).unwrap();
    let loaded = LabSessionReactor::load_evidence_journal_readonly(&evidence_path).unwrap();
    assert_eq!(loaded.len(), 3);
    assert!(loaded.iter().any(|r| r.session_id == "D-TEST-DV1"));
    assert!(loaded.iter().any(|r| r.session_id == "D-TEST-DV2"));
    assert!(loaded.iter().any(|r| r.session_id == "D-TEST-DV3"));
    assert_eq!(fs::read(&evidence_path).unwrap(), before_bytes);

    fs::remove_dir_all(temp).unwrap();
}

#[test]
fn fr08_reaction_confined_to_lab_allowlist_and_local_only() {
    let dir = sample_dir();
    let allowlist = N20EventAllowlist::load(&dir.join("events.yaml")).unwrap();
    let train = FilteredReplay::load_jsonl(
        &dir.join("phat_lai/binh_thuong_huan_luyen.jsonl"),
        &allowlist,
    )
    .unwrap();
    let test =
        FilteredReplay::load_jsonl(&dir.join("phat_lai/kiem_thu_tron.jsonl"), &allowlist).unwrap();
    let engine =
        SequenceRuleEngine::new(NormalSequenceBaseline::from_filtered_replay(&train).unwrap());
    let mut reactor = LabSessionReactor::new_local_lab();
    let det = engine.evaluate_session("D-TEST-DV1", &test.sessions["D-TEST-DV1"]);

    // Tu choi moi dich ngoai danh sach lab
    for external in [
        "8.8.8.8",
        "10.0.0.5",
        "school-dc.stu.edu.vn",
        "https://example.com",
    ] {
        let err = reactor
            .apply_detection(&det, &allowlist, external)
            .unwrap_err();
        assert!(err.contains("ngoai danh sach lab"));
    }
    assert!(!reactor.is_isolated("D-TEST-DV1"));

    // Cho phep phan ung cuc bo trong pham vi lab
    let ok = reactor
        .apply_detection(&det, &allowlist, "lab-local")
        .unwrap();
    assert!(ok.isolated);
}

#[test]
fn nfr04_isolation_flag_cleared_when_session_deleted() {
    let dir = sample_dir();
    let allowlist = N20EventAllowlist::load(&dir.join("events.yaml")).unwrap();
    let train = FilteredReplay::load_jsonl(
        &dir.join("phat_lai/binh_thuong_huan_luyen.jsonl"),
        &allowlist,
    )
    .unwrap();
    let test =
        FilteredReplay::load_jsonl(&dir.join("phat_lai/kiem_thu_tron.jsonl"), &allowlist).unwrap();
    let engine =
        SequenceRuleEngine::new(NormalSequenceBaseline::from_filtered_replay(&train).unwrap());
    let mut reactor = LabSessionReactor::new_local_lab();

    for sid in ["D-TEST-DV1", "D-TEST-DV2", "D-TEST-DV3"] {
        let det = engine.evaluate_session(sid, &test.sessions[sid]);
        reactor
            .apply_detection(&det, &allowlist, "lab-local")
            .unwrap();
        assert!(reactor.is_isolated(sid));
    }

    // Xoa phien D-TEST-DV1 -> co cach ly bien mat, hai phien con lai van giu trang thai doc lap
    assert!(reactor.delete_session("D-TEST-DV1"));
    assert!(!reactor.is_isolated("D-TEST-DV1"));
    assert!(reactor.session_state("D-TEST-DV1").is_none());
    assert!(reactor.is_isolated("D-TEST-DV2"));
    assert!(reactor.is_isolated("D-TEST-DV3"));

    // Nhat ky bang chung van mo lai duoc sau khi xoa phien (FR-07)
    assert!(reactor.review_evidence("D-TEST-DV1").is_some());
}

#[test]
fn edge_cases_malformed_jsonl_and_unlisted_only_session() {
    let dir = sample_dir();
    let allowlist = N20EventAllowlist::load(&dir.join("events.yaml")).unwrap();

    // Ca loi 1: JSONL hong cu phap phai bao loi ro rang
    let bad = FilteredReplay::parse_jsonl("{not-json}\n", &allowlist);
    assert!(bad.is_err());

    // Ca loi 2: Thieu truong bat buoc
    let missing = FilteredReplay::parse_jsonl(
        r#"{"ts": "", "session_id": "S1", "event": "LOGIN"}"#,
        &allowlist,
    );
    assert!(missing.is_err());

    // Ca bien 3: Phien chi toan su kien ngoai danh sach -> bi bo het, khong tao chuoi lech
    let only_unlisted = FilteredReplay::parse_jsonl(
        concat!(
            r#"{"ts": "2026-11-16T20:00:01", "session_id": "S-NOISE", "event": "KEYSTROKE"}"#,
            "\n",
            r#"{"ts": "2026-11-16T20:00:02", "session_id": "S-NOISE", "event": "CLIPBOARD_READ"}"#
        ),
        &allowlist,
    )
    .unwrap();
    assert_eq!(only_unlisted.total_events, 2);
    assert_eq!(only_unlisted.dropped_events, 2);
    assert_eq!(only_unlisted.kept_events, 0);
    assert!(only_unlisted.sessions.is_empty());
}

#[test]
fn cli_replay_n20_and_review_n20_end_to_end() {
    let dir = sample_dir();
    let temp = std::env::temp_dir().join(format!("crystal-n20-cli-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&temp).unwrap();
    let evidence_path = temp.join("evidence.json");

    let replay_out = Command::new(env!("CARGO_BIN_EXE_crystal-agent"))
        .args([
            "replay-n20",
            dir.join("events.yaml").to_str().unwrap(),
            dir.join("phat_lai/binh_thuong_huan_luyen.jsonl")
                .to_str()
                .unwrap(),
            dir.join("phat_lai/kiem_thu_tron.jsonl").to_str().unwrap(),
            evidence_path.to_str().unwrap(),
        ])
        .env("PBRA_DATA_DIR", &temp)
        .env(
            "PBRA_EVENTS_FILE",
            Path::new(env!("CARGO_MANIFEST_DIR")).join("events.yaml"),
        )
        .output()
        .unwrap();
    assert!(
        replay_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&replay_out.stderr)
    );
    let stdout = String::from_utf8(replay_out.stdout).unwrap();
    assert!(stdout.contains("\"replay_dropped_events\": 11"));
    assert!(stdout.contains("\"D-TEST-DV1\""));
    assert!(stdout.contains("\"N20-SEQ-01\""));

    let review_out = Command::new(env!("CARGO_BIN_EXE_crystal-agent"))
        .args(["review-n20", evidence_path.to_str().unwrap(), "D-TEST-DV2"])
        .env("PBRA_DATA_DIR", &temp)
        .env(
            "PBRA_EVENTS_FILE",
            Path::new(env!("CARGO_MANIFEST_DIR")).join("events.yaml"),
        )
        .output()
        .unwrap();
    assert!(review_out.status.success());
    let review_stdout = String::from_utf8(review_out.stdout).unwrap();
    assert!(review_stdout.contains("D-TEST-DV2"));
    assert!(review_stdout.contains("N20-SEQ-02"));

    fs::remove_dir_all(temp).unwrap();
}

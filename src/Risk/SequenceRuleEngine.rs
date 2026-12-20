use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use serde::{Deserialize, Serialize};

/// Danh sach dong cac ma su kien N20 duoc phep thu (FR-01, FR-02, NFR-02).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct N20EventAllowlist {
    allowed: BTreeSet<String>,
}

impl N20EventAllowlist {
    pub fn load(path: &Path) -> Result<Self, String> {
        let content = fs::read_to_string(path).map_err(|err| {
            format!(
                "khong doc duoc tep cau hinh su kien {}: {err}",
                path.display()
            )
        })?;
        Self::parse_yaml(&content)
    }

    pub fn parse_yaml(content: &str) -> Result<Self, String> {
        let mut allowed = BTreeSet::new();
        let mut in_events = false;
        for (idx, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line == "events:" {
                in_events = true;
                continue;
            }
            if in_events {
                if let Some(item) = line.strip_prefix('-') {
                    let code = item.trim().trim_matches('"').trim_matches('\'');
                    if code.is_empty() {
                        return Err(format!("ma su kien rong tai dong {}", idx + 1));
                    }
                    allowed.insert(code.to_owned());
                } else if line.contains(':') {
                    in_events = false;
                } else {
                    return Err(format!(
                        "cu phap danh sach su kien khong hop le tai dong {}",
                        idx + 1
                    ));
                }
            }
        }
        if allowed.is_empty() {
            return Err("danh sach events trong events.yaml rong".into());
        }
        Ok(Self { allowed })
    }

    pub fn contains(&self, code: &str) -> bool {
        self.allowed.contains(code)
    }

    pub fn len(&self) -> usize {
        self.allowed.len()
    }

    pub fn is_empty(&self) -> bool {
        self.allowed.is_empty()
    }

    pub fn codes(&self) -> Vec<String> {
        self.allowed.iter().cloned().collect()
    }
}

/// Ban ghi su kien tho trong tep phat lai JSONL (IF-01).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct N20ReplayEvent {
    pub ts: String,
    pub session_id: String,
    pub event: String,
}

/// Ket qua thu va loc su kien theo tung phien da sap xep theo thoi gian (FR-01, FR-02).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilteredReplay {
    pub sessions: BTreeMap<String, Vec<N20ReplayEvent>>,
    pub total_events: usize,
    pub kept_events: usize,
    pub dropped_events: usize,
    pub dropped_by_code: BTreeMap<String, usize>,
}

impl FilteredReplay {
    pub fn load_jsonl(path: &Path, allowlist: &N20EventAllowlist) -> Result<Self, String> {
        let content = fs::read_to_string(path)
            .map_err(|err| format!("khong doc duoc tep phat lai {}: {err}", path.display()))?;
        Self::parse_jsonl(&content, allowlist)
    }

    pub fn parse_jsonl(content: &str, allowlist: &N20EventAllowlist) -> Result<Self, String> {
        let mut sessions: BTreeMap<String, Vec<(usize, N20ReplayEvent)>> = BTreeMap::new();
        let mut total_events = 0usize;
        let mut kept_events = 0usize;
        let mut dropped_events = 0usize;
        let mut dropped_by_code: BTreeMap<String, usize> = BTreeMap::new();

        for (line_idx, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let record: N20ReplayEvent = serde_json::from_str(line)
                .map_err(|err| format!("loi cu phap JSONL tai dong {}: {err}", line_idx + 1))?;
            if record.ts.trim().is_empty()
                || record.session_id.trim().is_empty()
                || record.event.trim().is_empty()
            {
                return Err(format!("thieu truong bat buoc tai dong {}", line_idx + 1));
            }
            total_events += 1;
            if !allowlist.contains(&record.event) {
                dropped_events += 1;
                *dropped_by_code.entry(record.event).or_insert(0) += 1;
                continue;
            }
            kept_events += 1;
            sessions
                .entry(record.session_id.clone())
                .or_default()
                .push((line_idx, record));
        }

        let mut sorted_sessions = BTreeMap::new();
        for (session_id, mut entries) in sessions {
            entries
                .sort_by(|(idx_a, a), (idx_b, b)| a.ts.cmp(&b.ts).then_with(|| idx_a.cmp(idx_b)));
            sorted_sessions.insert(
                session_id,
                entries.into_iter().map(|(_, ev)| ev).collect::<Vec<_>>(),
            );
        }

        Ok(Self {
            sessions: sorted_sessions,
            total_events,
            kept_events,
            dropped_events,
            dropped_by_code,
        })
    }
}

/// Tap mau binh thuong xac dinh (KHONG dung mo hinh hoc may):
/// chi luu tap ma su kien co so va tap cap chuyen tiep hop le quan sat tu cac phien mau (FR-03).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalSequenceBaseline {
    pub baseline_session_count: usize,
    pub normal_event_codes: BTreeSet<String>,
    pub normal_transitions: BTreeSet<(String, String)>,
}

impl NormalSequenceBaseline {
    pub fn from_filtered_replay(replay: &FilteredReplay) -> Result<Self, String> {
        if replay.sessions.is_empty() {
            return Err("khong co phien binh thuong nao de tao tap mau co so".into());
        }
        let mut normal_event_codes = BTreeSet::new();
        let mut normal_transitions = BTreeSet::new();

        for events in replay.sessions.values() {
            for ev in events {
                normal_event_codes.insert(ev.event.clone());
            }
            for pair in events.windows(2) {
                normal_transitions.insert((pair[0].event.clone(), pair[1].event.clone()));
            }
        }

        Ok(Self {
            baseline_session_count: replay.sessions.len(),
            normal_event_codes,
            normal_transitions,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SequenceVerdict {
    BinhThuong,
    BatThuong,
}

impl SequenceVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::BinhThuong => "binh_thuong",
            Self::BatThuong => "bat_thuong",
        }
    }
}

/// Ket qua phat hien chuoi cho mot phien (IF-02, DR-03).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDetectionResult {
    pub detection_id: String,
    pub session_id: String,
    pub verdict: SequenceVerdict,
    pub rule_id: Option<String>,
    pub started_at: String,
    pub event_codes: Vec<String>,
    pub reason: String,
}

/// Ban ghi nhat ky bang chung (IF-04, DR-04, FR-06, NFR-02).
/// Chi luu ma su kien da khai bao, thoi diem bat dau va ly do ngan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct N20EvidenceRecord {
    pub detection_id: String,
    pub session_id: String,
    pub verdict: String,
    pub rule_id: String,
    pub started_at: String,
    pub event_codes: Vec<String>,
    pub reason: String,
    pub reaction_action: String,
}

/// Trang thai phan ung va co cach ly theo phien lab (IF-03, FR-05, NFR-04).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabSessionState {
    pub session_id: String,
    pub isolated: bool,
    pub reaction_count: usize,
    pub alert_message: Option<String>,
}

/// Bo phat hien chuoi lech thuan luat va tap chuyen tiep co so (khong su dung mo hinh hoc may).
#[derive(Clone, Debug)]
pub struct SequenceRuleEngine {
    baseline: NormalSequenceBaseline,
}

impl SequenceRuleEngine {
    pub fn new(baseline: NormalSequenceBaseline) -> Self {
        Self { baseline }
    }

    pub fn baseline(&self) -> &NormalSequenceBaseline {
        &self.baseline
    }

    pub fn evaluate_session(
        &self,
        session_id: &str,
        events: &[N20ReplayEvent],
    ) -> SessionDetectionResult {
        let codes: Vec<String> = events.iter().map(|e| e.event.clone()).collect();
        let started_at = events.first().map(|e| e.ts.clone()).unwrap_or_default();
        let detection_id = format!("DET-{session_id}");

        if codes.is_empty() {
            return SessionDetectionResult {
                detection_id,
                session_id: session_id.to_owned(),
                verdict: SequenceVerdict::BinhThuong,
                rule_id: None,
                started_at,
                event_codes: codes,
                reason: String::new(),
            };
        }

        // Luat chuoi tuong minh (khong dung mo hinh hoc may)
        if contains_subsequence(
            &codes,
            &["SUDO", "FILE_OPEN_SENSITIVE", "NET_CONNECT_UNKNOWN"],
        ) {
            return SessionDetectionResult {
                detection_id,
                session_id: session_id.to_owned(),
                verdict: SequenceVerdict::BatThuong,
                rule_id: Some("N20-SEQ-01".into()),
                started_at,
                event_codes: codes,
                reason: "Khớp luật N20-SEQ-01: leo quyền -> đọc tệp nhạy cảm -> kết nối lạ".into(),
            };
        }

        if has_usb_then_sensitive_burst(&codes, 2) {
            return SessionDetectionResult {
                detection_id,
                session_id: session_id.to_owned(),
                verdict: SequenceVerdict::BatThuong,
                rule_id: Some("N20-SEQ-02".into()),
                started_at,
                event_codes: codes,
                reason: "Khớp luật N20-SEQ-02: gắn USB rồi đọc hàng loạt tệp nhạy cảm".into(),
            };
        }

        if contains_subsequence(&codes, &["NET_CONNECT_UNKNOWN", "PROC_EXEC_SHELL", "SUDO"]) {
            return SessionDetectionResult {
                detection_id,
                session_id: session_id.to_owned(),
                verdict: SequenceVerdict::BatThuong,
                rule_id: Some("N20-SEQ-03".into()),
                started_at,
                event_codes: codes,
                reason: "Khớp luật N20-SEQ-03: kết nối lạ rồi mở shell và sudo".into(),
            };
        }

        // Kiem tra tap su kien va cap chuyen tiep co so (tra cuu tap hop xac dinh)
        if let Some(unseen_code) = codes
            .iter()
            .find(|code| !self.baseline.normal_event_codes.contains(*code))
            .cloned()
        {
            return SessionDetectionResult {
                detection_id,
                session_id: session_id.to_owned(),
                verdict: SequenceVerdict::BatThuong,
                rule_id: Some("N20-BASE-EVENT".into()),
                started_at,
                event_codes: codes,
                reason: format!("Sự kiện ngoài tập cơ sở bình thường: {unseen_code}"),
            };
        }

        for pair in codes.windows(2) {
            let transition = (pair[0].clone(), pair[1].clone());
            if !self.baseline.normal_transitions.contains(&transition) {
                return SessionDetectionResult {
                    detection_id,
                    session_id: session_id.to_owned(),
                    verdict: SequenceVerdict::BatThuong,
                    rule_id: Some("N20-BASE-TRANSITION".into()),
                    started_at,
                    event_codes: codes,
                    reason: format!(
                        "Chuyển tiếp ngoài tập mẫu bình thường: {} -> {}",
                        transition.0, transition.1
                    ),
                };
            }
        }

        SessionDetectionResult {
            detection_id,
            session_id: session_id.to_owned(),
            verdict: SequenceVerdict::BinhThuong,
            rule_id: None,
            started_at,
            event_codes: codes,
            reason: String::new(),
        }
    }
}

fn contains_subsequence(haystack: &[String], needle: &[&str]) -> bool {
    let mut pos = 0usize;
    for item in haystack {
        if pos < needle.len() && item == needle[pos] {
            pos += 1;
            if pos == needle.len() {
                return true;
            }
        }
    }
    false
}

fn has_usb_then_sensitive_burst(codes: &[String], min_sensitive_reads: usize) -> bool {
    let Some(usb_idx) = codes.iter().position(|c| c == "USB_MOUNT") else {
        return false;
    };
    let count = codes[usb_idx + 1..]
        .iter()
        .filter(|c| c.as_str() == "FILE_OPEN_SENSITIVE")
        .count();
    count >= min_sensitive_reads
}

/// Bo phan ung cuc bo trong pham vi phien lab (khong goi mang ra ngoai - FR-05..FR-08, NFR-04).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LabSessionReactor {
    lab_allowlist: BTreeSet<String>,
    sessions: BTreeMap<String, LabSessionState>,
    evidence: BTreeMap<String, N20EvidenceRecord>,
}

impl LabSessionReactor {
    pub fn new_local_lab() -> Self {
        let mut lab_allowlist = BTreeSet::new();
        lab_allowlist.insert("localhost".into());
        lab_allowlist.insert("127.0.0.1".into());
        lab_allowlist.insert("lab-local".into());
        Self {
            lab_allowlist,
            sessions: BTreeMap::new(),
            evidence: BTreeMap::new(),
        }
    }

    pub fn validate_reaction_target(&self, target: &str) -> Result<(), String> {
        let normalized = target.trim().to_ascii_lowercase();
        if self.lab_allowlist.contains(&normalized) {
            Ok(())
        } else {
            Err(format!(
                "tu choi phan ung toi dich ngoai danh sach lab: {target}"
            ))
        }
    }

    /// Ap dung phan ung cho ket qua phat hien cua mot phien.
    /// Chong lap: moi phien bat thuong chi tao dung 1 phan ung va 1 ban ghi bang chung (FR-05, FR-06).
    pub fn apply_detection(
        &mut self,
        detection: &SessionDetectionResult,
        allowlist: &N20EventAllowlist,
        target: &str,
    ) -> Result<LabSessionState, String> {
        self.validate_reaction_target(target)?;

        // Dam bao moi ma su kien trong bang chung thuoc danh sach dong (NFR-02).
        for code in &detection.event_codes {
            if !allowlist.contains(code) {
                return Err(format!(
                    "ma su kien ngoai cau hinh trong ket qua phat hien: {code}"
                ));
            }
        }

        let entry = self
            .sessions
            .entry(detection.session_id.clone())
            .or_insert_with(|| LabSessionState {
                session_id: detection.session_id.clone(),
                isolated: false,
                reaction_count: 0,
                alert_message: None,
            });

        if detection.verdict == SequenceVerdict::BatThuong && entry.reaction_count == 0 {
            entry.isolated = true;
            entry.reaction_count = 1;
            entry.alert_message = Some(format!(
                "[CANH BAO LAB] Phien {} bi gan co cach ly: {}",
                detection.session_id, detection.reason
            ));

            self.evidence.insert(
                detection.session_id.clone(),
                N20EvidenceRecord {
                    detection_id: detection.detection_id.clone(),
                    session_id: detection.session_id.clone(),
                    verdict: detection.verdict.as_str().into(),
                    rule_id: detection
                        .rule_id
                        .clone()
                        .unwrap_or_else(|| "N20-UNKNOWN".into()),
                    started_at: detection.started_at.clone(),
                    event_codes: detection.event_codes.clone(),
                    reason: detection.reason.clone(),
                    reaction_action: "lab_session_isolate_alert".into(),
                },
            );
        }

        Ok(entry.clone())
    }

    pub fn session_state(&self, session_id: &str) -> Option<&LabSessionState> {
        self.sessions.get(session_id)
    }

    pub fn is_isolated(&self, session_id: &str) -> bool {
        self.sessions
            .get(session_id)
            .map(|state| state.isolated)
            .unwrap_or(false)
    }

    /// Xoa phien lab -> co cach ly bien mat ngay lap tuc (NFR-04).
    /// Nhat ky bang chung van giu de nguoi xem mo lai sau khi phien ket thuc (FR-07).
    pub fn delete_session(&mut self, session_id: &str) -> bool {
        self.sessions.remove(session_id).is_some()
    }

    pub fn evidence_records(&self) -> Vec<&N20EvidenceRecord> {
        self.evidence.values().collect()
    }

    pub fn review_evidence(&self, session_id: &str) -> Option<&N20EvidenceRecord> {
        self.evidence.get(session_id)
    }

    pub fn save_evidence_journal(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|err| format!("khong tao duoc thu muc {}: {err}", parent.display()))?;
        }
        let records: Vec<&N20EvidenceRecord> = self.evidence.values().collect();
        let json = serde_json::to_string_pretty(&records)
            .map_err(|err| format!("khong tuan tu hoa bang chung: {err}"))?;
        fs::write(path, json)
            .map_err(|err| format!("khong ghi duoc tep bang chung {}: {err}", path.display()))
    }

    pub fn load_evidence_journal_readonly(path: &Path) -> Result<Vec<N20EvidenceRecord>, String> {
        let content = fs::read_to_string(path)
            .map_err(|err| format!("khong doc duoc tep bang chung {}: {err}", path.display()))?;
        serde_json::from_str(&content)
            .map_err(|err| format!("loi cu phap tep bang chung {}: {err}", path.display()))
    }
}

/// Bao cao tong hop mot lan phat lai N20 phuc vu CLI va kiem thu.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct N20ReplaySummary {
    pub events_allowlist_count: usize,
    pub baseline_sessions: usize,
    pub baseline_dropped_events: usize,
    pub replay_total_events: usize,
    pub replay_kept_events: usize,
    pub replay_dropped_events: usize,
    pub detections: Vec<SessionDetectionResult>,
    pub reactions: Vec<LabSessionState>,
    pub evidence: Vec<N20EvidenceRecord>,
}

pub fn run_n20_replay(
    events_yaml_path: &Path,
    baseline_jsonl_path: &Path,
    replay_jsonl_path: &Path,
    evidence_out_path: Option<&Path>,
) -> Result<N20ReplaySummary, String> {
    let allowlist = N20EventAllowlist::load(events_yaml_path)?;
    let baseline_replay = FilteredReplay::load_jsonl(baseline_jsonl_path, &allowlist)?;
    let baseline = NormalSequenceBaseline::from_filtered_replay(&baseline_replay)?;
    let engine = SequenceRuleEngine::new(baseline);

    let test_replay = FilteredReplay::load_jsonl(replay_jsonl_path, &allowlist)?;
    let mut reactor = LabSessionReactor::new_local_lab();
    let mut detections = Vec::new();
    let mut reactions = Vec::new();

    for (session_id, events) in &test_replay.sessions {
        let detection = engine.evaluate_session(session_id, events);
        let state = reactor.apply_detection(&detection, &allowlist, "lab-local")?;
        detections.push(detection);
        reactions.push(state);
    }

    if let Some(out_path) = evidence_out_path {
        reactor.save_evidence_journal(out_path)?;
    }

    Ok(N20ReplaySummary {
        events_allowlist_count: allowlist.len(),
        baseline_sessions: engine.baseline().baseline_session_count,
        baseline_dropped_events: baseline_replay.dropped_events,
        replay_total_events: test_replay.total_events,
        replay_kept_events: test_replay.kept_events,
        replay_dropped_events: test_replay.dropped_events,
        detections,
        reactions,
        evidence: reactor.evidence_records().into_iter().cloned().collect(),
    })
}

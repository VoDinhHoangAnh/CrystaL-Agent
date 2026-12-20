use crate::Model::{
    CollectorHealth, EventDetail, Normalized, PersistInput, ProcessTrace, RawEnvelope,
    SuspiciousMark, TrackedEntity,
};
use chrono::{DateTime, Utc};

pub trait RepositoryReader {
    fn trace_process(&self, selector: &str) -> Result<ProcessTrace, String>;
    fn trace_process_with_options(
        &self,
        selector: &str,
        with_raw: bool,
    ) -> Result<ProcessTrace, String> {
        let _ = with_raw;
        self.trace_process(selector)
    }
    fn get_event(
        &self,
        event_id: &str,
        with_raw: bool,
        context_secs: i64,
    ) -> Result<Option<EventDetail>, String> {
        let _ = (event_id, with_raw, context_secs);
        Ok(None)
    }
    fn stats(&self) -> StoreStats;
}

pub trait Repository: RepositoryReader {
    fn append_raw(&mut self, raw: RawEnvelope) -> Result<(), String>;
    fn persist(&mut self, input: PersistInput) -> Result<(), String>;
    fn close_case(&mut self, id: &str, reason: &str) -> Result<(), String>;
}

/// Nơi lưu bản ghi log đã chuẩn hóa theo từng nhóm, tách khỏi kho trạng thái chung.
pub trait LogArchive {
    fn append(&mut self, input: &PersistInput) -> Result<(), String>;
    fn append_suspicious(&mut self, _mark: &SuspiciousMark) -> Result<(), String> {
        Ok(())
    }
}

#[derive(Default)]
pub struct StoreStats {
    pub raw_count: usize,
    pub analyzed_count: usize,
    pub pending_count: usize,
    pub tracked_count: usize,
    pub last_event: Option<DateTime<Utc>>,
    pub bytes: u64,
    pub collectors: Vec<CollectorHealth>,
    pub tracked: Vec<TrackedEntity>,
}

pub fn event_seen(event: &Normalized, rows: &[PersistInput]) -> bool {
    rows.iter().any(|row| {
        row.normalized.agent_id == event.agent_id
            && row.normalized.source == event.source
            && row.normalized.source_event_key == event.source_event_key
    })
}

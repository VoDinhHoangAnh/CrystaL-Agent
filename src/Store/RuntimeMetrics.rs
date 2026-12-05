//! Test-only logical-write accounting; no OS/process-I/O extrapolation.
use std::{cell::RefCell, time::Instant};

#[derive(Clone, Debug, Default)]
pub(crate) struct Metrics {
    pub state_bytes: u64,
    pub state_writes: u64,
    pub state_serialization_ns: u128,
    pub state_persistence_ns: u128,
    pub health_ns: u128,
    pub health_calls: u64,
    pub health_state_bytes: u64,
    pub index_bytes: u64,
    pub index_ns: u128,
    pub archive_bytes: u64,
    pub journal_bytes: u64,
    pub metadata_bytes: u64,
    pub flush_ms: Vec<f64>,
    pub batch_ack_ms: Vec<f64>,
    pub max_batch_count: usize,
    pub max_batch_bytes: usize,
}
thread_local! { static METRICS: RefCell<Metrics> = RefCell::default(); }
pub(crate) fn update(f: impl FnOnce(&mut Metrics)) {
    METRICS.with(|m| f(&mut m.borrow_mut()));
}
pub(crate) fn take() -> Metrics {
    METRICS.with(|m| std::mem::take(&mut *m.borrow_mut()))
}

pub(crate) struct HealthTimer(Instant, u64);
impl HealthTimer {
    pub fn new() -> Self {
        let bytes = METRICS.with(|m| m.borrow().state_bytes);
        Self(Instant::now(), bytes)
    }
}
impl Drop for HealthTimer {
    fn drop(&mut self) {
        update(|m| {
            m.health_calls += 1;
            m.health_ns += self.0.elapsed().as_nanos();
            m.health_state_bytes += m.state_bytes - self.1;
        });
    }
}

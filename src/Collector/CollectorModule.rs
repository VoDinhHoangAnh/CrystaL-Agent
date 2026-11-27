#[cfg(windows)]
#[path = "WindowsEventCollector.rs"]
mod WindowsEventCollector;
#[cfg(windows)]
pub use WindowsEventCollector::{
    ChannelBatch, CollectionFailure, collect_event_logs, collect_snapshots,
};

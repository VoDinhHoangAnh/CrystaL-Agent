#[cfg(windows)]
#[path = "WindowsEventCollector.rs"]
mod WindowsEventCollector;
#[cfg(windows)]
#[path = "SnapshotState.rs"]
pub mod snapshot;
#[cfg(windows)]
#[path = "SourceProtocol.rs"]
pub mod source;
#[cfg(windows)]
pub use WindowsEventCollector::{
    ChannelBatch, CollectionFailure, collect_event_logs, collect_snapshots,
};

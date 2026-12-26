#[path = "AgentConfiguration.rs"]
mod AgentConfiguration;
#[cfg(windows)]
pub(crate) use AgentConfiguration::inventory_data_dir;
pub use AgentConfiguration::{Config, EventGroup};

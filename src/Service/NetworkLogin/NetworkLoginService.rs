use crate::Config::{Config, EventGroup};

const CATEGORY: &str = "network_login";

pub fn event_groups(config: &Config) -> Vec<EventGroup> {
    config
        .event_groups
        .iter()
        .filter(|group| group.category == CATEGORY)
        .cloned()
        .collect()
}

#[path = "Authentication.rs"]
mod Authentication;
pub(crate) use Authentication::map_auth;

#[path = "RdpAnalysis.rs"]
mod RdpAnalysis;
pub use RdpAnalysis::analyze_sessions;
pub(crate) use RdpAnalysis::map_rdp;

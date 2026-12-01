use crate::{Config::Config, Dto::EventSourceStatus, Service};

pub fn validate_sources(config: &Config) -> Vec<EventSourceStatus> {
    super::EventSource::validate(&Service::NetworkLogin::event_groups(config))
}

pub fn analyze_sessions(store: &crate::Store::JsonSnapshot) -> crate::Model::RdpAnalysis {
    store.rdp_sessions()
}

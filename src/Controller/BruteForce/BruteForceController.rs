use crate::{Config::Config, Dto::EventSourceStatus, Service};
pub fn findings(
    snapshot: &crate::Store::JsonSnapshot,
    config: &Service::BruteForce::DetectionConfig,
) -> Result<Service::BruteForce::DetectionAnalysis, String> {
    snapshot.authentication_findings(config)
}

pub fn validate_sources(config: &Config) -> Vec<EventSourceStatus> {
    super::EventSource::validate(&Service::BruteForce::event_groups(config))
}

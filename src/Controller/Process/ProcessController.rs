use crate::{
    Config::Config,
    Dto::{EventSourceStatus, ProcessTrace},
    Model::EventDetail,
    Repository::RepositoryReader,
    Service,
};

pub fn validate_sources(config: &Config) -> Vec<EventSourceStatus> {
    super::EventSource::validate(&Service::Process::event_groups(config))
}

pub fn trace(repository: &impl RepositoryReader, selector: &str) -> Result<ProcessTrace, String> {
    Service::Process::trace_process(repository, selector)
}

pub fn trace_with_options(
    repository: &impl RepositoryReader,
    selector: &str,
    with_raw: bool,
) -> Result<ProcessTrace, String> {
    Service::Process::trace_process_with_options(repository, selector, with_raw)
}

pub fn get_event(
    repository: &impl RepositoryReader,
    event_id: &str,
    with_raw: bool,
    context_secs: i64,
) -> Result<Option<EventDetail>, String> {
    Service::Process::get_event(repository, event_id, with_raw, context_secs)
}

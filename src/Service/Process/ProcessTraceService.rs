use crate::{
    Config::{Config, EventGroup},
    Dto::ProcessTrace,
    Model::EventDetail,
    Repository::RepositoryReader,
};

const CATEGORY: &str = "process";

pub fn event_groups(config: &Config) -> Vec<EventGroup> {
    config
        .event_groups
        .iter()
        .filter(|group| group.category == CATEGORY)
        .cloned()
        .collect()
}

pub fn trace_process(
    repository: &impl RepositoryReader,
    selector: &str,
) -> Result<ProcessTrace, String> {
    repository.trace_process(selector)
}

pub fn trace_process_with_options(
    repository: &impl RepositoryReader,
    selector: &str,
    with_raw: bool,
) -> Result<ProcessTrace, String> {
    repository.trace_process_with_options(selector, with_raw)
}

pub fn get_event(
    repository: &impl RepositoryReader,
    event_id: &str,
    with_raw: bool,
    context_secs: i64,
) -> Result<Option<EventDetail>, String> {
    repository.get_event(event_id, with_raw, context_secs)
}

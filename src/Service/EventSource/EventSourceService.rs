use crate::{Config::EventGroup, Dto::EventSourceStatus};
pub fn validate_groups(groups: &[EventGroup]) -> Vec<EventSourceStatus> {
    groups.iter().map(validate_group).collect()
}
fn validate_group(group: &EventGroup) -> EventSourceStatus {
    #[cfg(windows)]
    {
        use crate::Collector::source::*;
        let generation = if valid_group(group) {
            source_generation(&group.channel)
        } else {
            Err(SourceError::InvalidIdentity)
        };
        probe(group, generation, |filter| {
            query(
                &group.channel,
                filter,
                true,
                1,
                &std::sync::atomic::AtomicBool::new(false),
            )
        })
    }
    #[cfg(not(windows))]
    {
        EventSourceStatus {
            group: group.name.clone(),
            category: group.category.clone(),
            channel: group.channel.clone(),
            state: "unsupported_platform".into(),
            ..Default::default()
        }
    }
}
#[cfg(windows)]
fn probe(
    group: &EventGroup,
    generation: Result<String, crate::Collector::source::SourceError>,
    mut fetch: impl FnMut(&str) -> Result<Vec<String>, crate::Collector::source::SourceError>,
) -> EventSourceStatus {
    use crate::Collector::source::*;
    let mut status = EventSourceStatus {
        group: group.name.clone(),
        category: group.category.clone(),
        channel: group.channel.clone(),
        ..Default::default()
    };
    let result = (|| -> Result<(), SourceError> {
        let generation = generation?;
        status.channel_present = true;
        let events = fetch(&query_filter(&group.channel, &group.event_ids, 0)?)?;
        status.accessible = true;
        if let Some(xml) = events.into_iter().next() {
            envelope(
                xml,
                &group.channel,
                &group.event_ids,
                &generation,
                "validation",
            )?;
            status.state = "matching_events".into();
            status.sample_found = true;
        } else if fetch("*")?.is_empty() {
            status.state = "accessible_empty".into();
        } else {
            status.state = "configured_ids_not_observed".into();
        }
        Ok(())
    })();
    if let Err(error) = result {
        status.state = error.code().into();
        status.access_denied = error == SourceError::AccessDenied;
        status.channel_present |= error == SourceError::Disabled;
    }
    status
}
#[cfg(all(test, windows))]
mod r3_tests {
    use super::*;
    use crate::Collector::source::SourceError;
    fn group() -> EventGroup {
        EventGroup {
            name: "test".into(),
            category: "process".into(),
            channel: "Security".into(),
            event_ids: vec![4688],
        }
    }
    #[test]
    fn empty_success_is_not_a_sample() {
        let s = probe(&group(), Ok("gen".into()), |_| Ok(vec![]));
        assert_eq!(s.state, "accessible_empty");
        assert!(!s.sample_found);
        assert!(s.accessible);
        let s = probe(&group(), Ok("gen".into()), |filter| {
            Ok(if filter == "*" {
                vec!["event".into()]
            } else {
                vec![]
            })
        });
        assert_eq!(s.state, "configured_ids_not_observed");
        assert!(!s.sample_found);
    }
    #[test]
    fn source_failures_and_query_failures_are_distinct() {
        for error in [
            SourceError::Missing,
            SourceError::Disabled,
            SourceError::AccessDenied,
            SourceError::InvalidIdentity,
        ] {
            let s = probe(&group(), Err(error), |_| {
                panic!("unavailable source queried")
            });
            assert_eq!(s.state, error.code());
            assert!(!s.sample_found);
        }
        let s = probe(&group(), Ok("gen".into()), |_| Err(SourceError::Query));
        assert!(s.channel_present);
        assert_eq!(s.state, "query_failed");
        assert!(!s.sample_found);
    }
    #[test]
    fn matching_sample_requires_valid_metadata() {
        let xml = r#"<Event><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4688</EventID><EventRecordID>1</EventRecordID><TimeCreated SystemTime="2026-11-29T00:00:00Z"/><Channel>Security</Channel><Computer>test</Computer></System></Event>"#;
        assert!(probe(&group(), Ok("gen".into()), |_| Ok(vec![xml.into()])).sample_found);
        assert!(!probe(&group(), Ok("gen".into()), |_| Ok(vec!["<Event/>".into()])).sample_found);
    }
}

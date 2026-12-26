use crystal_agent::{Agent, Config, Controller, Risk, Service, Store};
use std::{env, error::Error, path::PathBuf, process};

fn main() {
    if let Err(error) = entry() {
        eprintln!(
            "error: {}",
            crystal_agent::Privacy::redact(&error.to_string()).0
        );
        process::exit(1);
    }
}

fn entry() -> Result<(), Box<dyn Error>> {
    let mut args = env::args().skip(1);
    let Some(command) = args.next() else {
        Config::Config::load()?;
        usage();
        return Ok(());
    };
    if command == "inventory" {
        const USAGE: &str =
            "usage: crystal-agent inventory scan --output-dir <existing protected local directory>";
        let (verb, flag, output, extra) = (args.next(), args.next(), args.next(), args.next());
        #[cfg(windows)]
        if verb.as_deref() == Some("qfe-worker") && flag.is_none() {
            return Ok(crystal_agent::Inventory::qfe_worker()?);
        }
        if verb.as_deref() == Some("--help") && flag.is_none() {
            println!("{USAGE}");
            return Ok(());
        }
        let output = output
            .filter(|_| {
                verb.as_deref() == Some("scan")
                    && flag.as_deref() == Some("--output-dir")
                    && extra.is_none()
            })
            .ok_or(USAGE)?;
        #[cfg(windows)]
        return crystal_agent::Inventory::scan(&PathBuf::from(output));
        #[cfg(not(windows))]
        {
            let _ = output;
            return Err("inventory collection requires Windows".into());
        }
    }
    let cfg = Config::Config::load()?;
    #[cfg(windows)]
    if command == "service" {
        return Service::run_service(cfg);
    }
    match command.as_str() {
        "run" => Agent::run(cfg),
        "status" => Agent::status(&cfg),
        "auth-findings" => {
            let snapshot =
                Store::JsonSnapshot::open_with_policy(&cfg.json_path, cfg.privacy_policy())?;
            let result = Controller::BruteForce::findings(
                &snapshot,
                &Service::BruteForce::DetectionConfig::from_env()?,
            )?;
            println!("{}", serde_json::to_string_pretty(&result)?);
            Ok(())
        }
        "validate-sources" => {
            let statuses = Controller::BruteForce::validate_sources(&cfg)
                .into_iter()
                .chain(Controller::NetworkLogin::validate_sources(&cfg))
                .chain(Controller::Process::validate_sources(&cfg));
            for status in statuses {
                println!(
                    "group={} category={} channel={} present={} sample={} access_denied={} accessible={} state={} presence_known={} enabled={:?}",
                    status.group,
                    status.category,
                    status.channel,
                    status.channel_present,
                    status.sample_found,
                    status.access_denied,
                    status.accessible,
                    status.state,
                    status.presence_known,
                    status.enabled
                );
            }
            Ok(())
        }
        "process" if args.next().as_deref() == Some("trace") => {
            let selector = args
                .next()
                .ok_or("usage: crystal-agent process trace <PID|GUID|INSTANCE_ID> [--raw]")?;
            let with_raw = args.any(|flag| flag == "--raw");
            let repo = Store::JsonSnapshot::open_with_policy(&cfg.json_path, cfg.privacy_policy())?;
            let trace = Controller::Process::trace_with_options(&repo, &selector, with_raw)?;
            println!("{}", serde_json::to_string_pretty(&trace)?);
            Ok(())
        }
        "event" if args.next().as_deref() == Some("show") => {
            let event_id = args.next().ok_or(
                "usage: crystal-agent event show <event_id> [--raw] [--context <seconds>]",
            )?;
            let mut with_raw = false;
            let mut context_secs = 0i64;
            while let Some(flag) = args.next() {
                match flag.as_str() {
                    "--raw" => with_raw = true,
                    "--context" => {
                        let raw_val = args.next().ok_or("--context requires seconds")?;
                        context_secs = raw_val
                            .parse::<i64>()
                            .map_err(|_| "invalid --context seconds")?
                            .max(0);
                    }
                    other => return Err(format!("unknown option '{other}'").into()),
                }
            }
            let control_dir = cfg.data_dir.join("archive-control");
            let archived =
                Store::lookup_archived_record(&control_dir, &event_id, cfg.privacy_policy())?;
            let mut detail = if cfg.json_path.is_file() {
                let repo =
                    Store::JsonSnapshot::open_with_policy(&cfg.json_path, cfg.privacy_policy())?;
                Controller::Process::get_event(&repo, &event_id, with_raw, context_secs)?
            } else {
                None
            };
            if let Some((_, record)) = archived {
                match detail.as_mut() {
                    Some(d) => d.archive_record = Some(record),
                    None => {
                        detail = Some(crystal_agent::Model::EventDetail {
                            event_id: event_id.clone(),
                            archive_record: Some(record),
                            raw_status: "ARCHIVE_ONLY".into(),
                            ..Default::default()
                        });
                    }
                }
            }
            let Some(detail) = detail else {
                return Err(
                    format!("event '{event_id}' not found in local store or archive").into(),
                );
            };
            println!("{}", serde_json::to_string_pretty(&detail)?);
            Ok(())
        }
        "suspicious" => {
            let mut min_score = 4.0f64;
            let mut limit = 20usize;
            while let Some(flag) = args.next() {
                match flag.as_str() {
                    "--min-score" => {
                        let v = args.next().ok_or("--min-score requires a value")?;
                        min_score = v.parse::<f64>().map_err(|_| "invalid --min-score")?;
                    }
                    "--limit" => {
                        let v = args.next().ok_or("--limit requires a value")?;
                        limit = v.parse::<usize>().map_err(|_| "invalid --limit")?;
                    }
                    other => return Err(format!("unknown option '{other}'").into()),
                }
            }
            let mut dirs = vec![cfg.log_dir.clone()];
            dirs.extend(cfg.fallback_log_dirs.iter().cloned());
            let marks =
                Store::read_suspicious_marks(&dirs, cfg.privacy_policy(), min_score, limit)?;
            println!("{}", serde_json::to_string_pretty(&marks)?);
            Ok(())
        }
        "replay" => {
            let target = PathBuf::from(
                args.next()
                    .ok_or("usage: crystal-agent replay <file.xml|file.jsonl|dir>")?,
            );
            let summary = Risk::replay_behavior_path(&target, &cfg)?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }
        "replay-n20" => {
            let events_path = PathBuf::from(
                args.next()
                    .unwrap_or_else(|| "sample_data_N20/events.yaml".into()),
            );
            let baseline_path =
                PathBuf::from(args.next().unwrap_or_else(|| {
                    "sample_data_N20/phat_lai/binh_thuong_huan_luyen.jsonl".into()
                }));
            let replay_path = PathBuf::from(
                args.next()
                    .unwrap_or_else(|| "sample_data_N20/phat_lai/kiem_thu_tron.jsonl".into()),
            );
            let evidence_out = args.next().map(PathBuf::from);
            let summary = Risk::run_n20_replay(
                &events_path,
                &baseline_path,
                &replay_path,
                evidence_out.as_deref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }
        "review-n20" => {
            let evidence_path = PathBuf::from(
                args.next()
                    .ok_or("usage: crystal-agent review-n20 <evidence.json> [session_id]")?,
            );
            let session_filter = args.next();
            let records = Risk::LabSessionReactor::load_evidence_journal_readonly(&evidence_path)?;
            if let Some(target_session) = session_filter {
                let matched: Vec<_> = records
                    .into_iter()
                    .filter(|r| r.session_id == target_session)
                    .collect();
                if matched.is_empty() {
                    return Err(
                        format!("khong tim thay bang chung cho phien {target_session}").into(),
                    );
                }
                println!("{}", serde_json::to_string_pretty(&matched)?);
            } else {
                println!("{}", serde_json::to_string_pretty(&records)?);
            }
            Ok(())
        }
        "install" => Service::install(),
        "uninstall" => Service::uninstall(),
        "start" => Service::start(),
        "stop" => Service::stop(),
        "help" | "--help" | "-h" => {
            usage();
            Ok(())
        }
        _ => Err("unknown command; use --help".into()),
    }
}

fn usage() {
    println!(
        "crystal-agent Rust commands:\n  run\n  status\n  auth-findings\n  validate-sources\n  process trace <PID|GUID|INSTANCE_ID> [--raw]\n  event show <event_id> [--raw] [--context <seconds>]\n  suspicious [--min-score <0..10>] [--limit <N>]\n  replay <file.xml|file.jsonl|dir>\n  replay-n20 [events.yaml] [baseline.jsonl] [replay.jsonl] [evidence_out.json]\n  review-n20 <evidence.json> [session_id]\n  inventory scan --output-dir <directory>\n  install | uninstall | start | stop"
    );
}

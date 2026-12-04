use crystal_agent::{Agent, Config, Controller, Service, Store};
use std::{env, error::Error, process};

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
    let cfg = Config::Config::load()?;
    let mut args = env::args().skip(1);
    let Some(command) = args.next() else {
        usage();
        return Ok(());
    };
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
                .ok_or("usage: crystal-agent process trace <PID|GUID>")?;
            let repo = Store::JsonSnapshot::open_with_policy(&cfg.json_path, cfg.privacy_policy())?;
            let trace = Controller::Process::trace(&repo, &selector)?;
            println!("{}", serde_json::to_string_pretty(&trace)?);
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
        "crystal-agent Rust commands:\n  run\n  status\n  auth-findings\n  validate-sources\n  process trace <PID|GUID>\n  install | uninstall | start | stop"
    );
}

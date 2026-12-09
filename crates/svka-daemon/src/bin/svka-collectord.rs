use std::process::ExitCode;

const USAGE: &str = "usage: svka-collectord service | console [--seconds N] [--peer-sid SID ...] | install [--full-visibility] [--demand] | uninstall";

#[cfg(windows)]
mod windows_main {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use svka_daemon::collector::{CollectorConfig, capture_helper, run};
    use svka_daemon::{
        Arguments, COLLECTOR_ACCOUNT, DAEMON_ACCOUNT, InstallSpec, add_to_performance_log_users,
        install, remove_from_performance_log_users, run_as_service, uninstall,
    };
    use svka_ipc::{COLLECTOR_SERVICE, DAEMON_SERVICE, PeerCheck, account_sid};

    fn service_body(stop: &Arc<AtomicBool>) -> Result<(), String> {
        let daemon_sid = account_sid(DAEMON_ACCOUNT).map_err(|error| {
            format!("{DAEMON_ACCOUNT} is not installed, so no client may connect: {error}")
        })?;
        let config = CollectorConfig {
            peers: PeerCheck::Service(DAEMON_SERVICE.to_owned()),
            client_sids: vec![daemon_sid],
            duration: None,
            capture: capture_helper(),
        };
        run(&config, stop)
    }

    pub fn main(arguments: &Arguments) -> Result<(), String> {
        match arguments.command.as_str() {
            "service" => {
                run_as_service(COLLECTOR_SERVICE, service_body).map_err(|error| error.to_string())
            }
            "console" => {
                if arguments.sids.is_empty() {
                    return Err("console needs at least one --peer-sid for the daemon".to_owned());
                }
                let config = CollectorConfig {
                    peers: PeerCheck::Sids(arguments.sids.clone()),
                    client_sids: arguments.sids.clone(),
                    duration: arguments.seconds.map(Duration::from_secs),
                    capture: capture_helper(),
                };
                run(&config, &Arc::new(AtomicBool::new(false)))
            }
            "install" => {
                let binary = std::env::current_exe()
                    .map_err(|error| error.to_string())?
                    .to_string_lossy()
                    .into_owned();
                let account = (!arguments.full_visibility).then_some(COLLECTOR_ACCOUNT);
                let privileges: &[&str] = if arguments.full_visibility {
                    &[]
                } else {
                    &["SeChangeNotifyPrivilege"]
                };
                install(&InstallSpec {
                    name: COLLECTOR_SERVICE,
                    display_name: "svka collector",
                    description: "Collects network state, connection, DNS, and process events for svkad. Holds collection rights only, relays captured packets from svka-capture.exe when Npcap is installed, and parses no packet contents.",
                    binary: &binary,
                    account,
                    restricted_sid: false,
                    privileges,
                    automatic: !arguments.demand,
                    arguments: &[],
                })
                .map_err(|error| error.to_string())?;
                if account.is_some() {
                    let sid = account_sid(COLLECTOR_ACCOUNT).map_err(|error| error.to_string())?;
                    add_to_performance_log_users(&sid).map_err(|error| error.to_string())?;
                }
                Ok(())
            }
            "uninstall" => {
                if let Ok(sid) = account_sid(COLLECTOR_ACCOUNT) {
                    remove_from_performance_log_users(&sid).map_err(|error| error.to_string())?;
                }
                uninstall(COLLECTOR_SERVICE).map_err(|error| error.to_string())
            }
            other => Err(format!("unknown command {other}")),
        }
    }
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let parsed = match svka_daemon::parse(&arguments) {
        Ok(parsed) => parsed,
        Err(reason) => {
            eprintln!("{reason}\n{USAGE}");
            return ExitCode::from(64);
        }
    };
    #[cfg(windows)]
    {
        match windows_main::main(&parsed) {
            Ok(()) => ExitCode::SUCCESS,
            Err(reason) => {
                eprintln!("{reason}");
                ExitCode::from(70)
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = parsed;
        eprintln!("svka-collectord runs on Windows; the Linux collector arrives at M11");
        ExitCode::from(69)
    }
}

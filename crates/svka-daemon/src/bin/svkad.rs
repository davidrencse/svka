use std::process::ExitCode;

const USAGE: &str = "usage: svkad service | console [--seconds N] [--peer-sid SID ... | --any-peer] | install [--demand] | uninstall";

#[cfg(windows)]
mod windows_main {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use svka_daemon::daemon::{DaemonConfig, run};
    use svka_daemon::{Arguments, DAEMON_ACCOUNT, InstallSpec, install, run_as_service, uninstall};
    use svka_ipc::{COLLECTOR_SERVICE, DAEMON_SERVICE, PeerCheck};

    fn service_body(stop: &Arc<AtomicBool>) -> Result<(), String> {
        let config = DaemonConfig {
            collector: PeerCheck::Service(COLLECTOR_SERVICE.to_owned()),
            duration: None,
        };
        run(&config, stop)
    }

    pub fn main(arguments: &Arguments) -> Result<(), String> {
        match arguments.command.as_str() {
            "service" => {
                run_as_service(DAEMON_SERVICE, service_body).map_err(|error| error.to_string())
            }
            "console" => {
                let collector = if arguments.any_peer {
                    PeerCheck::Any
                } else if arguments.sids.is_empty() {
                    PeerCheck::Service(COLLECTOR_SERVICE.to_owned())
                } else {
                    PeerCheck::Sids(arguments.sids.clone())
                };
                let config = DaemonConfig {
                    collector,
                    duration: arguments.seconds.map(Duration::from_secs),
                };
                run(&config, &Arc::new(AtomicBool::new(false)))
            }
            "install" => {
                let binary = std::env::current_exe()
                    .map_err(|error| error.to_string())?
                    .to_string_lossy()
                    .into_owned();
                install(&InstallSpec {
                    name: DAEMON_SERVICE,
                    display_name: "svka daemon",
                    description: "Builds network state, flows, and health from svka-collectord and answers the svka command line. Runs with no privileges and a write-restricted token.",
                    binary: &binary,
                    account: Some(DAEMON_ACCOUNT),
                    restricted_sid: true,
                    privileges: &["SeChangeNotifyPrivilege"],
                    automatic: !arguments.demand,
                })
                .map_err(|error| error.to_string())
            }
            "uninstall" => uninstall(DAEMON_SERVICE).map_err(|error| error.to_string()),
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
        eprintln!("svkad runs on Windows; the Linux daemon arrives at M11");
        ExitCode::from(69)
    }
}

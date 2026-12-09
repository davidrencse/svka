use std::process::ExitCode;

const USAGE: &str = "usage: svkad service [--journal DIR] [--retention-days N] [--capture DIR [--capture-max-gib N] [--capture-max-hours N]] | console [--seconds N] [--peer-sid SID ... | --any-peer] [--journal DIR] [--retention-days N] [--capture DIR [--capture-max-gib N] [--capture-max-hours N]] | install [--demand] [--journal DIR] [--retention-days N] [--capture DIR [--capture-max-gib N] [--capture-max-hours N]] | uninstall";

#[cfg(windows)]
mod windows_main {
    use std::path::PathBuf;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, OnceLock};
    use std::time::Duration;

    use svka_capture::Caps;
    use svka_daemon::daemon::{DaemonConfig, parser_helper, run};
    use svka_daemon::worker::WORKER_CONTAINER;
    use svka_daemon::{
        Arguments, DAEMON_ACCOUNT, InstallSpec, appcontainer_sid, capture_config,
        delete_appcontainer, install, journal_sddl, run_as_service, secure_directory, uninstall,
    };
    use svka_ipc::{COLLECTOR_SERVICE, DAEMON_SERVICE, PeerCheck};

    static SERVICE_JOURNAL: OnceLock<Option<(PathBuf, Option<u32>)>> = OnceLock::new();
    static SERVICE_CAPTURE: OnceLock<Option<(PathBuf, Caps)>> = OnceLock::new();

    fn journal(arguments: &Arguments) -> Option<(PathBuf, Option<u32>)> {
        arguments
            .journal
            .as_ref()
            .map(|directory| (PathBuf::from(directory), arguments.retention_days))
    }

    fn service_body(stop: &Arc<AtomicBool>) -> Result<(), String> {
        let config = DaemonConfig {
            collector: PeerCheck::Service(COLLECTOR_SERVICE.to_owned()),
            duration: None,
            journal: SERVICE_JOURNAL.get().cloned().flatten(),
            parser: parser_helper(),
            capture: SERVICE_CAPTURE.get().cloned().flatten(),
        };
        run(&config, stop)
    }

    fn parser_access(grant: bool) -> Result<(), String> {
        let sid = appcontainer_sid(WORKER_CONTAINER).map_err(|error| error.to_string())?;
        let Some(directory) = parser_helper().and_then(|path| path.parent().map(PathBuf::from))
        else {
            return Err("the svkad directory could not be determined".to_owned());
        };
        let mut command = std::process::Command::new("icacls");
        command.arg(&directory);
        if grant {
            command.args(["/grant", &format!("*{sid}:(OI)(CI)(RX)")]);
        } else {
            command.args(["/remove", &format!("*{sid}")]);
        }
        let status = command
            .stdout(std::process::Stdio::null())
            .status()
            .map_err(|error| error.to_string())?;
        if status.success() {
            Ok(())
        } else {
            Err(format!(
                "icacls could not change parser access on {}",
                directory.display()
            ))
        }
    }

    fn service_arguments(arguments: &Arguments) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(directory) = &arguments.journal {
            out.push("--journal".to_owned());
            out.push(directory.clone());
        }
        if let Some(days) = arguments.retention_days {
            out.push("--retention-days".to_owned());
            out.push(days.to_string());
        }
        if let Some(directory) = &arguments.capture {
            out.push("--capture".to_owned());
            out.push(directory.clone());
        }
        if let Some(gib) = arguments.capture_max_gib {
            out.push("--capture-max-gib".to_owned());
            out.push(gib.to_string());
        }
        if let Some(hours) = arguments.capture_max_hours {
            out.push("--capture-max-hours".to_owned());
            out.push(hours.to_string());
        }
        out
    }

    pub fn main(arguments: &Arguments) -> Result<(), String> {
        match arguments.command.as_str() {
            "service" => {
                let _ = SERVICE_JOURNAL.set(journal(arguments));
                let _ = SERVICE_CAPTURE.set(capture_config(arguments));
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
                    journal: journal(arguments),
                    parser: parser_helper(),
                    capture: capture_config(arguments),
                };
                run(&config, &Arc::new(AtomicBool::new(false)))
            }
            "install" => {
                let binary = std::env::current_exe()
                    .map_err(|error| error.to_string())?
                    .to_string_lossy()
                    .into_owned();
                for directory in arguments.journal.iter().chain(arguments.capture.iter()) {
                    secure_directory(directory, &journal_sddl(DAEMON_SERVICE))
                        .map_err(|error| error.to_string())?;
                }
                install(&InstallSpec {
                    name: DAEMON_SERVICE,
                    display_name: "svka daemon",
                    description: "Builds network state, flows, and health from svka-collectord and answers the svka command line. Runs with no privileges and a write-restricted token.",
                    binary: &binary,
                    account: Some(DAEMON_ACCOUNT),
                    restricted_sid: true,
                    privileges: &["SeChangeNotifyPrivilege"],
                    automatic: !arguments.demand,
                    arguments: &service_arguments(arguments),
                })
                .map_err(|error| error.to_string())?;
                parser_access(true)
            }
            "uninstall" => {
                uninstall(DAEMON_SERVICE).map_err(|error| error.to_string())?;
                let _ = parser_access(false);
                let _ = delete_appcontainer(WORKER_CONTAINER);
                Ok(())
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
        eprintln!("svkad runs on Windows; the Linux daemon arrives at M11");
        ExitCode::from(69)
    }
}

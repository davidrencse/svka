mod baseline;
mod exposure;
mod findings;
mod flows;
mod journal;
mod mitm;
mod monitor;
mod paths;
mod render;
mod report;
mod roots;
mod service;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use svka_collect_windows::HostSnapshot;
use svka_normalize::NormalizationReport;

const USAGE: &str =
    "usage: svka <command> [arguments] [--json] [--from SNAPSHOT.json] [--baseline BASELINE.json]
commands:
  inspect           one-screen summary of interfaces, exposure, and findings
  findings          security findings with evidence class, severity, and limitations
  explain ID        everything behind one finding, including its evidence
  health            what svka could and could not see on this run
  path ADDRESS      which route and interface traffic to an address takes, checked against Windows
  interfaces        adapters with addresses, gateways, and DNS servers
  routes            routing table with effective metrics
  neighbors         ARP and neighbor cache
  connections       TCP connections and the program that owns each one
  listening         open ports and whether the firewall lets other devices reach them
  firewall          firewall profiles and rule counts
  dns               DNS servers per adapter, encryption, and name resolution policy
  proxy             proxy and automatic proxy detection settings
  hosts             entries in the hosts file
  processes         programs seen with network sockets
  snapshot          everything above as one JSON document, suitable for --from and replay
  daemon [status|tables|flows|mitm]  ask the svkad service for its health, live tables, flows, or manipulation indicators
  monitor           stream changes to interfaces, routes, neighbors, and sockets as JSON Lines
  events FILE       check a recorded monitor stream and summarize what changed
  flows FILE        connections rebuilt from a recorded monitor stream, with owning process and name
  mitm FILE [GW..] [dns=ADDR..]  ARP, DHCP, IPv6 router, redirect, DNS spoofing, and resolver bypass indicators in a pcap or pcapng capture; dns= names the resolvers the network hands out
  roots [PREVIOUS]  trust anchors in the Windows root stores checked against the Microsoft root list and an earlier roots --json output
  journal verify DIR  check the hash chain of an svkad journal directory
  journal purge DIR   delete the journal segments, network baselines, and the name hashing secret in DIR
  replay FILE       findings computed from a recorded snapshot instead of this computer
  baseline accept   record the current configuration as expected
  baseline status   show whether a baseline exists and what differs from it
options:
  --from FILE       read a recorded snapshot instead of collecting from this computer
  --duration SECS   stop monitor after this many seconds, default runs until stopped
  --poll MS         how often monitor reads the socket tables, default 1000
  --baseline FILE   baseline location, default %LOCALAPPDATA%\\svka\\baseline.json";

const COMMANDS: [&str; 26] = [
    "daemon",
    "monitor",
    "events",
    "flows",
    "mitm",
    "roots",
    "journal",
    "inspect",
    "path",
    "findings",
    "explain",
    "health",
    "interfaces",
    "routes",
    "neighbors",
    "connections",
    "listening",
    "firewall",
    "dns",
    "proxy",
    "hosts",
    "processes",
    "snapshot",
    "replay",
    "baseline",
    "help",
];

struct Arguments {
    command: String,
    positional: Vec<String>,
    json: bool,
    from: Option<PathBuf>,
    baseline: Option<PathBuf>,
    duration: Option<u64>,
    poll: Option<u64>,
}

fn number(value: Option<String>, flag: &str) -> Result<u64, String> {
    value
        .and_then(|text| text.parse().ok())
        .filter(|value| *value > 0)
        .ok_or_else(|| format!("{flag} needs a positive whole number"))
}

fn parse(raw: Vec<String>) -> Result<Arguments, String> {
    let mut positional = Vec::new();
    let mut json = false;
    let mut from = None;
    let mut baseline = None;
    let mut duration = None;
    let mut poll = None;
    let mut items = raw.into_iter();
    while let Some(item) = items.next() {
        match item.as_str() {
            "--json" => json = true,
            "--from" => {
                from = Some(PathBuf::from(
                    items.next().ok_or("--from needs a snapshot file")?,
                ));
            }
            "--baseline" => {
                baseline = Some(PathBuf::from(
                    items.next().ok_or("--baseline needs a file")?,
                ));
            }
            "--duration" => duration = Some(number(items.next(), "--duration")?),
            "--poll" => poll = Some(number(items.next(), "--poll")?),
            "-h" | "--help" => positional.insert(0, "help".to_owned()),
            flag if flag.starts_with("--") => return Err(format!("unknown option {flag}")),
            _ => positional.push(item),
        }
    }
    let command = if positional.is_empty() {
        "help".to_owned()
    } else {
        positional.remove(0)
    };
    if !COMMANDS.contains(&command.as_str()) {
        return Err(format!("unknown command {command}"));
    }
    Ok(Arguments {
        command,
        positional,
        json,
        from,
        baseline,
        duration,
        poll,
    })
}

fn read_snapshot(path: &Path) -> Result<HostSnapshot, String> {
    let text =
        std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))
}

fn acquire(arguments: &Arguments) -> Result<HostSnapshot, String> {
    let replay = if arguments.command == "replay" {
        Some(PathBuf::from(
            arguments
                .positional
                .first()
                .ok_or("replay needs a snapshot file")?,
        ))
    } else {
        arguments.from.clone()
    };
    match replay {
        Some(path) => read_snapshot(&path),
        None => svka_collect_windows::snapshot().map_err(|error| error.to_string()),
    }
}

fn baseline_path(arguments: &Arguments) -> Option<PathBuf> {
    arguments.baseline.clone().or_else(baseline::default_path)
}

fn load_baseline(arguments: &Arguments) -> Result<Option<baseline::Baseline>, String> {
    baseline_path(arguments).map_or(Ok(None), |path| baseline::load(&path))
}

fn emit_json<T: serde::Serialize>(value: &T) -> ExitCode {
    match serde_json::to_string_pretty(value) {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(70)
        }
    }
}

fn main() -> ExitCode {
    let arguments = match parse(std::env::args().skip(1).collect()) {
        Ok(arguments) => arguments,
        Err(message) => {
            eprintln!("{message}\n{USAGE}");
            return ExitCode::from(64);
        }
    };
    if arguments.command == "help" {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if arguments.command == "baseline"
        && !matches!(
            arguments.positional.first().map(String::as_str),
            Some("accept" | "status")
        )
    {
        eprintln!("baseline needs accept or status\n{USAGE}");
        return ExitCode::from(64);
    }
    if arguments.command == "path"
        && arguments
            .positional
            .first()
            .and_then(|text| text.parse::<std::net::IpAddr>().ok())
            .is_none()
    {
        eprintln!(
            "path needs an IPv4 or IPv6 address
{USAGE}"
        );
        return ExitCode::from(64);
    }
    if arguments.command == "monitor" {
        return monitor::run(&monitor::Options {
            duration: arguments.duration.map(std::time::Duration::from_secs),
            socket_poll: std::time::Duration::from_millis(arguments.poll.unwrap_or(1000)),
        });
    }
    if arguments.command == "events" {
        let Some(path) = arguments.positional.first() else {
            eprintln!("events needs a recorded monitor file\n{USAGE}");
            return ExitCode::from(64);
        };
        return monitor::events_command(Path::new(path), arguments.json);
    }
    if arguments.command == "daemon" {
        return service::command(&arguments.positional, arguments.json);
    }
    if arguments.command == "journal" {
        return journal::command(&arguments.positional, arguments.json);
    }
    if arguments.command == "roots" {
        return roots::command(&arguments.positional, arguments.json);
    }
    if arguments.command == "mitm" {
        return mitm::command(&arguments.positional, arguments.json);
    }
    if arguments.command == "flows" {
        let Some(path) = arguments.positional.first() else {
            eprintln!("flows needs a recorded monitor file\n{USAGE}");
            return ExitCode::from(64);
        };
        return flows::command(Path::new(path), arguments.json);
    }
    if arguments.command == "explain" && arguments.positional.is_empty() {
        eprintln!("explain needs a finding id\n{USAGE}");
        return ExitCode::from(64);
    }
    let snapshot = match acquire(&arguments) {
        Ok(snapshot) => snapshot,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(66);
        }
    };
    let (snapshot, normalization) = svka_normalize::normalize(snapshot);
    run(&arguments, &snapshot, &normalization)
}

fn run(
    arguments: &Arguments,
    snapshot: &HostSnapshot,
    normalization: &NormalizationReport,
) -> ExitCode {
    match arguments.command.as_str() {
        "findings" | "replay" | "explain" | "inspect" => {
            analyze(arguments, snapshot, normalization)
        }
        "baseline" => baseline_command(arguments, snapshot),
        "path" => {
            let destination = arguments
                .positional
                .first()
                .and_then(|text| text.parse().ok())
                .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
            let live = arguments.from.is_none();
            let report = paths::report(snapshot, destination, live);
            if arguments.json {
                emit_json(&report)
            } else {
                print!("{}", paths::render(snapshot, &report));
                ExitCode::SUCCESS
            }
        }
        "health" => {
            if arguments.json {
                emit_json(&report::health_json(snapshot, normalization))
            } else {
                print!("{}", report::health(snapshot, normalization));
                ExitCode::SUCCESS
            }
        }
        _ if arguments.json || arguments.command == "snapshot" => {
            print_json(snapshot, &arguments.command)
        }
        command => {
            let text = match command {
                "interfaces" => render::interfaces(snapshot),
                "routes" => render::routes(snapshot),
                "neighbors" => render::neighbors(snapshot),
                "connections" => render::connections(snapshot),
                "listening" => render::listening(snapshot),
                "firewall" => render::firewall(snapshot),
                "dns" => render::dns(snapshot),
                "proxy" => render::proxy(snapshot),
                "hosts" => render::hosts(snapshot),
                _ => render::processes(snapshot),
            };
            print!("{text}");
            print!("{}", render::limitations(snapshot));
            ExitCode::SUCCESS
        }
    }
}

fn analyze(
    arguments: &Arguments,
    snapshot: &HostSnapshot,
    normalization: &NormalizationReport,
) -> ExitCode {
    let report = findings::build(snapshot, load_baseline(arguments), normalization.clone());
    match arguments.command.as_str() {
        "explain" => {
            let wanted = arguments.positional.first().map_or("", String::as_str);
            let Some(finding) = report
                .findings
                .iter()
                .find(|finding| finding.finding_id.as_str() == wanted)
            else {
                eprintln!("no finding {wanted} in this snapshot; run svka findings to list ids");
                return ExitCode::from(65);
            };
            if arguments.json {
                let evidence: Vec<_> = report
                    .evidence
                    .iter()
                    .filter(|item| finding.evidence_ids.contains(&item.evidence_id))
                    .collect();
                emit_json(&serde_json::json!({"finding": finding, "evidence": evidence}))
            } else {
                print!("{}", report::explain(finding, &report.evidence));
                ExitCode::SUCCESS
            }
        }
        "inspect" if !arguments.json => {
            print!("{}", report::inspect(snapshot, &report));
            ExitCode::SUCCESS
        }
        _ if arguments.json => emit_json(&report),
        _ => {
            print!("{}", report::findings(&report));
            print!("{}", render::limitations(snapshot));
            ExitCode::SUCCESS
        }
    }
}

fn baseline_command(arguments: &Arguments, snapshot: &HostSnapshot) -> ExitCode {
    let Some(path) = baseline_path(arguments) else {
        eprintln!("no baseline location: LOCALAPPDATA is not set, pass --baseline FILE");
        return ExitCode::from(64);
    };
    if arguments.positional.first().map(String::as_str) == Some("accept") {
        let captured = baseline::capture(snapshot);
        return match baseline::save(&path, &captured) {
            Ok(()) => {
                println!(
                    "baseline accepted with {} items in {} sections at {}",
                    captured
                        .sections
                        .values()
                        .map(std::collections::BTreeMap::len)
                        .sum::<usize>(),
                    captured.sections.len(),
                    path.display()
                );
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("{message}");
                ExitCode::from(73)
            }
        };
    }
    match baseline::load(&path) {
        Ok(None) => {
            println!(
                "no baseline at {}; run svka baseline accept when the current configuration is expected",
                path.display()
            );
            ExitCode::SUCCESS
        }
        Ok(Some(previous)) => {
            print!(
                "{}",
                report::baseline_status(&previous, &baseline::capture(snapshot))
            );
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(65)
        }
    }
}

fn print_json(snapshot: &HostSnapshot, command: &str) -> ExitCode {
    let value = match command {
        "interfaces" => serde_json::to_value(&snapshot.adapters),
        "routes" => serde_json::to_value(&snapshot.routes),
        "neighbors" => serde_json::to_value(&snapshot.neighbors),
        "connections" | "listening" => serde_json::to_value((&snapshot.tcp, &snapshot.udp)),
        "processes" => serde_json::to_value(&snapshot.processes),
        "firewall" => serde_json::to_value(&snapshot.configuration.firewall),
        "dns" => serde_json::to_value(&snapshot.configuration.resolver),
        "proxy" => serde_json::to_value(&snapshot.configuration.proxy),
        "hosts" => serde_json::to_value(&snapshot.configuration.hosts),
        _ => serde_json::to_value(snapshot),
    };
    match value {
        Ok(value) => emit_json(&value),
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(70)
        }
    }
}

mod render;

use std::process::ExitCode;

use svka_collect_windows::HostSnapshot;

const USAGE: &str = "usage: svka <command> [--json]\ncommands:\n  interfaces   adapters with addresses, gateways, and DNS servers\n  routes       routing table with effective metrics\n  neighbors    ARP and neighbor cache\n  connections  TCP connections and the program that owns each one\n  listening    open TCP and UDP ports and who can reach them\n  processes    programs seen with network sockets\n  snapshot     everything above as one JSON document";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let json = arguments.iter().any(|argument| argument == "--json");
    let command = arguments
        .iter()
        .find(|argument| !argument.starts_with("--"))
        .map_or("help", String::as_str);
    if matches!(command, "help" | "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if !matches!(
        command,
        "interfaces"
            | "routes"
            | "neighbors"
            | "connections"
            | "listening"
            | "processes"
            | "snapshot"
    ) {
        eprintln!("unknown command {command}\n{USAGE}");
        return ExitCode::from(64);
    }
    let snapshot = match svka_collect_windows::snapshot() {
        Ok(snapshot) => snapshot,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(69);
        }
    };
    if json || command == "snapshot" {
        return print_json(&snapshot, command);
    }
    let text = match command {
        "interfaces" => render::interfaces(&snapshot),
        "routes" => render::routes(&snapshot),
        "neighbors" => render::neighbors(&snapshot),
        "connections" => render::connections(&snapshot),
        "listening" => render::listening(&snapshot),
        _ => render::processes(&snapshot),
    };
    print!("{text}");
    print!("{}", render::limitations(&snapshot));
    ExitCode::SUCCESS
}

fn print_json(snapshot: &HostSnapshot, command: &str) -> ExitCode {
    let value = match command {
        "interfaces" => serde_json::to_value(&snapshot.adapters),
        "routes" => serde_json::to_value(&snapshot.routes),
        "neighbors" => serde_json::to_value(&snapshot.neighbors),
        "connections" | "listening" => serde_json::to_value((&snapshot.tcp, &snapshot.udp)),
        "processes" => serde_json::to_value(&snapshot.processes),
        _ => serde_json::to_value(snapshot),
    };
    match value.and_then(|value| serde_json::to_string_pretty(&value)) {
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

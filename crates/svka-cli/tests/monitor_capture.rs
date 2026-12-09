#![cfg(windows)]

use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::time::Duration;

use serde_json::Value;

const ROUTE_PREFIX: &str = "198.51.100.0/24";

fn on_ci() -> bool {
    std::env::var("GITHUB_ACTIONS").is_ok_and(|value| value == "true")
}

fn powershell(script: &str) {
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .expect("run powershell");
    assert!(
        output.status.success(),
        "powershell failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn loopback_route(verb: &str) {
    powershell(&format!(
        "$ErrorActionPreference = 'Stop'; $index = (Get-NetIPInterface -AddressFamily IPv4 | Where-Object {{ $_.InterfaceAlias -like 'Loopback*' }} | Select-Object -First 1).ifIndex; {verb} -DestinationPrefix '{ROUTE_PREFIX}' -InterfaceIndex $index -NextHop 0.0.0.0 -PolicyStore ActiveStore {}",
        if verb == "New-NetRoute" {
            "-RouteMetric 7 | Out-Null"
        } else {
            "-Confirm:$false"
        }
    ));
}

fn position(events: &[Value], predicate: impl Fn(&Value) -> bool) -> Option<u64> {
    events
        .iter()
        .find(|event| predicate(event))
        .and_then(|event| event["sequence"].as_u64())
}

fn is(event: &Value, table: &str, operation: &str) -> bool {
    event["payload"]["table"] == table && event["operation"] == operation
}

fn pair(
    events: &[Value],
    table: &str,
    predicate: impl Fn(&Value) -> bool,
) -> (Option<u64>, Option<u64>) {
    (
        position(events, |event| is(event, table, "add") && predicate(event)),
        position(events, |event| {
            is(event, table, "delete") && predicate(event)
        }),
    )
}

#[test]
fn monitor_reports_route_and_socket_changes_on_ci_runners() {
    if !on_ci() {
        return;
    }
    let directory = std::env::var_os("SVKA_CAPTURE_DIR")
        .map_or_else(std::env::temp_dir, std::path::PathBuf::from);
    std::fs::create_dir_all(&directory).expect("capture directory");
    let stream_path = directory.join("monitor.jsonl");
    let stream_file = std::fs::File::create(&stream_path).expect("stream file");
    let child = Command::new(env!("CARGO_BIN_EXE_svka"))
        .args(["monitor", "--duration", "32", "--poll", "500"])
        .stdout(Stdio::from(stream_file))
        .stderr(Stdio::piped())
        .spawn()
        .expect("start monitor");
    std::thread::sleep(Duration::from_secs(8));
    loopback_route("New-NetRoute");
    powershell(
        "New-NetFirewallRule -Name svka-monitor-check -DisplayName 'svka monitor check' -Direction Inbound -Action Block -Protocol TCP -LocalPort 59999 | Out-Null",
    );
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port();
    std::thread::sleep(Duration::from_secs(4));
    loopback_route("Remove-NetRoute");
    powershell("Remove-NetFirewallRule -Name svka-monitor-check");
    drop(listener);
    let output = child.wait_with_output().expect("monitor exits");
    assert!(
        output.status.success(),
        "monitor failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = std::fs::read_to_string(&stream_path).expect("read stream");
    let events: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).expect("event line"))
        .collect();
    let route = |event: &Value| event["payload"]["key"]["destination"] == "198.51.100.0";
    let socket = |event: &Value| {
        event["payload"]["key"]["local_port"] == port
            && event["payload"]["key"]["local_address"] == "127.0.0.1"
    };
    let (route_added, route_removed) = pair(&events, "routes", route);
    let (socket_added, socket_removed) = pair(&events, "tcp", socket);
    let (rule_added, rule_removed) = pair(&events, "firewall_rules", |event| {
        event["payload"]["key"]["id"] == "svka-monitor-check"
    });
    let report = format!(
        "{} events; route add {route_added:?} delete {route_removed:?}; listener port {port} add {socket_added:?} delete {socket_removed:?}; firewall rule add {rule_added:?} delete {rule_removed:?}; stderr {}",
        events.len(),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    println!("{report}");
    std::fs::write(directory.join("monitor-check.txt"), &report).expect("write report");
    assert!(
        route_added < route_removed && route_added.is_some(),
        "{report}"
    );
    assert!(
        socket_added < socket_removed && socket_added.is_some(),
        "{report}"
    );
    assert!(
        rule_added < rule_removed && rule_added.is_some(),
        "{report}"
    );
    let check = Command::new(env!("CARGO_BIN_EXE_svka"))
        .args(["events"])
        .arg(&stream_path)
        .output()
        .expect("run events");
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stdout)
    );
}

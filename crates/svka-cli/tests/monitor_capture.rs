#![cfg(windows)]

use std::net::{TcpListener, TcpStream};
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

struct Exercise {
    port: u16,
    client_port: u16,
    child_pid: u32,
}

fn exercise() -> Exercise {
    loopback_route("New-NetRoute");
    powershell(
        "New-NetFirewallRule -Name svka-monitor-check -DisplayName 'svka monitor check' -Direction Inbound -Action Block -Protocol TCP -LocalPort 59999 | Out-Null",
    );
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port();
    let client = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let (server, _) = listener.accept().expect("accept");
    let client_port = client.local_addr().expect("client address").port();
    powershell("Resolve-DnsName -Name github.com -Type A -DnsOnly | Out-Null");
    let mut child = Command::new("cmd.exe")
        .args(["/c", "exit", "3"])
        .spawn()
        .expect("start child");
    let child_pid = child.id();
    let _ = child.wait();
    std::thread::sleep(Duration::from_secs(4));
    loopback_route("Remove-NetRoute");
    powershell("Remove-NetFirewallRule -Name svka-monitor-check");
    drop(client);
    drop(server);
    drop(listener);
    Exercise {
        port,
        client_port,
        child_pid,
    }
}

fn lifecycle(events: &[Value], action: &str, local: u16, remote: u16) -> Option<u64> {
    position(events, |event| {
        event["kind"] == "socket_lifecycle"
            && event["payload"]["action"] == action
            && event["payload"]["local_port"] == local
            && event["payload"]["remote_port"] == remote
            && event["payload"]["pid"] == std::process::id()
    })
}

fn check(events: &[Value], exercise: &Exercise) -> (String, bool) {
    let route = |event: &Value| event["payload"]["key"]["destination"] == "198.51.100.0";
    let socket = |event: &Value| {
        event["payload"]["key"]["local_port"] == exercise.port
            && event["payload"]["key"]["local_address"] == "127.0.0.1"
    };
    let rule = |event: &Value| event["payload"]["key"]["id"] == "svka-monitor-check";
    let routes = pair(events, "routes", route);
    let sockets = pair(events, "tcp", socket);
    let rules = pair(events, "firewall_rules", rule);
    let connected = lifecycle(events, "connect", exercise.client_port, exercise.port);
    let accepted = lifecycle(events, "accept", exercise.port, exercise.client_port);
    let dns = position(events, |event| {
        event["kind"] == "dns"
            && event["payload"]["name"].as_str().is_some_and(|name| {
                name.trim_end_matches('.')
                    .eq_ignore_ascii_case("github.com")
            })
    });
    let dns_sample = events
        .iter()
        .find(|event| event["kind"] == "dns")
        .map(|event| event["payload"].to_string())
        .unwrap_or_default();
    let started = events.iter().find(|event| {
        event["kind"] == "process_exec"
            && event["payload"]["pid"] == exercise.child_pid
            && event["payload"]["parent_pid"] == std::process::id()
            && event["payload"]["image_name"]
                .as_str()
                .is_some_and(|name| name.to_ascii_lowercase().ends_with("cmd.exe"))
    });
    let exited = events.iter().find(|event| {
        event["kind"] == "process_exit"
            && event["payload"]["pid"] == exercise.child_pid
            && event["payload"]["exit_code"] == 3
    });
    let same_process = match (started, exited) {
        (Some(start), Some(exit)) => {
            start["payload"]["creation_100ns"] == exit["payload"]["creation_100ns"]
        }
        _ => false,
    };
    let process_sample = events
        .iter()
        .find(|event| event["kind"] == "process_exec")
        .map(|event| event["payload"].to_string())
        .unwrap_or_default();
    let attributed: Vec<String> = events
        .iter()
        .filter(|event| {
            event["kind"] == "config_change"
                && event["payload"]["properties"]
                    .as_object()
                    .is_some_and(|properties| {
                        properties.values().any(|value| {
                            value
                                .as_str()
                                .is_some_and(|text| text.contains("svka-monitor-check"))
                        })
                    })
        })
        .map(|event| event["payload"].to_string())
        .collect();
    let config_total = events
        .iter()
        .filter(|event| event["kind"] == "config_change")
        .count();
    let lifecycle_total = events
        .iter()
        .filter(|event| event["kind"] == "socket_lifecycle")
        .count();
    let ordered = |(added, removed): (Option<u64>, Option<u64>)| added.is_some() && added < removed;
    let report = format!(
        "{} events; route {routes:?}; listener port {} {sockets:?}; firewall rule {rules:?}; {lifecycle_total} connection events, connect {connected:?} accept {accepted:?} from client port {}; github.com query {dns:?}; first dns payload {dns_sample}; child {} start {} exit {} same creation time {same_process}; first process payload {process_sample}; {config_total} firewall change events, for the test rule {attributed:?}",
        events.len(),
        exercise.port,
        exercise.client_port,
        exercise.child_pid,
        started.is_some(),
        exited.is_some()
    );
    let passed = ordered(routes)
        && ordered(sockets)
        && ordered(rules)
        && connected.is_some()
        && accepted.is_some()
        && dns.is_some()
        && same_process
        && !attributed.is_empty();
    (report, passed)
}

#[test]
fn monitor_reports_route_socket_firewall_and_connection_changes_on_ci_runners() {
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
    let exercise = exercise();
    let output = child.wait_with_output().expect("monitor exits");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "monitor failed: {stderr}");
    let text = std::fs::read_to_string(&stream_path).expect("read stream");
    let events: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).expect("event line"))
        .collect();
    let (report, passed) = check(&events, &exercise);
    let report = format!("{report}; stderr {}", stderr.trim());
    println!("{report}");
    std::fs::write(directory.join("monitor-check.txt"), &report).expect("write report");
    let summary = Command::new(env!("CARGO_BIN_EXE_svka"))
        .args(["events"])
        .arg(&stream_path)
        .output()
        .expect("run events");
    assert!(
        summary.status.success(),
        "{}",
        String::from_utf8_lossy(&summary.stdout)
    );
    let flows = Command::new(env!("CARGO_BIN_EXE_svka"))
        .args(["flows", "--json"])
        .arg(&stream_path)
        .output()
        .expect("run flows");
    let flows_text = String::from_utf8_lossy(&flows.stdout).into_owned();
    std::fs::write(directory.join("flows.json"), &flows_text).expect("write flows");
    let flows: Value = serde_json::from_str(&flows_text).expect("flows json");
    let find = |local: u16, remote: u16, direction: &str| {
        ["open", "closed"].iter().find_map(|state| {
            flows[*state].as_array().and_then(|list| {
                list.iter()
                    .find(|flow| {
                        flow["key"]["local_port"] == local
                            && flow["key"]["remote_port"] == remote
                            && flow["direction"] == direction
                    })
                    .map(|_| *state)
            })
        })
    };
    let count = |local: u16, remote: u16| {
        ["open", "closed"]
            .iter()
            .filter_map(|state| flows[*state].as_array())
            .flatten()
            .filter(|flow| {
                flow["key"]["local_port"] == local && flow["key"]["remote_port"] == remote
            })
            .count()
    };
    let splits = (
        count(exercise.client_port, exercise.port),
        count(exercise.port, exercise.client_port),
    );
    let outbound = find(exercise.client_port, exercise.port, "outbound");
    let inbound = find(exercise.port, exercise.client_port, "inbound");
    let flow_report = format!(
        "outbound flow {outbound:?}, inbound flow {inbound:?}, flows per tuple {splits:?}, counters {}",
        flows["counters"]
    );
    println!("{flow_report}");
    std::fs::write(directory.join("flows-check.txt"), &flow_report).expect("write flow report");
    assert!(passed, "{report}");
    assert!(
        outbound.is_some() && inbound.is_some() && splits == (1, 1),
        "{flow_report}"
    );
}

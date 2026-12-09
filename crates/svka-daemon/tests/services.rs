#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use svka_daemon::daemon::request;
use svka_ipc::{
    COLLECTOR_PIPE, COLLECTOR_SERVICE, DAEMON_SERVICE, PeerCheck, account_sid, connect, service_pid,
};

fn on_ci() -> bool {
    std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true")
}

fn run(program: &Path, arguments: &[&str]) -> (bool, String) {
    let output = Command::new(program)
        .args(arguments)
        .output()
        .expect("run program");
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    (output.status.success(), text)
}

fn sc(arguments: &[&str]) -> String {
    run(Path::new("sc.exe"), arguments).1
}

struct Installed {
    collector: PathBuf,
    daemon: PathBuf,
}

impl Drop for Installed {
    fn drop(&mut self) {
        let _ = run(&self.daemon, &["uninstall"]);
        let _ = run(&self.collector, &["uninstall"]);
    }
}

fn status() -> Result<Value, String> {
    request(
        "status",
        Duration::from_secs(2),
        &PeerCheck::Service(DAEMON_SERVICE.to_owned()),
    )
}

fn wait_for(what: &str, limit: Duration, predicate: impl Fn(&Value) -> bool) -> Value {
    let started = Instant::now();
    let mut last = Value::Null;
    while started.elapsed() < limit {
        match status() {
            Ok(value) if predicate(&value) => return value,
            Ok(value) => last = value,
            Err(reason) => last = json!({ "error": reason }),
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    panic!("{what} did not happen within {limit:?}; last status {last}");
}

fn install_copy(directory: &Path, source: &str) -> PathBuf {
    let source = Path::new(source);
    let target = directory.join(source.file_name().expect("binary name"));
    std::fs::copy(source, &target).expect("copy binary");
    target
}

fn install_services(capture: &Path) -> (Installed, String) {
    let program_files = std::env::var("ProgramFiles").expect("Program Files");
    let directory = Path::new(&program_files).join("svka-ci");
    std::fs::create_dir_all(&directory).expect("install directory");
    let installed = Installed {
        collector: install_copy(&directory, env!("CARGO_BIN_EXE_svka-collectord")),
        daemon: install_copy(&directory, env!("CARGO_BIN_EXE_svkad")),
    };
    let _ = run(&installed.daemon, &["uninstall"]);
    let _ = run(&installed.collector, &["uninstall"]);
    let (ok, text) = run(&installed.collector, &["install", "--demand"]);
    assert!(ok, "collector install: {text}");
    let (ok, text) = run(&installed.daemon, &["install", "--demand"]);
    assert!(ok, "daemon install: {text}");
    let configuration = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        sc(&["qc", COLLECTOR_SERVICE]),
        sc(&["qsidtype", COLLECTOR_SERVICE]),
        sc(&["qprivs", COLLECTOR_SERVICE]),
        sc(&["qc", DAEMON_SERVICE]),
        sc(&["qsidtype", DAEMON_SERVICE]),
        sc(&["qprivs", DAEMON_SERVICE])
    );
    std::fs::write(capture.join("services-config.txt"), &configuration).expect("write config");
    assert!(
        configuration.contains("RESTRICTED"),
        "svkad sid type: {configuration}"
    );
    let started = format!(
        "{}\n{}",
        sc(&["start", COLLECTOR_SERVICE]),
        sc(&["start", DAEMON_SERVICE])
    );
    (installed, started)
}

fn recovery() -> (Value, Value, (bool, String), Value, u32, u32) {
    let _ = sc(&["stop", COLLECTOR_SERVICE]);
    let degraded = wait_for(
        "the daemon noticing the collector stopped",
        Duration::from_mins(1),
        |value| value["level"] == "degraded",
    );
    let _ = sc(&["start", COLLECTOR_SERVICE]);
    let reconnected = wait_for(
        "the daemon reconnecting",
        Duration::from_secs(90),
        |value| {
            value["health"]["collector_connected"] == true
                && value["health"]["connections"].as_u64().unwrap_or(0) >= 2
        },
    );
    let second_pid = service_pid(COLLECTOR_SERVICE).expect("collector pid");
    let killed = run(
        Path::new("taskkill.exe"),
        &["/F", "/PID", &second_pid.to_string()],
    );
    let recovered = wait_for(
        "the service manager restarting a killed collector and the daemon reconnecting",
        Duration::from_mins(2),
        |value| {
            value["health"]["collector_connected"] == true
                && value["health"]["connections"].as_u64().unwrap_or(0) >= 3
        },
    );
    let third_pid = service_pid(COLLECTOR_SERVICE).expect("collector pid");

    (
        degraded,
        reconnected,
        killed,
        recovered,
        second_pid,
        third_pid,
    )
}

fn full_visibility(installed: &Installed, capture: &Path) -> Value {
    let (ok, text) = run(&installed.collector, &["uninstall"]);
    assert!(ok, "collector uninstall: {text}");
    let (ok, text) = run(
        &installed.collector,
        &["install", "--full-visibility", "--demand"],
    );
    assert!(ok, "full visibility install: {text}");
    let configuration = sc(&["qc", COLLECTOR_SERVICE]);
    let _ = sc(&["start", COLLECTOR_SERVICE]);
    let elevated = wait_for(
        "the daemon reconnecting to a full visibility collector",
        Duration::from_mins(2),
        |value| {
            value["health"]["collector_connected"] == true
                && value["health"]["collector"]["account"] == "S-1-5-18"
        },
    );
    std::fs::write(
        capture.join("services-full-visibility.json"),
        serde_json::to_string_pretty(&json!({"configuration": configuration, "status": elevated}))
            .expect("report"),
    )
    .expect("write report");
    elevated
}

#[test]
fn services_install_stream_recover_and_refuse_other_clients_on_ci_runners() {
    if !on_ci() {
        return;
    }
    let capture =
        PathBuf::from(std::env::var("SVKA_CAPTURE_DIR").unwrap_or_else(|_| "capture".to_owned()));
    std::fs::create_dir_all(&capture).expect("capture directory");
    let (installed, started) = install_services(&capture);
    let running = wait_for(
        "the daemon receiving collector state",
        Duration::from_secs(90),
        |value| {
            value["health"]["collector_connected"] == true
                && value["health"]["events_received"].as_u64().unwrap_or(0) > 0
        },
    );
    std::thread::sleep(Duration::from_secs(5));
    let tables = request(
        "tables",
        Duration::from_secs(2),
        &PeerCheck::Service(DAEMON_SERVICE.to_owned()),
    )
    .expect("tables");
    let flows = request(
        "flows",
        Duration::from_secs(2),
        &PeerCheck::Service(DAEMON_SERVICE.to_owned()),
    )
    .expect("flows");
    let collector_sid = account_sid(r"NT SERVICE\svka-collectord").expect("collector sid");
    let refused = connect(COLLECTOR_PIPE, Duration::from_secs(2), &PeerCheck::Any);
    let refused_code = refused.as_ref().err().map(|error| error.code);
    let first_pid = service_pid(COLLECTOR_SERVICE).expect("collector pid");

    let (degraded, reconnected, killed, recovered, second_pid, third_pid) = recovery();
    let report = json!({
        "started": started,
        "running": running,
        "tables": tables,
        "flow_counts": {
            "open": flows["open"].as_array().map(Vec::len),
            "closed": flows["closed"].as_array().map(Vec::len),
            "counters": flows["counters"],
        },
        "collector_sid": collector_sid,
        "admin_connect_to_collector_pipe": refused_code,
        "collector_pids": [first_pid, second_pid, third_pid],
        "degraded": degraded,
        "reconnected": reconnected,
        "killed": killed,
        "recovered": recovered,
    });
    std::fs::write(
        capture.join("services-check.json"),
        serde_json::to_string_pretty(&report).expect("report"),
    )
    .expect("write report");
    let route_rows = tables["tables"]["routes"]["rows"].as_u64().unwrap_or(0);
    assert!(route_rows > 0, "{report}");
    assert_eq!(
        running["health"]["collector"]["account"],
        Value::String(collector_sid),
        "{report}"
    );
    assert_eq!(refused_code, Some(5), "{report}");
    assert!(killed.0, "{report}");
    assert_ne!(second_pid, third_pid, "{report}");

    let elevated = full_visibility(&installed, &capture);
    assert!(
        elevated["limitations"]
            .as_array()
            .is_some_and(|list| list.iter().all(|item| item["source"] != "event_trace")),
        "full visibility collector still lacks the event trace: {elevated}"
    );
    drop(installed);
    let gone = status();
    assert!(
        gone.is_err(),
        "svkad still answers after uninstall: {gone:?}"
    );
}

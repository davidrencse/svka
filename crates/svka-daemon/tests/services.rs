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

fn journal_directory() -> PathBuf {
    let data = std::env::var("ProgramData").expect("ProgramData");
    Path::new(&data).join("svka-ci-journal")
}

fn capture_directory() -> PathBuf {
    let data = std::env::var("ProgramData").expect("ProgramData");
    Path::new(&data).join("svka-ci-capture")
}

fn install_services(capture: &Path) -> (Installed, String) {
    let program_files = std::env::var("ProgramFiles").expect("Program Files");
    let directory = Path::new(&program_files).join("svka-ci");
    std::fs::create_dir_all(&directory).expect("install directory");
    let installed = Installed {
        collector: install_copy(&directory, env!("CARGO_BIN_EXE_svka-collectord")),
        daemon: install_copy(&directory, env!("CARGO_BIN_EXE_svkad")),
    };
    install_copy(&directory, env!("CARGO_BIN_EXE_svka-parsed"));
    let helper = Path::new(env!("CARGO_BIN_EXE_svkad")).with_file_name("svka-capture.exe");
    install_copy(&directory, &helper.to_string_lossy());
    let _ = run(&installed.daemon, &["uninstall"]);
    let _ = run(&installed.collector, &["uninstall"]);
    let (ok, text) = run(&installed.collector, &["install", "--demand"]);
    assert!(ok, "collector install: {text}");
    let journal = journal_directory();
    let _ = std::fs::remove_dir_all(&journal);
    let _ = std::fs::remove_dir_all(capture_directory());
    let (ok, text) = run(
        &installed.daemon,
        &[
            "install",
            "--demand",
            "--journal",
            &journal.to_string_lossy(),
            "--capture",
            &capture_directory().to_string_lossy(),
            "--capture-max-gib",
            "1",
        ],
    );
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

fn cli_check() -> Value {
    let cli = Path::new(env!("CARGO_BIN_EXE_svkad")).with_file_name("svka.exe");
    if !cli.exists() {
        return json!({"skipped": "svka.exe was not built alongside the services"});
    }
    let (status_ok, status_text) = run(&cli, &["daemon", "status"]);
    let (flows_ok, flows_text) = run(&cli, &["daemon", "flows", "--json"]);
    let (tables_ok, tables_text) = run(&cli, &["daemon", "tables"]);
    let (mitm_ok, mitm_text) = run(&cli, &["daemon", "mitm", "--json"]);
    assert!(
        mitm_ok
            && serde_json::from_str::<Value>(&mitm_text).is_ok_and(|value| value["arp"].is_array()),
        "{mitm_text}"
    );
    assert!(status_ok && status_text.contains("level:"), "{status_text}");
    assert!(
        flows_ok
            && serde_json::from_str::<Value>(&flows_text)
                .is_ok_and(|value| value["open"].is_array()),
        "{flows_text}"
    );
    assert!(tables_ok && tables_text.contains("routes"), "{tables_text}");
    let (capture_ok, capture_text) = run(&cli, &["daemon", "capture"]);
    assert!(
        capture_ok && capture_text.contains("segments") && status_text.contains("capture store:"),
        "{capture_text}\n{status_text}"
    );
    let (purge_ok, purge_text) = run(&cli, &["daemon", "capture", "purge"]);
    assert!(
        purge_ok && purge_text.contains("was reopened") && purge_text.contains("was journaled"),
        "{purge_text}"
    );
    json!({"status": status_text, "tables": tables_text, "mitm": mitm_text, "capture": capture_text, "purge": purge_text})
}

fn sample(pid: u32) -> (u64, f64) {
    let script = format!(
        "$p = Get-Process -Id {pid}; \"$($p.WorkingSet64) $($p.TotalProcessorTime.TotalSeconds)\""
    );
    let (_, text) = run(
        Path::new("powershell.exe"),
        &["-NoProfile", "-NonInteractive", "-Command", &script],
    );
    let mut parts = text.split_whitespace();
    let memory = parts
        .next()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let cpu = parts
        .next()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0.0);
    (memory, cpu)
}

fn window(pids: [u32; 2], seconds: u64, load: bool) -> Value {
    let before = pids.map(sample);
    let started = Instant::now();
    let mut peaks = [before[0].0, before[1].0];
    if load {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming().flatten() {
                held.push(stream);
                if held.len() > 400 {
                    held.remove(0);
                }
            }
        });
        let mut open: std::collections::VecDeque<std::net::TcpStream> =
            std::collections::VecDeque::new();
        for _ in 0..300 {
            if let Ok(stream) = std::net::TcpStream::connect(address) {
                open.push_back(stream);
            }
        }
        while started.elapsed() < Duration::from_secs(seconds) {
            open.pop_front();
            if let Ok(stream) = std::net::TcpStream::connect(address) {
                open.push_back(stream);
            }
            std::thread::sleep(Duration::from_millis(33));
            if started.elapsed().as_millis() % 2000 < 40 {
                for (index, pid) in pids.iter().enumerate() {
                    peaks[index] = peaks[index].max(sample(*pid).0);
                }
            }
        }
    } else {
        std::thread::sleep(Duration::from_secs(seconds));
    }
    let after = pids.map(sample);
    let elapsed = started.elapsed().as_secs_f64();
    let names = ["svka-collectord", "svkad"];
    let mut report = serde_json::Map::new();
    for index in 0..2 {
        peaks[index] = peaks[index].max(after[index].0);
        report.insert(
            names[index].to_owned(),
            json!({
                "cpu_percent_of_one_core": ((after[index].1 - before[index].1) / elapsed * 100.0 * 1000.0).round() / 1000.0,
                "working_set_mib_end": after[index].0 / 1_048_576,
                "working_set_mib_peak": peaks[index] / 1_048_576,
            }),
        );
    }
    Value::Object(report)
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
    let pids = [
        service_pid(COLLECTOR_SERVICE).expect("collector pid"),
        service_pid(DAEMON_SERVICE).expect("daemon pid"),
    ];
    let idle = window(pids, 20, false);
    let browse = window(pids, 20, true);
    let after_load = status().unwrap_or(Value::Null);
    std::fs::write(
        capture.join("services-resources.json"),
        serde_json::to_string_pretty(&json!({
            "benchmark": "B-E2E-01 on a GitHub hosted runner, not reference hardware",
            "idle": idle,
            "loopback_browse_like": browse,
            "status_after_load": after_load,
        }))
        .expect("resources"),
    )
    .expect("write resources");
    std::fs::write(
        capture.join("services-full-visibility.json"),
        serde_json::to_string_pretty(&json!({"configuration": configuration, "status": elevated}))
            .expect("report"),
    )
    .expect("write report");
    elevated
}

fn packet_capture_check(installed: &Installed) -> Value {
    let capture_reported = wait_for(
        "the collector reporting packet capture",
        Duration::from_secs(30),
        |value| {
            value["health"]["collector"]["limitations"]
                .as_array()
                .is_some_and(|list| list.iter().any(|item| item["source"] == "packet_capture"))
                || value["health"]["collector"]["packets_relayed"]
                    .as_u64()
                    .unwrap_or(0)
                    > 0
        },
    );
    let parser_acl = Command::new("icacls")
        .arg(installed.daemon.parent().expect("install directory"))
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default();
    let parser_sid =
        svka_daemon::appcontainer_sid(svka_daemon::worker::WORKER_CONTAINER).expect("parser sid");
    json!({
        "limitations": capture_reported["health"]["collector"]["limitations"],
        "relayed": capture_reported["health"]["collector"]["packets_relayed"],
        "dropped": capture_reported["health"]["collector"]["packets_dropped"],
        "daemon": capture_reported["packets"],
        "parser_sid_granted": parser_acl.contains(&parser_sid),
        "store": capture_reported["capture"],
        "store_key_written": capture_directory().join(svka_capture::KEY_FILE).exists(),
        "store_acl": Command::new("icacls")
            .arg(capture_directory())
            .output()
            .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
            .unwrap_or_default(),
    })
}

fn check_packet_capture(packet_capture: &Value, report: &Value) {
    assert!(packet_capture["daemon"].is_object(), "{report}");
    assert_eq!(packet_capture["parser_sid_granted"], true, "{report}");
    assert_eq!(
        packet_capture["store"]["state"]["enabled"], true,
        "{report}"
    );
    assert!(
        packet_capture["store"]["state"]["error"].is_null(),
        "{report}"
    );
    assert_eq!(packet_capture["store_key_written"], true, "{report}");
    assert!(
        packet_capture["store_acl"]
            .as_str()
            .is_some_and(|acl| acl.contains("svkad")),
        "{report}"
    );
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
    let packet_capture = packet_capture_check(&installed);
    let journal_acl = Command::new("icacls")
        .arg(journal_directory())
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default();
    let secret_written = journal_directory().join("secret").exists();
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
    let cli = cli_check();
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
        "cli": cli,
        "admin_connect_to_collector_pipe": refused_code,
        "collector_pids": [first_pid, second_pid, third_pid],
        "degraded": degraded,
        "reconnected": reconnected,
        "killed": killed,
        "recovered": recovered,
        "journal_acl": journal_acl,
        "journal_secret_written": secret_written,
        "packet_capture": packet_capture,
    });
    std::fs::write(
        capture.join("services-check.json"),
        serde_json::to_string_pretty(&report).expect("report"),
    )
    .expect("write report");
    assert!(running["journal"].is_object(), "{report}");
    assert!(running["journal_error"].is_null(), "{report}");
    assert_eq!(running["journal"]["write_failures"], 0, "{report}");
    assert!(secret_written, "{report}");
    assert!(journal_acl.contains("svkad"), "{report}");
    check_packet_capture(&packet_capture, &report);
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
    let _ = std::fs::remove_dir_all(journal_directory());
    let _ = std::fs::remove_dir_all(capture_directory());
    let gone = status();
    assert!(
        gone.is_err(),
        "svkad still answers after uninstall: {gone:?}"
    );
}

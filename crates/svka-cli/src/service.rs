use std::fmt::Write as _;
use std::process::ExitCode;

use serde_json::Value;
use svka_state::flows::FlowReport;

const METHODS: [&str; 4] = ["status", "tables", "flows", "mitm"];

#[cfg(windows)]
fn ask(method: &str) -> Result<Value, String> {
    svka_daemon::daemon::request(
        method,
        std::time::Duration::from_secs(3),
        &svka_ipc::PeerCheck::Service(svka_ipc::DAEMON_SERVICE.to_owned()),
    )
}

#[cfg(not(windows))]
fn ask(_method: &str) -> Result<Value, String> {
    Err(
        "svka daemon talks to the Windows svkad service; the Linux daemon arrives at M11"
            .to_owned(),
    )
}

fn text(value: &Value) -> String {
    value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned)
}

pub fn render_status(status: &Value) -> String {
    let mut output = String::new();
    let health = &status["health"];
    let _ = writeln!(output, "level: {}", text(&status["level"]));
    let _ = writeln!(
        output,
        "collector: {}, {} connections, {} disconnects, {} failed attempts",
        if health["collector_connected"] == true {
            "connected"
        } else {
            "not connected"
        },
        health["connections"],
        health["disconnects"],
        health["connect_failures"]
    );
    if let Some(collector) = health["collector"].as_object() {
        let _ = writeln!(
            output,
            "collector account {}, {} events sent, {} dropped, {} trace events discarded while no daemon was connected",
            text(&collector["account"]),
            collector["events_sent"],
            collector["events_dropped"],
            collector["trace_events_discarded_while_disconnected"]
        );
    }
    let _ = writeln!(
        output,
        "events received: {} in {} batches; stream problems: {}",
        health["events_received"], health["batches_received"], status["stream_problems"]
    );
    let _ = writeln!(
        output,
        "flows: {} open, {} closed",
        status["flows"]["open"], status["flows"]["closed"]
    );
    if !health["last_error"].is_null() {
        let _ = writeln!(output, "last error: {}", text(&health["last_error"]));
    }
    for limitation in status["limitations"].as_array().into_iter().flatten() {
        let _ = writeln!(
            output,
            "visibility limitation ({}): {}",
            text(&limitation["source"]),
            text(&limitation["reason"])
        );
    }
    output
}

fn render_tables(tables: &Value) -> String {
    let rows: Vec<Vec<String>> = tables["tables"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, table)| {
            vec![
                name.clone(),
                table["rows"].to_string(),
                table["counts"]["added"].to_string(),
                table["counts"]["changed"].to_string(),
                table["counts"]["removed"].to_string(),
                table["counts"]["resyncs"].to_string(),
            ]
        })
        .collect();
    let mut output = format!(
        "{} events, {} connection events, {} DNS events, {} process starts, {} process exits\n",
        tables["events"],
        tables["connection_events"],
        tables["dns_events"],
        tables["process_starts"],
        tables["process_exits"]
    );
    output.push_str(&crate::render::table(
        &["table", "rows", "added", "changed", "removed", "resyncs"],
        &rows,
    ));
    output
}

pub fn command(positional: &[String], json: bool) -> ExitCode {
    let method = positional.first().map_or("status", String::as_str);
    if !METHODS.contains(&method) {
        eprintln!("svka daemon {method}: use one of {}", METHODS.join(", "));
        return ExitCode::from(64);
    }
    let value = match ask(method) {
        Ok(value) => value,
        Err(reason) => {
            eprintln!("{reason}");
            return ExitCode::from(69);
        }
    };
    if json {
        return crate::emit_json(&value);
    }
    let rendered = match method {
        "status" => render_status(&value),
        "tables" => render_tables(&value),
        "mitm" => match serde_json::from_value::<svka_analyze::mitm::MitmReport>(value) {
            Ok(report) => crate::mitm::render(
                &report,
                report.counters.frames,
                &std::collections::BTreeMap::new(),
            ),
            Err(error) => {
                eprintln!("svkad sent a mitm report this svka cannot read: {error}");
                return ExitCode::from(65);
            }
        },
        _ => match serde_json::from_value::<FlowReport>(value) {
            Ok(report) => crate::flows::render(&report),
            Err(error) => {
                eprintln!("svkad sent flows this svka cannot read: {error}");
                return ExitCode::from(65);
            }
        },
    };
    print!("{rendered}");
    ExitCode::SUCCESS
}

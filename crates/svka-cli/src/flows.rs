use std::fmt::Write as _;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use svka_model::{Direction, NetworkFlow};
use svka_state::flows::{FlowLimits, FlowReport, reconstruct};

fn direction(flow: &NetworkFlow) -> &'static str {
    match flow.direction {
        Direction::Outbound => "out",
        Direction::Inbound => "in",
        Direction::Unknown => "?",
    }
}

fn endpoint(address: std::net::IpAddr, port: u16) -> String {
    if address.is_ipv6() {
        format!("[{address}]:{port}")
    } else {
        format!("{address}:{port}")
    }
}

fn process(flow: &NetworkFlow) -> String {
    flow.attribution.candidates.first().map_or_else(
        || "unknown start".to_owned(),
        |identity| identity.pid.to_string(),
    )
}

fn seconds(flow: &NetworkFlow) -> String {
    let end = flow.closed_at.unwrap_or(flow.last_seen);
    let elapsed = end
        .monotonic_ns
        .saturating_sub(flow.first_seen.monotonic_ns);
    format!("{:.3}", Duration::from_nanos(elapsed).as_secs_f64())
}

pub fn render(report: &FlowReport) -> String {
    let mut output = String::new();
    let counters = &report.counters;
    let _ = writeln!(
        output,
        "{} open, {} closed, {} reused tuples, {} disconnects with no open flow, {} undecodable events",
        report.open.len(),
        report.closed.len(),
        counters.reused_tuples,
        counters.disconnects_without_open,
        counters.undecodable
    );
    let evicted = counters.evicted_open
        + counters.evicted_closed
        + counters.evicted_names
        + counters.evicted_processes;
    if evicted > 0 {
        let _ = writeln!(
            output,
            "visibility limitation: capacity limits dropped {} open flows, {} closed flows, {} DNS names, {} process identities",
            counters.evicted_open,
            counters.evicted_closed,
            counters.evicted_names,
            counters.evicted_processes
        );
    }
    let rows: Vec<Vec<String>> = report
        .open
        .iter()
        .map(|flow| (flow, "open"))
        .chain(report.closed.iter().map(|flow| (flow, "closed")))
        .map(|(flow, state)| {
            vec![
                state.to_owned(),
                direction(flow).to_owned(),
                endpoint(flow.key.local_address, flow.key.local_port),
                endpoint(flow.key.remote_address, flow.key.remote_port),
                flow.server_name.clone().unwrap_or_default(),
                process(flow),
                seconds(flow),
            ]
        })
        .collect();
    output.push_str(&crate::render::table(
        &["state", "dir", "local", "remote", "name", "pid", "seconds"],
        &rows,
    ));
    output
}

pub fn command(path: &Path, json: bool) -> ExitCode {
    let (events, errors) = match crate::monitor::read_events(path) {
        Ok(result) => result,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(66);
        }
    };
    let report = reconstruct(&events, FlowLimits::default());
    if json {
        let Ok(value) = serde_json::to_value(&report) else {
            return ExitCode::from(70);
        };
        let printed = crate::emit_json(&value);
        if printed != ExitCode::SUCCESS {
            return printed;
        }
    } else {
        print!("{}", render(&report));
    }
    for error in &errors {
        eprintln!("{error}");
    }
    if errors.is_empty() && report.counters.undecodable == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(65)
    }
}

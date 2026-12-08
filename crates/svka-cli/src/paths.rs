use std::fmt::Write;
use std::net::IpAddr;

use serde::Serialize;
use svka_analyze::path::{InterfaceState, PathDecision, RouteEntry, Selected, decide};
use svka_collect_windows::{Family, HostSnapshot, KernelRoute};

#[derive(Serialize)]
pub struct PathReport {
    pub destination: IpAddr,
    pub model: PathDecision,
    pub kernel: Option<KernelOutcome>,
    pub agreement: Option<bool>,
}

#[derive(Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum KernelOutcome {
    Route(KernelRoute),
    Failed { error_code: u32 },
}

#[must_use]
pub fn routes(snapshot: &HostSnapshot) -> Vec<RouteEntry> {
    snapshot
        .routes
        .iter()
        .map(|route| RouteEntry {
            destination: route.destination,
            prefix_length: route.prefix_length,
            next_hop: route.next_hop,
            if_index: route.if_index,
            metric: route.metric,
            loopback: route.loopback,
        })
        .collect()
}

#[must_use]
pub fn interfaces(snapshot: &HostSnapshot) -> Vec<InterfaceState> {
    snapshot
        .interface_metrics
        .iter()
        .map(|metric| InterfaceState {
            if_index: metric.if_index,
            ipv4: metric.family == Family::Ipv4,
            metric: metric.metric,
            connected: metric.connected,
        })
        .collect()
}

fn matches_kernel(selected: &Selected, kernel: &KernelRoute) -> bool {
    let kernel_next_hop = (!kernel.next_hop.is_unspecified()).then_some(kernel.next_hop);
    selected.if_index == kernel.if_index
        && selected.next_hop == kernel_next_hop
        && selected.prefix_length == kernel.prefix_length
}

#[must_use]
pub fn agrees(model: &PathDecision, kernel: &KernelOutcome) -> Option<bool> {
    match (model, kernel) {
        (PathDecision::Route(selected), KernelOutcome::Route(route)) => {
            Some(matches_kernel(selected, route))
        }
        (PathDecision::Ambiguous { candidates }, KernelOutcome::Route(route)) => Some(
            candidates
                .iter()
                .any(|candidate| matches_kernel(candidate, route)),
        ),
        (PathDecision::NoRoute | PathDecision::Unroutable { .. }, KernelOutcome::Failed { .. }) => {
            Some(true)
        }
        (PathDecision::NoRoute | PathDecision::Unroutable { .. }, KernelOutcome::Route(_))
        | (PathDecision::Route(_) | PathDecision::Ambiguous { .. }, KernelOutcome::Failed { .. }) => {
            Some(false)
        }
        (PathDecision::Unknown { .. }, _) => None,
    }
}

#[must_use]
pub fn report(snapshot: &HostSnapshot, destination: IpAddr, live: bool) -> PathReport {
    let model = decide(&destination, &routes(snapshot), &interfaces(snapshot));
    let kernel = live.then(|| match svka_collect_windows::best_route(&destination) {
        Ok(route) => KernelOutcome::Route(route),
        Err(error_code) => KernelOutcome::Failed { error_code },
    });
    let agreement = kernel.as_ref().and_then(|kernel| agrees(&model, kernel));
    PathReport {
        destination,
        model,
        kernel,
        agreement,
    }
}

fn interface_name(snapshot: &HostSnapshot, if_index: u32) -> String {
    snapshot
        .adapters
        .iter()
        .find(|adapter| adapter.if_index == if_index || adapter.ipv6_if_index == if_index)
        .map_or_else(
            || format!("interface {if_index}"),
            |adapter| format!("{} (interface {if_index})", adapter.friendly_name),
        )
}

fn describe(snapshot: &HostSnapshot, selected: &Selected) -> String {
    let via = selected.next_hop.map_or_else(
        || "directly on the link".to_owned(),
        |hop| format!("via {hop}"),
    );
    format!(
        "{}/{} out {} {via}, metric {} route + {} interface = {}{}",
        selected.destination,
        selected.prefix_length,
        interface_name(snapshot, selected.if_index),
        selected.route_metric,
        selected.interface_metric,
        selected.effective_metric(),
        if selected.loopback {
            ", delivered locally"
        } else {
            ""
        }
    )
}

#[must_use]
pub fn render(snapshot: &HostSnapshot, report: &PathReport) -> String {
    let mut output = String::new();
    let _ = writeln!(output, "destination  {}", report.destination);
    match &report.model {
        PathDecision::Route(selected) => {
            let _ = writeln!(output, "model        {}", describe(snapshot, selected));
        }
        PathDecision::Ambiguous { candidates } => {
            let _ = writeln!(
                output,
                "model        {} equal-cost routes, Windows chooses among them per connection",
                candidates.len()
            );
            for candidate in candidates {
                let _ = writeln!(output, "             {}", describe(snapshot, candidate));
            }
        }
        PathDecision::NoRoute => {
            output.push_str("model        no route, traffic to this address fails\n");
        }
        PathDecision::Unroutable { reason } => {
            let _ = writeln!(output, "model        unroutable, {reason}");
        }
        PathDecision::Unknown { reason } => {
            let _ = writeln!(output, "model        unknown, {reason}");
        }
    }
    match &report.kernel {
        None => output.push_str("kernel       not queried for a recorded snapshot\n"),
        Some(KernelOutcome::Route(route)) => {
            let _ = writeln!(
                output,
                "kernel       {}/{} out {} via {}{}",
                route.destination,
                route.prefix_length,
                interface_name(snapshot, route.if_index),
                route.next_hop,
                route
                    .source_address
                    .map_or_else(String::new, |source| format!(", source {source}"))
            );
        }
        Some(KernelOutcome::Failed { error_code }) => {
            let _ = writeln!(output, "kernel       no route, Windows error {error_code}");
        }
    }
    let verdict = match report.agreement {
        Some(true) => "model and kernel agree",
        Some(false) => "model and kernel disagree; this is a model defect worth reporting",
        None => "no comparison",
    };
    let _ = writeln!(output, "{verdict}");
    output
}

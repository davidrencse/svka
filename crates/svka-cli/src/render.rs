use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::IpAddr;

use crate::exposure;

use svka_analyze::surface::Reachability;
use svka_collect_windows::{
    Family, FirewallAction, HostSnapshot, ProcessAccess, ProcessRecord, RuleDirection, TcpState,
    WfpState,
};

#[must_use]
pub fn unix_ns(timestamp_ns: u64) -> String {
    let unix_ms = timestamp_ns / 1_000_000;
    let (year, month, day) = svka_journal::civil_date(unix_ms);
    let seconds_of_day = (unix_ms / 1_000) % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        seconds_of_day / 3_600,
        seconds_of_day / 60 % 60,
        seconds_of_day % 60
    )
}

pub fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers
        .iter()
        .map(|header| header.chars().count())
        .collect();
    for row in rows {
        for (index, cell) in row.iter().enumerate() {
            if let Some(width) = widths.get_mut(index) {
                *width = (*width).max(cell.chars().count());
            }
        }
    }
    let mut output = String::new();
    let line = |cells: Vec<String>, output: &mut String| {
        let last = cells.len().saturating_sub(1);
        for (index, cell) in cells.into_iter().enumerate() {
            if index == last {
                output.push_str(&cell);
            } else {
                let _ = write!(output, "{cell:<width$}  ", width = widths[index]);
            }
        }
        output.push('\n');
    };
    line(
        headers.iter().map(|header| (*header).to_owned()).collect(),
        &mut output,
    );
    for row in rows {
        line(row.clone(), &mut output);
    }
    output
}

fn endpoint(address: &IpAddr, port: u16) -> String {
    match address {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    }
}

fn process_index(snapshot: &HostSnapshot) -> BTreeMap<u32, &ProcessRecord> {
    snapshot
        .processes
        .iter()
        .map(|record| (record.pid, record))
        .collect()
}

fn program(processes: &BTreeMap<u32, &ProcessRecord>, pid: u32) -> String {
    match processes.get(&pid) {
        Some(record) if !record.executable_name.is_empty() => record.executable_name.clone(),
        Some(record) if record.access == ProcessAccess::Exited => "(exited)".to_owned(),
        _ if pid == 0 => "(idle)".to_owned(),
        _ => "(unknown)".to_owned(),
    }
}

fn oper_status(value: i32) -> &'static str {
    match value {
        1 => "up",
        2 => "down",
        3 => "testing",
        5 => "dormant",
        6 => "not_present",
        7 => "lower_layer_down",
        _ => "unknown",
    }
}

fn join<T: ToString>(items: &[T]) -> String {
    if items.is_empty() {
        "-".to_owned()
    } else {
        items
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

pub fn interfaces(snapshot: &HostSnapshot) -> String {
    let rows: Vec<Vec<String>> = snapshot
        .adapters
        .iter()
        .map(|adapter| {
            let addresses: Vec<String> = adapter
                .unicast
                .iter()
                .map(|unicast| format!("{}/{}", unicast.address, unicast.prefix_length))
                .collect();
            vec![
                adapter.if_index.to_string(),
                adapter.friendly_name.clone(),
                oper_status(adapter.oper_status).to_owned(),
                join(&adapter.gateways),
                join(&adapter.dns_servers),
                join(&addresses),
            ]
        })
        .collect();
    table(
        &[
            "index",
            "name",
            "state",
            "gateways",
            "dns servers",
            "addresses",
        ],
        &rows,
    )
}

pub fn routes(snapshot: &HostSnapshot) -> String {
    let interface_metric: BTreeMap<(u32, Family), u32> = snapshot
        .interface_metrics
        .iter()
        .map(|metric| ((metric.if_index, metric.family), metric.metric))
        .collect();
    let names: BTreeMap<u32, &str> = snapshot
        .adapters
        .iter()
        .map(|adapter| (adapter.if_index, adapter.friendly_name.as_str()))
        .collect();
    let mut rows: Vec<(u32, Vec<String>)> = snapshot
        .routes
        .iter()
        .filter(|route| !route.loopback)
        .map(|route| {
            let added = interface_metric
                .get(&(route.if_index, route.family))
                .copied();
            let effective = added.map(|metric| metric.saturating_add(route.metric));
            (
                effective.unwrap_or(u32::MAX),
                vec![
                    format!("{}/{}", route.destination, route.prefix_length),
                    route.next_hop.to_string(),
                    names
                        .get(&route.if_index)
                        .map_or_else(|| route.if_index.to_string(), |name| (*name).to_owned()),
                    route.metric.to_string(),
                    effective.map_or_else(|| "unknown".to_owned(), |value| value.to_string()),
                ],
            )
        })
        .collect();
    rows.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    let rows: Vec<Vec<String>> = rows.into_iter().map(|(_, row)| row).collect();
    table(
        &[
            "destination",
            "next hop",
            "interface",
            "route metric",
            "effective metric",
        ],
        &rows,
    )
}

pub fn neighbors(snapshot: &HostSnapshot) -> String {
    let rows: Vec<Vec<String>> = snapshot
        .neighbors
        .iter()
        .filter(|neighbor| {
            !neighbor.physical_address.is_empty()
                && neighbor.physical_address != "00-00-00-00-00-00"
        })
        .map(|neighbor| {
            vec![
                neighbor.if_index.to_string(),
                neighbor.address.to_string(),
                neighbor.physical_address.clone(),
                format!("{:?}", neighbor.state).to_lowercase(),
                if neighbor.is_router {
                    "yes".to_owned()
                } else {
                    "no".to_owned()
                },
            ]
        })
        .collect();
    table(
        &["index", "address", "hardware address", "state", "router"],
        &rows,
    )
}

pub fn connections(snapshot: &HostSnapshot) -> String {
    let processes = process_index(snapshot);
    let rows: Vec<Vec<String>> = snapshot
        .tcp
        .iter()
        .filter(|entry| !matches!(entry.state, TcpState::Listen))
        .map(|entry| {
            vec![
                program(&processes, entry.pid),
                entry.pid.to_string(),
                format!("{:?}", entry.state).to_lowercase(),
                endpoint(&entry.local_address, entry.local_port),
                endpoint(&entry.remote_address, entry.remote_port),
            ]
        })
        .collect();
    table(&["program", "pid", "state", "local", "remote"], &rows)
}

fn verdict_text(verdicts: &[(String, Reachability)]) -> String {
    let short = |verdict: &Reachability| {
        let text = verdict.summary();
        if text.chars().count() > 70 {
            let cut: String = text.chars().take(67).collect();
            format!("{cut}...")
        } else {
            text
        }
    };
    match verdicts {
        [] => "unknown: no connected interface".to_owned(),
        [(_, verdict)] => short(verdict),
        [(_, first), rest @ ..] if rest.iter().all(|(_, verdict)| verdict == first) => short(first),
        _ => verdicts
            .iter()
            .map(|(profile, verdict)| format!("{profile}: {}", short(verdict)))
            .collect::<Vec<_>>()
            .join(" | "),
    }
}

pub fn listening(snapshot: &HostSnapshot) -> String {
    let processes = process_index(snapshot);
    let mut exposures = exposure::listeners(snapshot);
    exposures.sort_by_key(|item| {
        (
            !item.verdicts.iter().any(|(_, verdict)| verdict.is_open()),
            item.listener.port,
        )
    });
    let rows: Vec<Vec<String>> = exposures
        .iter()
        .map(|item| {
            vec![
                format!("{:?}", item.transport).to_lowercase(),
                endpoint(&item.listener.address, item.listener.port),
                program(&processes, item.pid),
                item.pid.to_string(),
                verdict_text(&item.verdicts),
            ]
        })
        .collect();
    let open = exposures
        .iter()
        .filter(|item| item.verdicts.iter().any(|(_, verdict)| verdict.is_open()))
        .count();
    let interfaces: Vec<String> = exposure::ingress_points(snapshot)
        .into_iter()
        .map(|point| point.label)
        .collect();
    let mut output = table(
        &[
            "protocol",
            "bound to",
            "program",
            "pid",
            "inbound from other devices",
        ],
        &rows,
    );
    let _ = writeln!(
        output,
        "\n{open} of {} listening sockets accept inbound traffic from other devices on connected interfaces: {}",
        exposures.len(),
        join(&interfaces)
    );
    output.push_str("firewall evaluation covers Windows Defender Firewall rules only; third-party filters and router port forwarding are not modeled\n");
    output
}

pub fn firewall(snapshot: &HostSnapshot) -> String {
    let state = &snapshot.configuration.firewall;
    let rows: Vec<Vec<String>> = state
        .profiles
        .iter()
        .map(|profile| {
            vec![
                format!("{:?}", profile.profile).to_lowercase(),
                yes_no(profile.active),
                yes_no(profile.enabled),
                yes_no(profile.block_all_inbound),
                format!("{:?}", profile.default_inbound).to_lowercase(),
                format!("{:?}", profile.default_outbound).to_lowercase(),
            ]
        })
        .collect();
    let mut output = table(
        &[
            "profile",
            "active",
            "enabled",
            "block all inbound",
            "default inbound",
            "default outbound",
        ],
        &rows,
    );
    let enabled: Vec<_> = state.rules.iter().filter(|rule| rule.enabled).collect();
    let inbound_allow = enabled
        .iter()
        .filter(|rule| {
            rule.direction == RuleDirection::Inbound && rule.action == FirewallAction::Allow
        })
        .count();
    let _ = writeln!(
        output,
        "\n{} rules, {} enabled, {} enabled inbound allow rules",
        state.rules.len(),
        enabled.len(),
        inbound_allow
    );
    for error in &state.errors {
        let _ = writeln!(output, "visibility: firewall {error}");
    }
    output.push_str(&wfp(&state.wfp));
    output
}

#[must_use]
pub fn wfp(state: &WfpState) -> String {
    let mut output = String::new();
    match state {
        WfpState::NotCollected => {
            let _ = writeln!(output, "filtering platform: not recorded in this snapshot");
        }
        WfpState::NeedsElevation => {
            let _ = writeln!(
                output,
                "visibility: filtering platform filters need administrator rights, so filters added by other software such as VPN clients and security products are not known"
            );
        }
        WfpState::Failed { stage, code } => {
            let _ = writeln!(
                output,
                "visibility: filtering platform {stage} failed with Windows error {code}"
            );
        }
        WfpState::Collected(inventory) => {
            let other = inventory.other_provider_filters();
            let documented = inventory
                .filters
                .saturating_sub(inventory.unattributed_filters)
                .saturating_sub(other);
            let _ = writeln!(
                output,
                "filtering platform: {} filters, {documented} from documented Windows providers, {} without a provider, {other} from other providers",
                inventory.filters, inventory.unattributed_filters
            );
            for provider in inventory
                .other_providers()
                .filter(|provider| provider.filters > 0)
            {
                let name = if provider.name.is_empty() {
                    provider.key.as_str()
                } else {
                    provider.name.as_str()
                };
                let _ = writeln!(
                    output,
                    "  provider {name} {{{}}}: {} filters",
                    provider.key, provider.filters
                );
            }
            if other > 0 || inventory.unattributed_filters > 0 {
                let _ = writeln!(
                    output,
                    "  svka models Windows Defender Firewall rules only; filters from other providers and filters without a provider are outside its verdicts"
                );
            }
        }
    }
    output
}

pub fn dns(snapshot: &HostSnapshot) -> String {
    let resolver = &snapshot.configuration.resolver;
    let rows: Vec<Vec<String>> = snapshot
        .adapters
        .iter()
        .filter(|adapter| adapter.oper_status == 1 && !adapter.dns_servers.is_empty())
        .map(|adapter| {
            let encrypted: Vec<String> = adapter
                .dns_servers
                .iter()
                .map(|server| {
                    let text = server.to_string();
                    let configured = resolver.doh_interface_servers.iter().any(|entry| {
                        entry.server == text
                            && adapter
                                .adapter_name
                                .eq_ignore_ascii_case(&entry.interface_guid)
                    });
                    let known = resolver
                        .doh_known_servers
                        .iter()
                        .any(|entry| entry.server == text);
                    match (configured, known) {
                        (true, _) => format!("{text} (DoH configured)"),
                        (false, true) => format!("{text} (DoH capable, not configured)"),
                        _ => format!("{text} (plaintext)"),
                    }
                })
                .collect();
            vec![adapter.friendly_name.clone(), encrypted.join(", ")]
        })
        .collect();
    let mut output = table(&["adapter", "dns servers"], &rows);
    let _ = writeln!(
        output,
        "\nname resolution policy rules: {}",
        resolver.nrpt_rules.len()
    );
    for rule in &resolver.nrpt_rules {
        let _ = writeln!(
            output,
            "  {:?} {} -> {}",
            rule.source,
            rule.namespaces.join(" "),
            if rule.servers.is_empty() {
                "-"
            } else {
                &rule.servers
            }
        );
    }
    if let Some(policy) = resolver.doh_policy {
        let _ = writeln!(output, "DNS over HTTPS group policy value: {policy}");
    }
    output.push_str(
        "plaintext DNS reveals every name you look up to the network and resolver operator\n",
    );
    output
}

pub fn proxy(snapshot: &HostSnapshot) -> String {
    let proxy = &snapshot.configuration.proxy;
    let value = |text: &str| {
        if text.is_empty() {
            "-".to_owned()
        } else {
            text.to_owned()
        }
    };
    let rows = vec![
        vec![
            "user automatic detection (WPAD)".to_owned(),
            yes_no(proxy.user_auto_detect),
        ],
        vec![
            "user automatic configuration script".to_owned(),
            value(&proxy.user_auto_config_url),
        ],
        vec!["user proxy".to_owned(), value(&proxy.user_proxy)],
        vec!["user bypass list".to_owned(), value(&proxy.user_bypass)],
        vec![
            "system WinHTTP proxy".to_owned(),
            value(&proxy.winhttp_proxy),
        ],
    ];
    let mut output = table(&["setting", "value"], &rows);
    if proxy.user_auto_detect {
        output.push_str("automatic proxy detection lets a device on the local network offer a proxy configuration\n");
    }
    for error in &proxy.errors {
        let _ = writeln!(output, "visibility: proxy {error}");
    }
    output
}

pub fn hosts(snapshot: &HostSnapshot) -> String {
    let file = &snapshot.configuration.hosts;
    let rows: Vec<Vec<String>> = file
        .entries
        .iter()
        .map(|entry| {
            vec![
                entry.line.to_string(),
                entry.address.clone(),
                entry.names.join(" "),
            ]
        })
        .collect();
    let mut output = table(&["line", "address", "names"], &rows);
    let _ = writeln!(output, "\n{} entries in {}", file.entries.len(), file.path);
    if let Some(error) = &file.error {
        let _ = writeln!(output, "visibility: hosts file unreadable: {error}");
    }
    output
}

fn yes_no(value: bool) -> String {
    if value {
        "yes".to_owned()
    } else {
        "no".to_owned()
    }
}

pub fn processes(snapshot: &HostSnapshot) -> String {
    let mut socket_counts: BTreeMap<u32, usize> = BTreeMap::new();
    for pid in snapshot
        .tcp
        .iter()
        .map(|entry| entry.pid)
        .chain(snapshot.udp.iter().map(|entry| entry.pid))
    {
        *socket_counts.entry(pid).or_default() += 1;
    }
    let rows: Vec<Vec<String>> = snapshot
        .processes
        .iter()
        .filter_map(|record| {
            let count = socket_counts.get(&record.pid)?;
            Some(vec![
                record.pid.to_string(),
                record.executable_name.clone(),
                count.to_string(),
                format!("{:?}", record.access).to_lowercase(),
                record.image_path.clone().unwrap_or_else(|| "-".to_owned()),
            ])
        })
        .collect();
    table(&["pid", "program", "sockets", "inspection", "path"], &rows)
}

pub fn limitations(snapshot: &HostSnapshot) -> String {
    let mut output = String::new();
    let owners: std::collections::BTreeSet<u32> = snapshot
        .tcp
        .iter()
        .map(|entry| entry.pid)
        .chain(snapshot.udp.iter().map(|entry| entry.pid))
        .collect();
    let denied = snapshot
        .processes
        .iter()
        .filter(|record| owners.contains(&record.pid))
        .filter(|record| {
            matches!(
                record.access,
                ProcessAccess::Denied | ProcessAccess::Partial
            )
        })
        .count();
    if denied > 0 {
        let _ = writeln!(
            output,
            "\nvisibility: {denied} programs with network sockets could not be fully inspected without administrator rights; their sockets are still listed"
        );
    }
    for failure in &snapshot.failures {
        let _ = writeln!(
            output,
            "visibility: table {} failed with Windows error {}",
            failure.table, failure.error_code
        );
    }
    let _ = writeln!(
        output,
        "collected in {} ms, boot identity from {}",
        snapshot.elapsed_ms, snapshot.boot.boot_id_source
    );
    output
}

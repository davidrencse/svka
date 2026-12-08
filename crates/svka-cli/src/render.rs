use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::IpAddr;

use svka_collect_windows::{Family, HostSnapshot, ProcessAccess, ProcessRecord, TcpState};

fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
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

fn reach(address: &IpAddr) -> &'static str {
    if address.is_loopback() {
        "this pc only"
    } else if address.is_unspecified() {
        "every network this pc joins"
    } else {
        "networks on that address"
    }
}

pub fn listening(snapshot: &HostSnapshot) -> String {
    let processes = process_index(snapshot);
    let mut rows: Vec<Vec<String>> = snapshot
        .tcp
        .iter()
        .filter(|entry| entry.state == TcpState::Listen)
        .map(|entry| {
            vec![
                "tcp".to_owned(),
                endpoint(&entry.local_address, entry.local_port),
                program(&processes, entry.pid),
                entry.pid.to_string(),
                reach(&entry.local_address).to_owned(),
            ]
        })
        .collect();
    rows.extend(snapshot.udp.iter().map(|entry| {
        vec![
            "udp".to_owned(),
            endpoint(&entry.local_address, entry.local_port),
            program(&processes, entry.pid),
            entry.pid.to_string(),
            reach(&entry.local_address).to_owned(),
        ]
    }));
    let mut output = table(
        &["protocol", "bound to", "program", "pid", "reachable from"],
        &rows,
    );
    output.push_str("reachable from describes the bind address only; Windows Defender Firewall may still block inbound traffic\n");
    output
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

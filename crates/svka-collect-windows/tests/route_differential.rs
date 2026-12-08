#![cfg(windows)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;

use svka_analyze::path::{InterfaceState, PathDecision, RouteEntry, Selected, decide};
use svka_collect_windows::{Family, HostSnapshot, KernelRoute, best_route, snapshot};

const DESTINATIONS: usize = 2000;
const FIND_NET_ROUTE_SAMPLE: usize = 100;

fn on_ci() -> bool {
    std::env::var("GITHUB_ACTIONS").is_ok_and(|value| value == "true")
}

struct Generator(u64);

impl Generator {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 11
    }
}

fn inside(prefix: &IpAddr, length: u8, generator: &mut Generator) -> IpAddr {
    match prefix {
        IpAddr::V4(base) => {
            let host_bits = 32 - u32::from(length.min(32));
            let mask = if host_bits == 32 {
                u32::MAX
            } else {
                (1u32 << host_bits) - 1
            };
            let random = u32::try_from(generator.next() & u64::from(u32::MAX)).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from((u32::from(*base) & !mask) | (random & mask)))
        }
        IpAddr::V6(base) => {
            let host_bits = 128 - u32::from(length.min(128));
            let mask = if host_bits == 128 {
                u128::MAX
            } else {
                (1u128 << host_bits) - 1
            };
            let random = (u128::from(generator.next()) << 64) | u128::from(generator.next());
            IpAddr::V6(Ipv6Addr::from(
                (u128::from(*base) & !mask) | (random & mask),
            ))
        }
    }
}

fn eligible(address: &IpAddr) -> bool {
    match address {
        IpAddr::V4(value) => {
            !value.is_multicast() && !value.is_broadcast() && !value.is_unspecified()
        }
        IpAddr::V6(value) => {
            !value.is_multicast() && !value.is_unicast_link_local() && !value.is_unspecified()
        }
    }
}

fn destinations(host: &HostSnapshot) -> Vec<IpAddr> {
    let mut generator = Generator(0x5eed_5eed);
    let prefixes: Vec<(IpAddr, u8)> = host
        .routes
        .iter()
        .map(|route| (route.destination, route.prefix_length))
        .collect();
    let mut output = Vec::new();
    let mut attempts = 0;
    while output.len() < DESTINATIONS && attempts < DESTINATIONS * 20 {
        attempts += 1;
        let candidate = if attempts % 3 == 0 || prefixes.is_empty() {
            let raw = u32::try_from(generator.next() & u64::from(u32::MAX)).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(raw))
        } else {
            let index = usize::try_from(generator.next()).unwrap_or(0) % prefixes.len();
            let (prefix, length) = prefixes[index];
            inside(&prefix, length, &mut generator)
        };
        if eligible(&candidate) {
            output.push(candidate);
        }
    }
    output
}

fn model_inputs(host: &HostSnapshot) -> (Vec<RouteEntry>, Vec<InterfaceState>) {
    let routes = host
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
        .collect();
    let interfaces = host
        .interface_metrics
        .iter()
        .map(|metric| InterfaceState {
            if_index: metric.if_index,
            ipv4: metric.family == Family::Ipv4,
            metric: metric.metric,
            connected: metric.connected,
        })
        .collect();
    (routes, interfaces)
}

fn same(selected: &Selected, kernel: &KernelRoute) -> bool {
    let hop = (!kernel.next_hop.is_unspecified()).then_some(kernel.next_hop);
    selected.if_index == kernel.if_index
        && selected.next_hop == hop
        && selected.prefix_length == kernel.prefix_length
}

fn agrees(model: &PathDecision, kernel: Option<&KernelRoute>) -> Option<bool> {
    match (model, kernel) {
        (PathDecision::Route(selected), Some(route)) => Some(same(selected, route)),
        (PathDecision::Ambiguous { candidates }, Some(route)) => {
            Some(candidates.iter().any(|candidate| same(candidate, route)))
        }
        (PathDecision::NoRoute | PathDecision::Unroutable { .. }, None) => Some(true),
        (PathDecision::Unknown { .. }, _) => None,
        _ => Some(false),
    }
}

fn group(destination: &IpAddr, model: &PathDecision, kernel: Option<&KernelRoute>) -> String {
    let range = match destination {
        IpAddr::V4(value) => format!("{}.0.0.0/8", value.octets()[0]),
        IpAddr::V6(value) => format!("{:x}::/16", value.segments()[0]),
    };
    let model_kind = match model {
        PathDecision::Route(selected) => format!("route /{}", selected.prefix_length),
        PathDecision::Ambiguous { .. } => "ambiguous".to_owned(),
        PathDecision::NoRoute => "no route".to_owned(),
        PathDecision::Unroutable { .. } => "unroutable".to_owned(),
        PathDecision::Unknown { .. } => "unknown".to_owned(),
    };
    let kernel_kind = kernel.map_or_else(
        || "none".to_owned(),
        |route| format!("route /{} if {}", route.prefix_length, route.if_index),
    );
    format!("{range} model {model_kind} kernel {kernel_kind}")
}

fn find_net_route(sample: &[IpAddr]) -> Vec<(IpAddr, u32, String)> {
    let list = sample
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "foreach ($x in '{list}'.Split(',')) {{ $r = Find-NetRoute -RemoteIPAddress $x -ErrorAction SilentlyContinue | Where-Object {{ $_.CimClass.CimClassName -eq 'MSFT_NetRoute' }} | Select-Object -First 1; if ($r) {{ \"$x|$($r.InterfaceIndex)|$($r.NextHop)\" }} }}"
    );
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .expect("run Find-NetRoute");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let mut parts = line.trim().split('|');
            let address = parts.next()?.parse().ok()?;
            let index = parts.next()?.parse().ok()?;
            Some((address, index, parts.next()?.to_owned()))
        })
        .collect()
}

#[test]
fn route_model_agrees_with_the_windows_kernel_on_ci_runners() {
    if !on_ci() {
        return;
    }
    let host = snapshot().expect("snapshot");
    let (routes, interfaces) = model_inputs(&host);
    let targets = destinations(&host);
    assert!(targets.len() >= DESTINATIONS / 2, "too few destinations");
    let mut compared = 0;
    let mut unknown = 0;
    let mut divergences = Vec::new();
    let mut groups: BTreeMap<String, usize> = BTreeMap::new();
    for destination in &targets {
        let model = decide(destination, &routes, &interfaces);
        let kernel = best_route(destination).ok();
        match agrees(&model, kernel.as_ref()) {
            Some(true) => compared += 1,
            Some(false) => {
                *groups
                    .entry(group(destination, &model, kernel.as_ref()))
                    .or_default() += 1;
                divergences.push(format!("{destination}: model {model:?} kernel {kernel:?}"));
            }
            None => unknown += 1,
        }
    }
    println!(
        "compared {compared} destinations, {unknown} unknown, {} divergent",
        divergences.len()
    );
    for (name, count) in &groups {
        println!("divergent group {count:>5}  {name}");
    }
    let shown: Vec<&String> = divergences.iter().take(20).collect();
    assert!(divergences.is_empty(), "{shown:#?}");
    let sample: Vec<IpAddr> = targets
        .iter()
        .filter(|address| address.is_ipv4())
        .take(FIND_NET_ROUTE_SAMPLE)
        .copied()
        .collect();
    let mut checked = 0;
    for (address, index, next_hop) in find_net_route(&sample) {
        let kernel = best_route(&address).expect("kernel route for Find-NetRoute sample");
        assert_eq!(kernel.if_index, index, "{address}");
        assert_eq!(kernel.next_hop.to_string(), next_hop, "{address}");
        checked += 1;
    }
    println!("Find-NetRoute agreed with the kernel lookup for {checked} sampled destinations");
    assert!(checked > 0, "Find-NetRoute returned no routes");
}

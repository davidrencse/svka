use std::net::IpAddr;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteEntry {
    pub destination: IpAddr,
    pub prefix_length: u8,
    pub next_hop: IpAddr,
    pub if_index: u32,
    pub metric: u32,
    pub loopback: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceState {
    pub if_index: u32,
    pub ipv4: bool,
    pub metric: u32,
    pub connected: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Selected {
    pub destination: IpAddr,
    pub prefix_length: u8,
    pub if_index: u32,
    pub next_hop: Option<IpAddr>,
    pub route_metric: u32,
    pub interface_metric: u32,
    pub loopback: bool,
}

impl Selected {
    #[must_use]
    pub const fn effective_metric(&self) -> u64 {
        self.route_metric as u64 + self.interface_metric as u64
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PathDecision {
    Route(Selected),
    Ambiguous { candidates: Vec<Selected> },
    NoRoute,
    Unroutable { reason: String },
    Unknown { reason: String },
}

fn unroutable(destination: &IpAddr) -> Option<&'static str> {
    let IpAddr::V4(value) = destination else {
        return None;
    };
    let first = value.octets()[0];
    if first == 0 {
        Some("0.0.0.0/8 addresses identify this network and are never sent as destinations")
    } else if first >= 240 {
        Some("240.0.0.0/4 addresses are reserved and Windows does not route them")
    } else {
        None
    }
}

fn bits(address: &IpAddr) -> (u128, u32) {
    match address {
        IpAddr::V4(value) => (u128::from(u32::from(*value)), 32),
        IpAddr::V6(value) => (u128::from(*value), 128),
    }
}

#[must_use]
pub fn prefix_contains(prefix: &IpAddr, length: u8, address: &IpAddr) -> bool {
    if prefix.is_ipv4() != address.is_ipv4() {
        return false;
    }
    let (network, width) = bits(prefix);
    let (value, _) = bits(address);
    let length = u32::from(length);
    if length > width {
        return false;
    }
    if length == 0 {
        return true;
    }
    let shift = width - length;
    network >> shift == value >> shift
}

fn on_link(next_hop: &IpAddr) -> Option<IpAddr> {
    (!next_hop.is_unspecified()).then_some(*next_hop)
}

#[must_use]
pub fn decide(
    destination: &IpAddr,
    routes: &[RouteEntry],
    interfaces: &[InterfaceState],
) -> PathDecision {
    if let IpAddr::V6(value) = destination
        && value.is_unicast_link_local()
    {
        return PathDecision::Unknown {
            reason: "link-local destinations need an interface scope".to_owned(),
        };
    }
    if let Some(reason) = unroutable(destination) {
        return PathDecision::Unroutable {
            reason: reason.to_owned(),
        };
    }
    let mut candidates = Vec::new();
    let mut missing: Vec<(u32, u8)> = Vec::new();
    for route in routes
        .iter()
        .filter(|route| prefix_contains(&route.destination, route.prefix_length, destination))
    {
        let state = interfaces
            .iter()
            .find(|state| state.if_index == route.if_index && state.ipv4 == destination.is_ipv4());
        match state {
            Some(state) if !state.connected => {}
            Some(state) => candidates.push(Selected {
                destination: route.destination,
                prefix_length: route.prefix_length,
                if_index: route.if_index,
                next_hop: on_link(&route.next_hop),
                route_metric: route.metric,
                interface_metric: state.metric,
                loopback: route.loopback,
            }),
            None => missing.push((route.if_index, route.prefix_length)),
        }
    }
    let longest = candidates
        .iter()
        .map(|candidate| candidate.prefix_length)
        .max();
    let longest_missing = missing.iter().map(|(_, length)| *length).max();
    match (longest, longest_missing) {
        (None, None) => return PathDecision::NoRoute,
        (None, Some(_)) => {
            return PathDecision::Unknown {
                reason: format!("routes use interfaces without state: {missing:?}"),
            };
        }
        (Some(found), Some(other)) if other >= found => {
            return PathDecision::Unknown {
                reason: format!(
                    "an equally or more specific route uses interfaces without state: {missing:?}"
                ),
            };
        }
        _ => {}
    }
    let longest = longest.unwrap_or_default();
    candidates.retain(|candidate| candidate.prefix_length == longest);
    let best = candidates
        .iter()
        .map(Selected::effective_metric)
        .min()
        .unwrap_or(u64::MAX);
    candidates.retain(|candidate| candidate.effective_metric() == best);
    candidates.sort_by_key(|candidate| (candidate.if_index, candidate.next_hop));
    candidates.dedup();
    if candidates.len() == 1 {
        candidates
            .pop()
            .map_or(PathDecision::NoRoute, PathDecision::Route)
    } else {
        PathDecision::Ambiguous { candidates }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(prefix: &str, length: u8, next_hop: &str, if_index: u32, metric: u32) -> RouteEntry {
        RouteEntry {
            destination: prefix.parse().expect("prefix"),
            prefix_length: length,
            next_hop: next_hop.parse().expect("next hop"),
            if_index,
            metric,
            loopback: false,
        }
    }

    fn interface(if_index: u32, metric: u32) -> InterfaceState {
        InterfaceState {
            if_index,
            ipv4: true,
            metric,
            connected: true,
        }
    }

    fn address(text: &str) -> IpAddr {
        text.parse().expect("address")
    }

    fn selected(decision: &PathDecision) -> &Selected {
        match decision {
            PathDecision::Route(selected) => selected,
            other => panic!("expected a route, got {other:?}"),
        }
    }

    #[test]
    fn longest_prefix_wins_over_lower_metric() {
        let routes = [
            route("0.0.0.0", 0, "192.168.1.1", 5, 0),
            route("10.0.0.0", 8, "10.8.0.1", 9, 500),
        ];
        let interfaces = [interface(5, 25), interface(9, 5)];
        let decision = decide(&address("10.1.2.3"), &routes, &interfaces);
        assert_eq!(selected(&decision).if_index, 9);
        let other = decide(&address("8.8.8.8"), &routes, &interfaces);
        assert_eq!(selected(&other).next_hop, Some(address("192.168.1.1")));
    }

    #[test]
    fn route_plus_interface_metric_breaks_ties() {
        let routes = [
            route("0.0.0.0", 0, "192.168.1.1", 5, 0),
            route("0.0.0.0", 0, "10.8.0.1", 9, 0),
        ];
        let interfaces = [interface(5, 35), interface(9, 5)];
        let decision = decide(&address("1.1.1.1"), &routes, &interfaces);
        assert_eq!(selected(&decision).if_index, 9);
        assert_eq!(selected(&decision).effective_metric(), 5);
    }

    #[test]
    fn equal_cost_routes_are_reported_as_ambiguous() {
        let routes = [
            route("0.0.0.0", 0, "192.168.1.1", 5, 10),
            route("0.0.0.0", 0, "192.168.2.1", 6, 10),
        ];
        let interfaces = [interface(5, 25), interface(6, 25)];
        assert!(matches!(
            decide(&address("1.1.1.1"), &routes, &interfaces),
            PathDecision::Ambiguous { candidates } if candidates.len() == 2
        ));
    }

    #[test]
    fn disconnected_interfaces_and_missing_routes() {
        let routes = [route("0.0.0.0", 0, "192.168.1.1", 5, 0)];
        let mut down = interface(5, 25);
        down.connected = false;
        assert_eq!(
            decide(&address("1.1.1.1"), &routes, &[down]),
            PathDecision::NoRoute
        );
        assert!(matches!(
            decide(&address("1.1.1.1"), &routes, &[]),
            PathDecision::Unknown { .. }
        ));
        assert_eq!(
            decide(&address("::1"), &routes, &[interface(5, 25)]),
            PathDecision::NoRoute
        );
    }

    #[test]
    fn reserved_and_this_network_addresses_are_unroutable() {
        let routes = [route("0.0.0.0", 0, "192.168.1.1", 5, 0)];
        let up = [interface(5, 25)];
        for value in ["240.0.0.1", "255.255.255.254", "0.1.2.3"] {
            assert!(
                matches!(
                    decide(&address(value), &routes, &up),
                    PathDecision::Unroutable { .. }
                ),
                "{value}"
            );
        }
        assert!(matches!(
            decide(&address("239.255.255.255"), &routes, &up),
            PathDecision::Route(_)
        ));
        assert!(matches!(
            decide(&address("1.0.0.0"), &routes, &up),
            PathDecision::Route(_)
        ));
    }

    #[test]
    fn on_link_routes_have_no_next_hop() {
        let routes = [route("192.168.1.0", 24, "0.0.0.0", 5, 256)];
        let decision = decide(&address("192.168.1.40"), &routes, &[interface(5, 25)]);
        assert_eq!(selected(&decision).next_hop, None);
    }

    #[test]
    fn prefix_matching_handles_boundaries() {
        assert!(prefix_contains(
            &address("100.64.0.0"),
            10,
            &address("100.127.255.255")
        ));
        assert!(!prefix_contains(
            &address("100.64.0.0"),
            10,
            &address("100.128.0.0")
        ));
        assert!(prefix_contains(&address("::"), 0, &address("2001:db8::1")));
        assert!(!prefix_contains(
            &address("0.0.0.0"),
            0,
            &address("2001:db8::1")
        ));
        assert!(!prefix_contains(
            &address("10.0.0.0"),
            33,
            &address("10.0.0.0")
        ));
    }

    #[test]
    fn link_local_ipv6_needs_scope() {
        assert!(matches!(
            decide(&address("fe80::1"), &[], &[]),
            PathDecision::Unknown { .. }
        ));
    }
}

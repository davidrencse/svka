pub mod events;
pub mod live;

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use svka_collect_windows::{
    Family, FirewallRule, HostSnapshot, ProcessRecord, Route, TcpEndpoint, TcpState, UdpEndpoint,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionCode {
    FamilyMismatch,
    PrefixLengthOutOfRange,
    PortZero,
    ListenerWithRemoteEndpoint,
    DuplicateKey,
    RuleFieldInvalid,
}

impl RejectionCode {
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::FamilyMismatch => "R-FAMILY",
            Self::PrefixLengthOutOfRange => "R-PREFIX",
            Self::PortZero => "R-PORT",
            Self::ListenerWithRemoteEndpoint => "R-LISTEN-REMOTE",
            Self::DuplicateKey => "R-DUPLICATE-KEY",
            Self::RuleFieldInvalid => "R-RULE-FIELD",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rejection {
    pub table: String,
    pub code: RejectionCode,
    pub count: u64,
    pub action: RejectionAction,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionAction {
    Removed,
    MarkedUnmodeled,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NormalizationReport {
    pub rejections: Vec<Rejection>,
}

impl NormalizationReport {
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.rejections.is_empty()
    }
}

#[derive(Default)]
struct Tally {
    counts: BTreeMap<(String, RejectionCode, bool), u64>,
}

impl Tally {
    fn reject(&mut self, table: &str, code: RejectionCode) {
        *self
            .counts
            .entry((table.to_owned(), code, false))
            .or_default() += 1;
    }

    fn mark(&mut self, table: &str, code: RejectionCode) {
        *self
            .counts
            .entry((table.to_owned(), code, true))
            .or_default() += 1;
    }

    fn finish(self) -> NormalizationReport {
        NormalizationReport {
            rejections: self
                .counts
                .into_iter()
                .map(|((table, code, marked), count)| Rejection {
                    table,
                    code,
                    count,
                    action: if marked {
                        RejectionAction::MarkedUnmodeled
                    } else {
                        RejectionAction::Removed
                    },
                })
                .collect(),
        }
    }
}

const fn width(address: &IpAddr) -> u8 {
    if address.is_ipv4() { 32 } else { 128 }
}

const fn family_matches(family: Family, address: &IpAddr) -> bool {
    matches!(
        (family, address),
        (Family::Ipv4, IpAddr::V4(_)) | (Family::Ipv6, IpAddr::V6(_))
    )
}

fn tcp_code(entry: &TcpEndpoint) -> Option<RejectionCode> {
    if !family_matches(entry.family, &entry.local_address)
        || !family_matches(entry.family, &entry.remote_address)
    {
        return Some(RejectionCode::FamilyMismatch);
    }
    if entry.local_port == 0 {
        return Some(RejectionCode::PortZero);
    }
    if entry.state == TcpState::Listen
        && (!entry.remote_address.is_unspecified() || entry.remote_port != 0)
    {
        return Some(RejectionCode::ListenerWithRemoteEndpoint);
    }
    None
}

fn udp_code(entry: &UdpEndpoint) -> Option<RejectionCode> {
    if !family_matches(entry.family, &entry.local_address) {
        return Some(RejectionCode::FamilyMismatch);
    }
    (entry.local_port == 0).then_some(RejectionCode::PortZero)
}

fn route_code(route: &Route) -> Option<RejectionCode> {
    if !family_matches(route.family, &route.destination)
        || route.destination.is_ipv4() != route.next_hop.is_ipv4()
    {
        return Some(RejectionCode::FamilyMismatch);
    }
    (route.prefix_length > width(&route.destination))
        .then_some(RejectionCode::PrefixLengthOutOfRange)
}

fn filter<T>(
    items: &mut Vec<T>,
    table: &str,
    tally: &mut Tally,
    check: impl Fn(&T) -> Option<RejectionCode>,
) {
    items.retain(|item| match check(item) {
        Some(code) => {
            tally.reject(table, code);
            false
        }
        None => true,
    });
}

fn normalize_rule(rule: &mut FirewallRule, tally: &mut Tally) {
    let mut invalid = Vec::new();
    if !(0..=256).contains(&rule.protocol) {
        invalid.push("Protocol");
    }
    if ![1, 2, 4].iter().any(|bit| rule.profiles & bit != 0) {
        invalid.push("Profile");
    }
    for field in invalid {
        if !rule
            .unmodeled_fields
            .iter()
            .any(|existing| existing == field)
        {
            rule.unmodeled_fields.push(field.to_owned());
            tally.mark("firewall_rules", RejectionCode::RuleFieldInvalid);
        }
    }
}

fn unique_processes(processes: &mut Vec<ProcessRecord>, tally: &mut Tally) {
    let mut seen = BTreeSet::new();
    processes.retain(|record| {
        if seen.insert(record.pid) {
            true
        } else {
            tally.reject("processes", RejectionCode::DuplicateKey);
            false
        }
    });
}

#[must_use]
pub fn normalize(mut snapshot: HostSnapshot) -> (HostSnapshot, NormalizationReport) {
    let mut tally = Tally::default();
    filter(&mut snapshot.tcp, "tcp", &mut tally, tcp_code);
    filter(&mut snapshot.udp, "udp", &mut tally, udp_code);
    filter(&mut snapshot.routes, "routes", &mut tally, route_code);
    for adapter in &mut snapshot.adapters {
        filter(
            &mut adapter.unicast,
            "unicast_addresses",
            &mut tally,
            |unicast| {
                (unicast.prefix_length > width(&unicast.address))
                    .then_some(RejectionCode::PrefixLengthOutOfRange)
            },
        );
    }
    unique_processes(&mut snapshot.processes, &mut tally);
    for rule in &mut snapshot.configuration.firewall.rules {
        normalize_rule(rule, &mut tally);
    }
    (snapshot, tally.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use svka_collect_windows::{RuleStore, parse_firewall_rule};

    fn address(text: &str) -> IpAddr {
        text.parse().expect("address")
    }

    fn tcp(local: &str, port: u16, remote: &str, state: TcpState) -> TcpEndpoint {
        TcpEndpoint {
            family: if address(local).is_ipv4() {
                Family::Ipv4
            } else {
                Family::Ipv6
            },
            local_address: address(local),
            local_port: port,
            local_scope_id: None,
            remote_address: address(remote),
            remote_port: if state == TcpState::Listen { 0 } else { 443 },
            state,
            pid: 10,
        }
    }

    fn route(destination: &str, length: u8, next_hop: &str) -> Route {
        Route {
            family: Family::Ipv4,
            if_index: 1,
            luid: 1,
            destination: address(destination),
            prefix_length: length,
            next_hop: address(next_hop),
            metric: 0,
            protocol: 3,
            origin: 0,
            loopback: false,
        }
    }

    fn count(report: &NormalizationReport, table: &str, code: RejectionCode) -> u64 {
        report
            .rejections
            .iter()
            .filter(|rejection| rejection.table == table && rejection.code == code)
            .map(|rejection| rejection.count)
            .sum()
    }

    #[test]
    fn valid_snapshot_passes_unchanged() {
        let snapshot = HostSnapshot {
            tcp: vec![
                tcp("0.0.0.0", 22, "0.0.0.0", TcpState::Listen),
                tcp("0.0.0.0", 22, "0.0.0.0", TcpState::Listen),
                tcp("192.168.1.2", 50000, "1.1.1.1", TcpState::Established),
            ],
            routes: vec![route("0.0.0.0", 0, "192.168.1.1")],
            ..HostSnapshot::default()
        };
        let (normalized, report) = normalize(snapshot.clone());
        assert!(report.is_clean(), "{report:?}");
        assert_eq!(normalized, snapshot);
    }

    #[test]
    fn invalid_endpoints_and_routes_are_removed_with_codes() {
        let mut snapshot = HostSnapshot::default();
        let mut mixed = tcp("0.0.0.0", 80, "0.0.0.0", TcpState::Listen);
        mixed.family = Family::Ipv6;
        snapshot.tcp = vec![
            mixed,
            tcp("0.0.0.0", 0, "0.0.0.0", TcpState::Listen),
            tcp("0.0.0.0", 81, "9.9.9.9", TcpState::Listen),
            tcp("0.0.0.0", 82, "0.0.0.0", TcpState::Listen),
        ];
        snapshot.udp = vec![UdpEndpoint {
            family: Family::Ipv4,
            local_address: address("0.0.0.0"),
            local_port: 0,
            local_scope_id: None,
            pid: 4,
        }];
        snapshot.routes = vec![
            route("10.0.0.0", 33, "0.0.0.0"),
            route("10.0.0.0", 8, "fe80::1"),
            route("10.0.0.0", 8, "0.0.0.0"),
        ];
        let (normalized, report) = normalize(snapshot);
        assert_eq!(normalized.tcp.len(), 1);
        assert_eq!(normalized.tcp[0].local_port, 82);
        assert!(normalized.udp.is_empty());
        assert_eq!(normalized.routes.len(), 1);
        assert_eq!(count(&report, "tcp", RejectionCode::FamilyMismatch), 1);
        assert_eq!(count(&report, "tcp", RejectionCode::PortZero), 1);
        assert_eq!(
            count(&report, "tcp", RejectionCode::ListenerWithRemoteEndpoint),
            1
        );
        assert_eq!(count(&report, "udp", RejectionCode::PortZero), 1);
        assert_eq!(
            count(&report, "routes", RejectionCode::PrefixLengthOutOfRange),
            1
        );
        assert_eq!(count(&report, "routes", RejectionCode::FamilyMismatch), 1);
    }

    #[test]
    fn duplicate_process_ids_keep_the_first_record() {
        let record = |name: &str| ProcessRecord {
            pid: 7,
            parent_pid: 1,
            executable_name: name.to_owned(),
            image_path: None,
            image_path_source: None,
            creation_time_100ns: None,
            user_sid: None,
            app_container: None,
            services: None,
            access: svka_collect_windows::ProcessAccess::Denied,
            access_failures: Vec::new(),
        };
        let snapshot = HostSnapshot {
            processes: vec![record("first.exe"), record("second.exe")],
            ..HostSnapshot::default()
        };
        let (normalized, report) = normalize(snapshot);
        assert_eq!(normalized.processes.len(), 1);
        assert_eq!(normalized.processes[0].executable_name, "first.exe");
        assert_eq!(count(&report, "processes", RejectionCode::DuplicateKey), 1);
    }

    #[test]
    fn unparseable_rule_fields_become_unmodeled_instead_of_ignored() {
        let mut snapshot = HostSnapshot::default();
        snapshot.configuration.firewall.rules = vec![
            parse_firewall_rule(
                "bad",
                RuleStore::Local,
                "v2.33|Action=Block|Active=TRUE|Dir=In|Protocol=tcp|LPort=22|Name=x|",
            ),
            parse_firewall_rule(
                "good",
                RuleStore::Local,
                "v2.33|Action=Block|Active=TRUE|Dir=In|Protocol=6|LPort=22|Name=y|",
            ),
        ];
        let (normalized, report) = normalize(snapshot);
        let rules = &normalized.configuration.firewall.rules;
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].unmodeled_fields, vec!["Protocol".to_owned()]);
        assert!(rules[1].unmodeled_fields.is_empty());
        assert_eq!(
            report.rejections[0].action,
            RejectionAction::MarkedUnmodeled
        );
        let (_, again) = normalize(normalized);
        assert!(
            again.is_clean(),
            "normalization is not idempotent: {again:?}"
        );
    }
}

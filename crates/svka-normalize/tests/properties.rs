use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use svka_collect_windows::{
    Adapter, Family, HostSnapshot, ProcessAccess, ProcessRecord, Route, RuleStore, TcpEndpoint,
    TcpState, UdpEndpoint, UnicastAddress, parse_firewall_rule,
};
use svka_normalize::{NormalizationReport, RejectionAction, normalize};

const CASES: u64 = 3000;

struct Generator(u64);

impl Generator {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 11
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound.max(1)
    }

    fn index(&mut self, bound: usize) -> usize {
        usize::try_from(self.below(u64::try_from(bound).unwrap_or(u64::MAX))).unwrap_or(0)
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }

    fn family(&mut self) -> Family {
        if self.chance(50) {
            Family::Ipv4
        } else {
            Family::Ipv6
        }
    }

    fn address(&mut self, family: Family) -> IpAddr {
        let pool_v4 = [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(198, 51, 100, 7),
        ];
        let pool_v6 = [
            Ipv6Addr::UNSPECIFIED,
            Ipv6Addr::LOCALHOST,
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 5),
        ];
        match family {
            Family::Ipv4 => IpAddr::V4(pool_v4[self.index(pool_v4.len())]),
            Family::Ipv6 => IpAddr::V6(pool_v6[self.index(pool_v6.len())]),
        }
    }

    fn maybe_wrong(&mut self, family: Family) -> IpAddr {
        let chosen = if self.chance(10) {
            match family {
                Family::Ipv4 => Family::Ipv6,
                Family::Ipv6 => Family::Ipv4,
            }
        } else {
            family
        };
        self.address(chosen)
    }

    fn port(&mut self) -> u16 {
        if self.chance(8) {
            0
        } else {
            u16::try_from(self.below(65_535) + 1).unwrap_or(1)
        }
    }

    fn prefix(&mut self) -> u8 {
        u8::try_from(self.below(140)).unwrap_or(0)
    }
}

fn tcp(generator: &mut Generator) -> TcpEndpoint {
    let family = generator.family();
    let listening = generator.chance(40);
    let wrong_remote = listening && generator.chance(10);
    TcpEndpoint {
        family,
        local_address: generator.maybe_wrong(family),
        local_port: generator.port(),
        local_scope_id: None,
        remote_address: if listening && !wrong_remote {
            match family {
                Family::Ipv4 => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                Family::Ipv6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            }
        } else {
            generator.maybe_wrong(family)
        },
        remote_port: if listening && !wrong_remote {
            0
        } else {
            generator.port()
        },
        state: if listening {
            TcpState::Listen
        } else {
            TcpState::Established
        },
        pid: u32::try_from(generator.below(64)).unwrap_or(0),
    }
}

fn udp(generator: &mut Generator) -> UdpEndpoint {
    let family = generator.family();
    UdpEndpoint {
        family,
        local_address: generator.maybe_wrong(family),
        local_port: generator.port(),
        local_scope_id: None,
        pid: u32::try_from(generator.below(64)).unwrap_or(0),
    }
}

fn route(generator: &mut Generator) -> Route {
    let family = generator.family();
    Route {
        family,
        if_index: u32::try_from(generator.below(8)).unwrap_or(0),
        luid: 1,
        destination: generator.maybe_wrong(family),
        prefix_length: generator.prefix(),
        next_hop: generator.maybe_wrong(family),
        metric: u32::try_from(generator.below(500)).unwrap_or(0),
        protocol: 3,
        origin: 0,
        loopback: false,
    }
}

fn adapter(generator: &mut Generator, if_index: u32) -> Adapter {
    let count = generator.index(4);
    let unicast = (0..count)
        .map(|_| {
            let family = generator.family();
            UnicastAddress {
                address: generator.address(family),
                prefix_length: generator.prefix(),
            }
        })
        .collect();
    Adapter {
        if_index,
        ipv6_if_index: if_index,
        luid: u64::from(if_index),
        adapter_name: format!("adapter-{if_index}"),
        friendly_name: format!("Adapter {if_index}"),
        description: String::new(),
        dns_suffix: String::new(),
        if_type: 6,
        tunnel_type: 0,
        oper_status: 1,
        mtu: 1500,
        physical_address: String::new(),
        unicast,
        gateways: Vec::new(),
        dns_servers: Vec::new(),
        dhcpv4_server: None,
        ipv4_metric: 25,
        ipv6_metric: 25,
        transmit_link_speed: 0,
        receive_link_speed: 0,
    }
}

fn process(generator: &mut Generator) -> ProcessRecord {
    let pid = u32::try_from(generator.below(24)).unwrap_or(0);
    ProcessRecord {
        pid,
        parent_pid: 0,
        executable_name: format!("program-{}.exe", generator.below(1000)),
        image_path: None,
        image_path_source: None,
        creation_time_100ns: Some(generator.next()),
        user_sid: None,
        app_container: None,
        services: None,
        access: ProcessAccess::Partial,
        access_failures: Vec::new(),
    }
}

fn rule_text(generator: &mut Generator) -> String {
    let protocols = ["6", "17", "256", "-1", "300", "tcp"];
    let profiles = ["Public", "Private", "Domain", "Bogus"];
    let mut text = format!(
        "v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol={}|LPort={}|",
        protocols[generator.index(protocols.len())],
        generator.port()
    );
    if generator.chance(70) {
        text.push_str("Profile=");
        text.push_str(profiles[generator.index(profiles.len())]);
        text.push('|');
    }
    text.push_str("Name=generated|");
    text
}

fn snapshot(generator: &mut Generator) -> HostSnapshot {
    let tcp_rows = (0..generator.index(12)).map(|_| tcp(generator)).collect();
    let udp_rows = (0..generator.index(8)).map(|_| udp(generator)).collect();
    let routes = (0..generator.index(10)).map(|_| route(generator)).collect();
    let adapters = (0..generator.index(3))
        .map(|index| adapter(generator, u32::try_from(index).unwrap_or(0) + 1))
        .collect();
    let processes = (0..generator.index(10))
        .map(|_| process(generator))
        .collect();
    let mut value = HostSnapshot {
        tcp: tcp_rows,
        udp: udp_rows,
        routes,
        adapters,
        processes,
        ..HostSnapshot::default()
    };
    value.configuration.firewall.rules = (0..generator.index(5))
        .map(|index| {
            let text = rule_text(generator);
            parse_firewall_rule(&format!("rule-{index}"), RuleStore::Local, &text)
        })
        .collect();
    value
}

fn removed(report: &NormalizationReport, table: &str) -> usize {
    report
        .rejections
        .iter()
        .filter(|rejection| {
            rejection.table == table && rejection.action == RejectionAction::Removed
        })
        .map(|rejection| usize::try_from(rejection.count).unwrap_or(usize::MAX))
        .sum()
}

fn matches_family(family: Family, address: &IpAddr) -> bool {
    matches!(
        (family, address),
        (Family::Ipv4, IpAddr::V4(_)) | (Family::Ipv6, IpAddr::V6(_))
    )
}

fn width(address: &IpAddr) -> u8 {
    if address.is_ipv4() { 32 } else { 128 }
}

fn is_subsequence<T: PartialEq>(part: &[T], whole: &[T]) -> bool {
    let mut remaining = whole.iter();
    part.iter()
        .all(|item| remaining.any(|candidate| candidate == item))
}

fn check_tables(input: &HostSnapshot, output: &HostSnapshot, report: &NormalizationReport) {
    assert_eq!(input.tcp.len(), output.tcp.len() + removed(report, "tcp"));
    assert_eq!(input.udp.len(), output.udp.len() + removed(report, "udp"));
    assert_eq!(
        input.routes.len(),
        output.routes.len() + removed(report, "routes")
    );
    assert_eq!(
        input.processes.len(),
        output.processes.len() + removed(report, "processes")
    );
    let unicast = |snapshot: &HostSnapshot| -> usize {
        snapshot
            .adapters
            .iter()
            .map(|adapter| adapter.unicast.len())
            .sum()
    };
    assert_eq!(
        unicast(input),
        unicast(output) + removed(report, "unicast_addresses")
    );
    assert!(is_subsequence(&output.tcp, &input.tcp));
    assert!(is_subsequence(&output.udp, &input.udp));
    assert!(is_subsequence(&output.routes, &input.routes));
    assert!(is_subsequence(&output.processes, &input.processes));
    assert_eq!(input.adapters.len(), output.adapters.len());
}

fn check_validity(output: &HostSnapshot) {
    for entry in &output.tcp {
        assert!(matches_family(entry.family, &entry.local_address));
        assert!(matches_family(entry.family, &entry.remote_address));
        assert_ne!(entry.local_port, 0);
        if entry.state == TcpState::Listen {
            assert!(entry.remote_address.is_unspecified());
            assert_eq!(entry.remote_port, 0);
        }
    }
    for entry in &output.udp {
        assert!(matches_family(entry.family, &entry.local_address));
        assert_ne!(entry.local_port, 0);
    }
    for entry in &output.routes {
        assert!(matches_family(entry.family, &entry.destination));
        assert_eq!(entry.destination.is_ipv4(), entry.next_hop.is_ipv4());
        assert!(entry.prefix_length <= width(&entry.destination));
    }
    for adapter in &output.adapters {
        for item in &adapter.unicast {
            assert!(item.prefix_length <= width(&item.address));
        }
    }
    let pids: BTreeSet<u32> = output.processes.iter().map(|record| record.pid).collect();
    assert_eq!(pids.len(), output.processes.len());
}

fn check_rules(input: &HostSnapshot, output: &HostSnapshot) {
    let before = &input.configuration.firewall.rules;
    let after = &output.configuration.firewall.rules;
    assert_eq!(before.len(), after.len());
    for (old, new) in before.iter().zip(after) {
        assert_eq!(old.id, new.id);
        assert!(
            old.unmodeled_fields
                .iter()
                .all(|field| new.unmodeled_fields.contains(field))
        );
        let protocol_valid = (0..=256).contains(&new.protocol);
        let profile_valid = new.profiles & 0b111 != 0;
        assert!(protocol_valid || new.unmodeled_fields.iter().any(|f| f == "Protocol"));
        assert!(profile_valid || new.unmodeled_fields.iter().any(|f| f == "Profile"));
    }
}

#[test]
fn normalization_properties_hold_for_generated_snapshots() {
    let mut generator = Generator(0x00c0_ffee);
    let mut rejected_cases = 0;
    for _ in 0..CASES {
        let input = snapshot(&mut generator);
        let (output, report) = normalize(input.clone());
        if !report.is_clean() {
            rejected_cases += 1;
        }
        check_tables(&input, &output, &report);
        check_validity(&output);
        check_rules(&input, &output);
        let (again, second) = normalize(output.clone());
        assert!(second.is_clean(), "{second:?}");
        assert_eq!(again, output);
    }
    assert!(
        rejected_cases > CASES / 4,
        "generator produced too few invalid rows"
    );
    assert!(
        rejected_cases < CASES,
        "generator produced no valid snapshots"
    );
}

#[test]
fn clean_report_means_unchanged_snapshot() {
    let mut generator = Generator(0x0bad_5eed);
    let mut clean = 0;
    for _ in 0..CASES {
        let input = snapshot(&mut generator);
        let (output, report) = normalize(input.clone());
        if report.is_clean() {
            clean += 1;
            assert_eq!(output, input);
        }
    }
    assert!(clean > 0, "generator produced no clean snapshots");
}

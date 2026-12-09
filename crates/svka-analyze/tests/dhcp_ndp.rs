use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use svka_analyze::arp::Confidence;
use svka_analyze::dhcp::{self, DhcpWatch, OptionSet};
use svka_analyze::ndp::{self, NdpWatch};
use svka_parse::{ClasslessRoute, Dhcpv4, Icmpv6, Mac, NdpOption, PrefixInfo, RouterPreference};

const PROFILE: &str = "wired:home";
const SERVER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
const ROGUE: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 66);
const SERVER_MAC: Mac = Mac([0x02, 0, 0, 0, 0, 0x01]);
const ROGUE_MAC: Mac = Mac([0x02, 0, 0, 0, 0, 0x66]);

fn dhcp_message(kind: u8, xid: u32, server: Ipv4Addr, router: Ipv4Addr) -> Dhcpv4 {
    Dhcpv4 {
        op: 2,
        transaction_id: xid,
        client_mac: Some(Mac([0x02, 0, 0, 0, 0, 0x50])),
        client_address: Ipv4Addr::UNSPECIFIED,
        your_address: Ipv4Addr::new(192, 168, 1, 50),
        server_address: Ipv4Addr::UNSPECIFIED,
        relay_address: Ipv4Addr::UNSPECIFIED,
        message_type: Some(kind),
        server_identifier: Some(server),
        routers: vec![router],
        dns_servers: vec![router],
        domain_name: None,
        domain_search_length: None,
        classless_routes: Vec::new(),
        wpad: None,
        lease_seconds: Some(3600),
        subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
        option_codes: vec![53, 54, 3, 6, 51],
    }
}

fn indicators(events: &[dhcp::DhcpEvent]) -> BTreeSet<dhcp::Indicator> {
    events.iter().map(|event| event.indicator).collect()
}

#[test]
fn renewals_from_the_known_server_raise_nothing() {
    let mut watch = DhcpWatch::new();
    for round in 0..10u32 {
        let at = u64::from(round) * 1_800_000;
        assert!(
            watch
                .observe(
                    PROFILE,
                    Some(SERVER_MAC),
                    &dhcp_message(2, round, SERVER, SERVER),
                    at
                )
                .is_empty()
        );
        assert!(
            watch
                .observe(
                    PROFILE,
                    Some(SERVER_MAC),
                    &dhcp_message(5, round, SERVER, SERVER),
                    at + 5
                )
                .is_empty()
        );
    }
    assert!(watch.findings().is_empty());
}

#[test]
fn a_racing_rogue_server_with_a_new_gateway_is_high() {
    let mut watch = DhcpWatch::new();
    watch.observe(
        PROFILE,
        Some(SERVER_MAC),
        &dhcp_message(5, 1, SERVER, SERVER),
        0,
    );
    let first = watch.observe(
        PROFILE,
        Some(ROGUE_MAC),
        &dhcp_message(2, 2, ROGUE, ROGUE),
        10_000,
    );
    let second = watch.observe(
        PROFILE,
        Some(SERVER_MAC),
        &dhcp_message(2, 2, SERVER, SERVER),
        10_004,
    );
    assert_eq!(
        indicators(&first),
        BTreeSet::from([dhcp::Indicator::H2, dhcp::Indicator::H3])
    );
    assert!(indicators(&second).contains(&dhcp::Indicator::H1));
    let findings = watch.findings();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].confidence, Confidence::High);
    assert!(!findings[0].reverify_vpn);
    let changed: BTreeSet<&str> = findings[0]
        .evidence
        .iter()
        .flat_map(|event| event.changed.iter().map(String::as_str))
        .collect();
    assert_eq!(changed, BTreeSet::from(["routers", "dns_servers"]));
}

#[test]
fn a_classless_route_change_from_the_known_server_asks_for_vpn_reverification() {
    let mut watch = DhcpWatch::new();
    watch.observe(
        PROFILE,
        Some(SERVER_MAC),
        &dhcp_message(5, 1, SERVER, SERVER),
        0,
    );
    let mut pushed = dhcp_message(5, 2, SERVER, SERVER);
    pushed.classless_routes = vec![ClasslessRoute {
        destination: Ipv4Addr::UNSPECIFIED,
        prefix_length: 1,
        router: ROGUE,
    }];
    let raised = watch.observe(PROFILE, Some(SERVER_MAC), &pushed, 60_000);
    assert_eq!(indicators(&raised), BTreeSet::from([dhcp::Indicator::H3]));
    let findings = watch.findings();
    assert_eq!(findings[0].confidence, Confidence::Low);
    assert!(findings[0].reverify_vpn);
}

#[test]
fn adapter_table_lease_reports_a_new_server_with_new_options() {
    let mut watch = DhcpWatch::new();
    let home = OptionSet {
        routers: vec![SERVER],
        dns_servers: vec![SERVER],
        ..OptionSet::default()
    };
    assert!(watch.observe_adapter(PROFILE, SERVER, &home, 0).is_empty());
    let rogue = OptionSet {
        routers: vec![ROGUE],
        dns_servers: vec![ROGUE],
        wpad: Some("http://wpad.example/proxy.pac".to_owned()),
        ..OptionSet::default()
    };
    let raised = watch.observe_adapter(PROFILE, ROGUE, &rogue, 1_000);
    assert_eq!(
        indicators(&raised),
        BTreeSet::from([dhcp::Indicator::H2, dhcp::Indicator::H3])
    );
    assert_eq!(watch.findings()[0].confidence, Confidence::Medium);
    let again = watch.observe_adapter(PROFILE, ROGUE, &rogue, 2_000);
    assert!(
        !again.is_empty(),
        "a flagged lease is not learned as the baseline"
    );
}

#[test]
fn dhcp_confidence_table() {
    let set = |items: &[dhcp::Indicator]| items.iter().copied().collect::<BTreeSet<_>>();
    assert_eq!(dhcp::confidence(&set(&[])), None);
    assert_eq!(
        dhcp::confidence(&set(&[dhcp::Indicator::H1])),
        Some(Confidence::Low)
    );
    assert_eq!(
        dhcp::confidence(&set(&[dhcp::Indicator::H2, dhcp::Indicator::H3])),
        Some(Confidence::Medium)
    );
    assert_eq!(
        dhcp::confidence(&set(&[dhcp::Indicator::H1, dhcp::Indicator::H3])),
        Some(Confidence::High)
    );
}

fn link_local(last: u16) -> Ipv6Addr {
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, last)
}

fn advertisement(mac: Mac, lifetime: u16, rdnss: &[Ipv6Addr]) -> Icmpv6 {
    let mut options = vec![
        NdpOption::SourceLinkAddress { mac },
        NdpOption::Prefix(PrefixInfo {
            prefix: Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0),
            prefix_length: 64,
            on_link: true,
            autonomous: true,
            valid_seconds: 86_400,
            preferred_seconds: 14_400,
        }),
    ];
    if !rdnss.is_empty() {
        options.push(NdpOption::RecursiveDns {
            lifetime_seconds: 600,
            servers: rdnss.to_vec(),
        });
    }
    Icmpv6::RouterAdvertisement {
        current_hop_limit: 64,
        managed: false,
        other: false,
        preference: RouterPreference::Medium,
        router_lifetime_seconds: lifetime,
        reachable_millis: 0,
        retransmit_millis: 0,
        options,
    }
}

fn ndp_indicators(events: &[ndp::NdpEvent]) -> BTreeSet<ndp::Indicator> {
    events.iter().map(|event| event.indicator).collect()
}

#[test]
fn periodic_advertisements_from_the_known_router_raise_nothing() {
    let mut watch = NdpWatch::new();
    let dns = [Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x53)];
    for round in 0..20u64 {
        let raised = watch.observe(
            PROFILE,
            link_local(1),
            255,
            None,
            &advertisement(SERVER_MAC, 1800, &dns),
            round * 200_000,
        );
        assert!(raised.is_empty(), "{raised:?}");
    }
    assert!(watch.findings().is_empty());
}

#[test]
fn a_rogue_router_after_a_forged_deprecation_is_high() {
    let mut watch = NdpWatch::new();
    let dns = [Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x53)];
    let rogue_dns = [Ipv6Addr::new(0x2001, 0xdb8, 66, 0, 0, 0, 0, 0x53)];
    watch.observe(
        PROFILE,
        link_local(1),
        255,
        None,
        &advertisement(SERVER_MAC, 1800, &dns),
        0,
    );
    watch.observe(
        PROFILE,
        link_local(1),
        255,
        None,
        &advertisement(SERVER_MAC, 0, &dns),
        50_000,
    );
    let raised = watch.observe(
        PROFILE,
        link_local(0x66),
        255,
        None,
        &advertisement(ROGUE_MAC, 9000, &rogue_dns),
        51_000,
    );
    assert_eq!(
        ndp_indicators(&raised),
        BTreeSet::from([ndp::Indicator::N1, ndp::Indicator::N2, ndp::Indicator::N3])
    );
    assert_eq!(watch.findings()[0].confidence, Confidence::High);
}

#[test]
fn neighbor_override_for_the_router_address_is_n4() {
    let mut watch = NdpWatch::new();
    watch.observe(
        PROFILE,
        link_local(1),
        255,
        None,
        &advertisement(SERVER_MAC, 1800, &[]),
        0,
    );
    let override_message = Icmpv6::NeighborAdvertisement {
        router: true,
        solicited: false,
        override_flag: true,
        target: link_local(1),
        options: vec![NdpOption::TargetLinkAddress { mac: ROGUE_MAC }],
    };
    let raised = watch.observe(
        PROFILE,
        link_local(0x66),
        255,
        None,
        &override_message,
        5_000,
    );
    assert_eq!(
        ndp_indicators(&raised),
        BTreeSet::from([ndp::Indicator::N4])
    );
    assert_eq!(watch.findings()[0].confidence, Confidence::Low);
    let new_router = watch.observe_route_table(PROFILE, link_local(0x66), Some(ROGUE_MAC), 6_000);
    assert_eq!(
        ndp_indicators(&new_router),
        BTreeSet::from([ndp::Indicator::N1])
    );
    assert_eq!(watch.findings()[0].confidence, Confidence::High);
}

#[test]
fn off_link_advertisements_and_trusted_profiles() {
    let mut watch = NdpWatch::new();
    watch.observe(
        PROFILE,
        link_local(1),
        255,
        None,
        &advertisement(SERVER_MAC, 1800, &[]),
        0,
    );
    assert!(
        watch
            .observe(
                PROFILE,
                link_local(0x66),
                64,
                None,
                &advertisement(ROGUE_MAC, 1800, &[]),
                1
            )
            .is_empty()
    );
    assert_eq!(watch.counters().invalid_hop_limit, 1);
    watch.mark_trusted(PROFILE);
    watch.observe(
        PROFILE,
        link_local(2),
        255,
        None,
        &advertisement(Mac([0x02, 0, 0, 0, 0, 2]), 1800, &[]),
        2,
    );
    assert_eq!(watch.findings()[0].confidence, Confidence::Medium);
    let mut untrusted = NdpWatch::new();
    untrusted.observe(
        PROFILE,
        link_local(1),
        255,
        None,
        &advertisement(SERVER_MAC, 1800, &[]),
        0,
    );
    untrusted.observe(
        PROFILE,
        link_local(2),
        255,
        None,
        &advertisement(Mac([0x02, 0, 0, 0, 0, 2]), 1800, &[]),
        2,
    );
    assert_eq!(untrusted.findings()[0].confidence, Confidence::Low);
}

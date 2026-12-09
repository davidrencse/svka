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

fn home_stream(if_index: u32) -> Vec<svka_model::NetworkEvent> {
    use serde_json::json;
    use svka_collect_windows::{Table, baseline};
    use svka_normalize::events::{Sequencer, timestamp};
    let mut sequencer = Sequencer::new(svka_model::SchemaVersion::new(0, 1, 0));
    let time = timestamp("boot", 1_000, 0);
    let mut events = Vec::new();
    for (table, row) in [
        (
            Table::Adapters,
            json!({"if_index": if_index, "luid": 99, "adapter_name": "{feed}", "oper_status": 1}),
        ),
        (
            Table::InterfaceProfiles,
            json!({"adapter_id": "{feed}", "network_name": "HomeNet", "profile": "private"}),
        ),
    ] {
        for change in baseline(table, &[row]) {
            events.push(sequencer.change(time, &change));
        }
    }
    events
}

fn with_wpad(kind: u8, xid: u32, wpad: &str) -> Dhcpv4 {
    Dhcpv4 {
        wpad: Some(wpad.to_owned()),
        ..dhcp_message(kind, xid, SERVER, SERVER)
    }
}

fn hasher() -> svka_analyze::tables::NameHash {
    std::sync::Arc::new(|text: &str| {
        let digest = text.bytes().fold(7u64, |sum, byte| {
            sum.wrapping_mul(31).wrapping_add(u64::from(byte))
        });
        format!("hmac:{digest:016x}")
    })
}

fn restored(saved: svka_analyze::baseline::NetworkBaselines) -> svka_analyze::tables::TableMitm {
    let mut mitm = svka_analyze::tables::TableMitm::new();
    mitm.load_baselines(saved, hasher());
    for event in home_stream(17) {
        mitm.apply(&event);
    }
    mitm
}

#[test]
fn baselines_carry_dhcp_options_with_a_hashed_wpad_and_ipv6_routers() {
    use svka_analyze::baseline::NetworkBaselines;
    use svka_analyze::tables::TableMitm;
    let profile = "network:HomeNet";
    let router = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let mut first = TableMitm::new();
    first.load_baselines(NetworkBaselines::default(), hasher());
    for event in home_stream(12) {
        first.apply(&event);
    }
    first.engine.dhcp.observe(
        profile,
        Some(SERVER_MAC),
        &with_wpad(5, 1, "http://wpad.home.example/wpad.dat"),
        0,
    );
    first.engine.ndp.observe(
        profile,
        router,
        255,
        Some(SERVER_MAC),
        &advertisement(SERVER_MAC, 1_800, &[]),
        0,
    );
    let saved = first.export_baselines().expect("baselines");
    let text = serde_json::to_string(&saved).expect("json");
    assert!(
        !text.contains("wpad.home") && !text.contains("HomeNet"),
        "{text}"
    );
    let entry = saved.profiles.values().next().expect("profile");
    assert_eq!(entry.ipv6_routers.len(), 1);
    assert!(
        entry
            .dhcp_options
            .as_ref()
            .and_then(|options| options.wpad.as_deref())
            .is_some_and(|wpad| wpad.starts_with("hmac:"))
    );

    let mut same = restored(saved.clone());
    assert!(
        same.engine
            .dhcp
            .observe(
                profile,
                Some(SERVER_MAC),
                &with_wpad(5, 2, "http://wpad.home.example/wpad.dat"),
                10
            )
            .is_empty()
    );
    assert!(
        same.engine
            .ndp
            .observe(
                profile,
                router,
                255,
                Some(SERVER_MAC),
                &advertisement(SERVER_MAC, 1_800, &[]),
                10
            )
            .is_empty()
    );

    let mut changed = restored(saved);
    let raised = changed.engine.dhcp.observe(
        profile,
        Some(SERVER_MAC),
        &with_wpad(5, 3, "http://attacker.example/proxy.pac"),
        10,
    );
    assert!(
        raised
            .iter()
            .any(|event| event.changed.contains(&"wpad".to_owned())),
        "{raised:?}"
    );
    let rogue = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x66);
    assert!(
        !changed
            .engine
            .ndp
            .observe(
                profile,
                rogue,
                255,
                Some(ROGUE_MAC),
                &advertisement(ROGUE_MAC, 1_800, &[]),
                20
            )
            .is_empty()
    );
}

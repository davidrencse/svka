use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use svka_analyze::arp::{
    ArpConfig, ArpWatch, BindingSource, Confidence, Indicator, confidence, is_redundancy_mac,
};
use svka_parse::{Arp, ArpKind, Mac};

const INTERFACE: u32 = 7;
const GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
const GATEWAY: Mac = Mac([0x02, 0, 0, 0, 0, 0x01]);
const ATTACKER: Mac = Mac([0x02, 0, 0, 0, 0, 0x66]);
const HOST_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 50);

fn reply(sender_mac: Mac, sender_ip: Ipv4Addr) -> Arp {
    Arp {
        kind: ArpKind::Reply,
        operation: 2,
        sender_mac,
        sender_ip,
        target_mac: Mac([0x02, 0, 0, 0, 0, 0x50]),
        target_ip: HOST_IP,
    }
}

fn request(target_ip: Ipv4Addr) -> Arp {
    Arp {
        kind: ArpKind::Request,
        operation: 1,
        sender_mac: Mac([0x02, 0, 0, 0, 0, 0x50]),
        sender_ip: HOST_IP,
        target_mac: Mac([0; 6]),
        target_ip,
    }
}

fn watch() -> ArpWatch {
    let mut watch = ArpWatch::new(ArpConfig::default());
    watch.protect(INTERFACE, GATEWAY_IP);
    watch
}

#[test]
fn steady_gateway_traffic_raises_nothing() {
    let mut watch = watch();
    for second in 0..120u64 {
        watch.observe_packet(INTERFACE, &request(GATEWAY_IP), second * 1000);
        let raised =
            watch.observe_packet(INTERFACE, &reply(GATEWAY, GATEWAY_IP), second * 1000 + 3);
        assert!(raised.is_empty(), "{raised:?}");
        watch.observe(
            INTERFACE,
            GATEWAY_IP,
            GATEWAY,
            BindingSource::NeighborTable,
            second * 1000 + 500,
        );
    }
    assert!(watch.findings().is_empty());
}

#[test]
fn poisoning_the_gateway_is_high_confidence() {
    let mut watch = watch();
    watch.observe_packet(INTERFACE, &request(GATEWAY_IP), 0);
    watch.observe_packet(INTERFACE, &reply(GATEWAY, GATEWAY_IP), 2);
    let mut raised = BTreeSet::new();
    for tick in 0..40u64 {
        let at = 1_000 + tick * 500;
        for event in watch.observe_packet(INTERFACE, &reply(ATTACKER, GATEWAY_IP), at) {
            raised.insert(event.indicator);
        }
        if tick % 10 == 0 {
            watch.observe_packet(INTERFACE, &request(GATEWAY_IP), at + 100);
            watch.observe_packet(INTERFACE, &reply(GATEWAY, GATEWAY_IP), at + 102);
        }
    }
    assert!(raised.contains(&Indicator::I1));
    assert!(raised.contains(&Indicator::I2));
    assert!(raised.contains(&Indicator::I3));
    let findings = watch.findings();
    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    assert_eq!(finding.ip, GATEWAY_IP);
    assert_eq!(finding.confidence, Confidence::High);
    assert_eq!(finding.evidence_class, "suspected");
    assert!(!finding.benign_check);
    assert!(finding.macs.contains(&ATTACKER) && finding.macs.contains(&GATEWAY));
}

#[test]
fn slow_unsolicited_replies_do_not_reach_the_rate_indicator() {
    let mut watch = watch();
    let mut raised = BTreeSet::new();
    for tick in 0..30u64 {
        for event in watch.observe_packet(INTERFACE, &reply(GATEWAY, GATEWAY_IP), tick * 6_000) {
            raised.insert(event.indicator);
        }
    }
    assert!(raised.is_empty());
}

#[test]
fn redundancy_failover_after_expiry_is_capped_at_low() {
    let mut watch = watch();
    let virtual_mac = Mac([0x00, 0x00, 0x5e, 0x00, 0x01, 0x0a]);
    assert!(is_redundancy_mac(virtual_mac));
    watch.observe(
        INTERFACE,
        GATEWAY_IP,
        GATEWAY,
        BindingSource::NeighborTable,
        0,
    );
    watch.expire(INTERFACE, GATEWAY_IP, GATEWAY);
    let raised = watch.observe(
        INTERFACE,
        GATEWAY_IP,
        virtual_mac,
        BindingSource::NeighborTable,
        90_000,
    );
    assert_eq!(raised.len(), 1);
    assert_eq!(raised[0].indicator, Indicator::I1);
    let findings = watch.findings();
    assert_eq!(findings[0].confidence, Confidence::Low);
    assert!(findings[0].benign_check);
}

#[test]
fn table_only_change_without_expiry_is_low() {
    let mut watch = watch();
    watch.observe(
        INTERFACE,
        GATEWAY_IP,
        GATEWAY,
        BindingSource::NeighborTable,
        0,
    );
    let raised = watch.observe(
        INTERFACE,
        GATEWAY_IP,
        ATTACKER,
        BindingSource::NeighborTable,
        60_000,
    );
    assert_eq!(
        raised
            .iter()
            .map(|event| event.indicator)
            .collect::<Vec<_>>(),
        vec![Indicator::I1]
    );
    assert_eq!(watch.findings()[0].confidence, Confidence::Low);
    let raised = watch.observe(
        INTERFACE,
        GATEWAY_IP,
        GATEWAY,
        BindingSource::NeighborTable,
        70_000,
    );
    assert!(raised.iter().any(|event| event.indicator == Indicator::I2));
    assert_eq!(watch.findings()[0].confidence, Confidence::Medium);
}

#[test]
fn one_mac_claiming_many_addresses_including_the_gateway() {
    let mut watch = watch();
    let mut raised = Vec::new();
    for last in 20..24u8 {
        raised.extend(watch.observe(
            INTERFACE,
            Ipv4Addr::new(192, 168, 1, last),
            ATTACKER,
            BindingSource::UnsolicitedReply,
            u64::from(last),
        ));
    }
    assert!(raised.is_empty());
    raised.extend(watch.observe(
        INTERFACE,
        GATEWAY_IP,
        ATTACKER,
        BindingSource::UnsolicitedReply,
        100,
    ));
    assert!(
        raised
            .iter()
            .any(|event| event.indicator == Indicator::I4 && event.ip == GATEWAY_IP)
    );
    let mut router_watch = watch_with_router();
    let mut router_raised = Vec::new();
    for last in 20..24u8 {
        router_raised.extend(router_watch.observe(
            INTERFACE,
            Ipv4Addr::new(192, 168, 1, last),
            ATTACKER,
            BindingSource::UnsolicitedReply,
            1,
        ));
    }
    router_raised.extend(router_watch.observe(
        INTERFACE,
        GATEWAY_IP,
        ATTACKER,
        BindingSource::UnsolicitedReply,
        2,
    ));
    assert!(
        router_raised
            .iter()
            .all(|event| event.indicator != Indicator::I4)
    );
}

fn watch_with_router() -> ArpWatch {
    let mut watch = watch();
    watch.declare_router(ATTACKER);
    watch
}

#[test]
fn memory_stays_bounded_under_a_mac_flood() {
    let config = ArpConfig {
        max_tracked_macs: 100,
        ..ArpConfig::default()
    };
    let mut watch = ArpWatch::new(config);
    watch.protect(INTERFACE, GATEWAY_IP);
    for index in 0..10_000u32 {
        let bytes = index.to_be_bytes();
        let mac = Mac([0x02, 0, bytes[0], bytes[1], bytes[2], bytes[3]]);
        watch.observe(
            INTERFACE,
            GATEWAY_IP,
            mac,
            BindingSource::UnsolicitedReply,
            u64::from(index),
        );
    }
    assert_eq!(watch.counters().untracked_macs, 9_900);
    assert!(watch.counters().bindings_evicted > 0);
    let findings = watch.findings();
    assert_eq!(findings.len(), 1);
    assert!(findings[0].evidence.len() <= 64);
}

#[test]
fn confidence_table_matches_the_contract() {
    let set = |items: &[Indicator]| items.iter().copied().collect::<BTreeSet<_>>();
    assert_eq!(confidence(&set(&[]), false), None);
    assert_eq!(
        confidence(&set(&[Indicator::I1]), false),
        Some(Confidence::Low)
    );
    assert_eq!(
        confidence(&set(&[Indicator::I2]), false),
        Some(Confidence::Medium)
    );
    assert_eq!(
        confidence(&set(&[Indicator::I1, Indicator::I3]), false),
        Some(Confidence::Medium)
    );
    assert_eq!(
        confidence(&set(&[Indicator::I2, Indicator::I3]), false),
        Some(Confidence::High)
    );
    assert_eq!(
        confidence(&set(&[Indicator::I2, Indicator::I4]), false),
        Some(Confidence::High)
    );
    assert_eq!(
        confidence(&set(&[Indicator::I2, Indicator::I4]), true),
        Some(Confidence::Low)
    );
    assert_eq!(
        confidence(&set(&[Indicator::I3]), false),
        Some(Confidence::Low)
    );
}

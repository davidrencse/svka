use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use svka_analyze::arp::Confidence;
use svka_analyze::gateway::{GatewayIdentity, GatewayWatch, Indicator, RedirectWatch, confidence};
use svka_parse::Mac;

const PROFILE: &str = "wifi:cafe";
const REAL: Mac = Mac([0x02, 0, 0, 0, 0, 0x01]);
const ROGUE: Mac = Mac([0x02, 0, 0, 0, 0, 0x66]);

fn gateway(last: u8, mac: Mac) -> GatewayIdentity {
    GatewayIdentity {
        interface: 3,
        gateway: IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)),
        mac: Some(mac),
    }
}

fn indicators(events: &[svka_analyze::gateway::GatewayEvent]) -> BTreeSet<Indicator> {
    events.iter().map(|event| event.indicator).collect()
}

#[test]
fn a_stable_gateway_and_a_change_after_link_down_raise_nothing_strong() {
    let mut watch = GatewayWatch::new();
    for round in 0..10 {
        assert!(
            watch
                .observe(PROFILE, gateway(1, REAL), round * 1000)
                .is_empty()
        );
    }
    watch.link_down(PROFILE, 3);
    let raised = watch.observe(PROFILE, gateway(254, ROGUE), 20_000);
    assert_eq!(indicators(&raised), BTreeSet::from([Indicator::G1]));
    assert_eq!(watch.findings()[0].confidence, Confidence::Low);
}

#[test]
fn a_silent_change_alongside_arp_indicators_is_high() {
    let mut watch = GatewayWatch::new();
    watch.observe(PROFILE, gateway(1, REAL), 0);
    watch.note_mitm_indicator(3, 9_000);
    let raised = watch.observe(PROFILE, gateway(1, ROGUE), 10_000);
    assert_eq!(
        indicators(&raised),
        BTreeSet::from([Indicator::G1, Indicator::G2, Indicator::G3])
    );
    let finding = &watch.findings()[0];
    assert_eq!(finding.confidence, Confidence::High);
    assert_eq!(finding.evidence_class, "suspected");
}

#[test]
fn a_required_trusted_gateway_set_turns_an_untrusted_gateway_into_a_violation() {
    let mut watch = GatewayWatch::new();
    watch.trust(
        PROFILE,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        Some(REAL),
        true,
    );
    assert!(watch.observe(PROFILE, gateway(1, REAL), 0).is_empty());
    let raised = watch.observe(PROFILE, gateway(1, ROGUE), 5_000);
    assert_eq!(
        indicators(&raised),
        BTreeSet::from([Indicator::G1, Indicator::G2])
    );
    let finding = &watch.findings()[0];
    assert_eq!(finding.confidence, Confidence::Medium);
    assert_eq!(finding.evidence_class, "confirmed_violation");
}

#[test]
fn gateway_confidence_table() {
    let set = |items: &[Indicator]| items.iter().copied().collect::<BTreeSet<_>>();
    assert_eq!(confidence(&set(&[])), None);
    assert_eq!(confidence(&set(&[Indicator::G1])), Some(Confidence::Low));
    assert_eq!(
        confidence(&set(&[Indicator::G1, Indicator::G2])),
        Some(Confidence::Medium)
    );
    assert_eq!(
        confidence(&set(&[Indicator::G2, Indicator::G3])),
        Some(Confidence::High)
    );
}

#[test]
fn redirects_are_reported_and_elevated_by_a_matching_route_exception() {
    let mut watch = RedirectWatch::new();
    let attacker = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 66));
    let target = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    watch.observe(
        3,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        attacker,
        Some(target),
        100,
    );
    watch.observe(
        3,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        attacker,
        Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
        100,
    );
    watch.set_accept_redirects(true);
    assert!(!watch.route_exception(target, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 200));
    assert!(watch.route_exception(target, attacker, 200));
    let findings = watch.findings();
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].confidence, Confidence::High);
    assert_eq!(findings[1].confidence, Confidence::Low);
    assert_eq!(findings[0].accept_redirects, Some(true));
    for index in 0..300u64 {
        watch.observe(3, attacker, attacker, None, index);
    }
    assert_eq!(watch.findings().len(), 256);
    assert_eq!(watch.dropped, 46);
}

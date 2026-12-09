use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use svka_analyze::arp::Confidence;
use svka_analyze::dns::{DnsWatch, Indicator, confidence, is_internal, parse_results};
use svka_parse::{DnsMessage, DnsQuestion, DnsRecord, RecordData};

const HOST: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 7, 50));
const RESOLVER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 7, 1));
const ATTACKER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 7, 66));

fn message(id: u16, response: bool, name: &str, answers: &[Ipv4Addr]) -> DnsMessage {
    DnsMessage {
        id,
        flags: if response { 0x8180 } else { 0x0100 },
        response,
        opcode: 0,
        rcode: 0,
        questions: vec![DnsQuestion {
            name: name.to_owned(),
            record_type: 1,
            class: 1,
        }],
        answers: answers
            .iter()
            .map(|address| DnsRecord {
                name: name.to_owned(),
                record_type: 1,
                class: 1,
                ttl: 60,
                data: RecordData::A { address: *address },
            })
            .collect(),
        authority: Vec::new(),
        additional: Vec::new(),
        records_declared: u32::try_from(answers.len() + 1).expect("count"),
    }
}

fn indicators(events: &[svka_analyze::dns::DnsEvent]) -> BTreeSet<Indicator> {
    events.iter().map(|event| event.indicator).collect()
}

#[test]
fn an_ordinary_lookup_raises_nothing() {
    let mut watch = DnsWatch::new();
    let real = [Ipv4Addr::new(140, 82, 112, 3)];
    assert!(
        watch
            .observe_message(
                HOST,
                RESOLVER,
                50_000,
                53,
                &message(7, false, "github.com.", &[]),
                0
            )
            .is_empty()
    );
    assert!(
        watch
            .observe_message(
                RESOLVER,
                HOST,
                53,
                50_000,
                &message(7, true, "github.com.", &real),
                20
            )
            .is_empty()
    );
    assert!(
        watch
            .observe_message(
                RESOLVER,
                HOST,
                53,
                50_000,
                &message(7, true, "github.com.", &real),
                25
            )
            .is_empty()
    );
    assert!(watch.findings().is_empty());
}

#[test]
fn s_dns_spoof_01_a_racing_forged_answer() {
    let mut watch = DnsWatch::new();
    let real = [Ipv4Addr::new(140, 82, 112, 3)];
    let forged = [Ipv4Addr::new(203, 0, 113, 66)];
    watch.observe_message(
        HOST,
        RESOLVER,
        50_001,
        53,
        &message(9, false, "github.com.", &[]),
        0,
    );
    let first = watch.observe_message(
        ATTACKER,
        HOST,
        53,
        50_001,
        &message(9, true, "github.com.", &forged),
        3,
    );
    let second = watch.observe_message(
        RESOLVER,
        HOST,
        53,
        50_001,
        &message(9, true, "github.com.", &real),
        20,
    );
    assert_eq!(indicators(&first), BTreeSet::from([Indicator::Q4]));
    assert!(indicators(&second).contains(&Indicator::Q1));
    let findings = watch.findings();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].confidence, Confidence::High);
}

#[test]
fn s_captive_01_public_name_to_a_private_address_unless_split() {
    let mut watch = DnsWatch::new();
    let raised = watch.observe_answer(
        "www.example.com",
        &[IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))],
        0,
    );
    assert_eq!(indicators(&raised), BTreeSet::from([Indicator::Q3]));
    assert_eq!(watch.findings()[0].confidence, Confidence::Medium);
    assert!(
        watch
            .observe_answer(
                "printer.local",
                &[IpAddr::V4(Ipv4Addr::new(10, 1, 1, 2))],
                0
            )
            .is_empty()
    );
    assert!(
        watch
            .observe_answer("intranet", &[IpAddr::V4(Ipv4Addr::new(10, 1, 1, 3))], 0)
            .is_empty()
    );
    let mut split = DnsWatch::new();
    split.allow_split("corp.example.com");
    assert!(
        split
            .observe_answer(
                "wiki.corp.example.com.",
                &[IpAddr::V4(Ipv4Addr::new(10, 2, 0, 9))],
                0
            )
            .is_empty()
    );
}

#[test]
fn an_answer_leaving_every_known_range_is_low() {
    let mut watch = DnsWatch::new();
    watch.observe_answer(
        "bank.example",
        &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))],
        0,
    );
    assert!(
        watch
            .observe_answer(
                "bank.example",
                &[IpAddr::V4(Ipv4Addr::new(198, 51, 7, 8))],
                1
            )
            .is_empty()
    );
    let raised = watch.observe_answer(
        "bank.example",
        &[IpAddr::V4(Ipv4Addr::new(203, 0, 113, 66))],
        2,
    );
    assert_eq!(indicators(&raised), BTreeSet::from([Indicator::Q2]));
    assert_eq!(watch.findings()[0].confidence, Confidence::Low);
}

#[test]
fn helpers() {
    assert!(is_internal("100.64.0.1".parse().expect("cgnat")));
    assert!(is_internal("fe80::1".parse().expect("link local")));
    assert!(is_internal("::ffff:192.168.0.1".parse().expect("mapped")));
    assert!(!is_internal("8.8.8.8".parse().expect("public")));
    assert_eq!(
        parse_results(&[
            "::ffff:140.82.112.3".to_owned(),
            "type:  5 github.com".to_owned(),
            "2001:db8::1".to_owned()
        ]),
        vec![
            "140.82.112.3".parse::<IpAddr>().expect("v4"),
            "2001:db8::1".parse::<IpAddr>().expect("v6")
        ]
    );
    let set = |items: &[Indicator]| items.iter().copied().collect::<BTreeSet<_>>();
    assert_eq!(confidence(&set(&[Indicator::Q2])), Some(Confidence::Low));
    assert_eq!(confidence(&set(&[Indicator::Q3])), Some(Confidence::Medium));
    assert_eq!(confidence(&set(&[Indicator::Q4])), Some(Confidence::High));
    assert_eq!(confidence(&set(&[])), None);
}

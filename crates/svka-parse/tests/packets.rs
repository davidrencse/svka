use std::net::{Ipv4Addr, Ipv6Addr};

use svka_parse::{
    Application, ArpKind, Frame, Icmpv4, Icmpv6, Mac, NdpOption, Network, ParseCounters,
    ParseError, RecordData, RouterPreference, Transport, parse_dns, parse_ethernet, parse_null,
};

const HOST: [u8; 6] = [0x02, 0, 0, 0, 0, 0x10];
const GATEWAY: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];

fn ethernet(ethertype: u16, vlan: Option<u16>, body: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&HOST);
    frame.extend_from_slice(&GATEWAY);
    if let Some(tag) = vlan {
        frame.extend_from_slice(&0x8100u16.to_be_bytes());
        frame.extend_from_slice(&tag.to_be_bytes());
    }
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(body);
    frame
}

fn ipv4(protocol: u8, source: [u8; 4], destination: [u8; 4], body: &[u8]) -> Vec<u8> {
    let total = u16::try_from(20 + body.len()).expect("length");
    let mut packet = vec![0x45, 0];
    packet.extend_from_slice(&total.to_be_bytes());
    packet.extend_from_slice(&[0, 0, 0, 0, 64, protocol, 0, 0]);
    packet.extend_from_slice(&source);
    packet.extend_from_slice(&destination);
    packet.extend_from_slice(body);
    packet
}

fn ipv6(next: u8, hop_limit: u8, source: Ipv6Addr, destination: Ipv6Addr, body: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x60, 0, 0, 0];
    packet.extend_from_slice(&u16::try_from(body.len()).expect("length").to_be_bytes());
    packet.push(next);
    packet.push(hop_limit);
    packet.extend_from_slice(&source.octets());
    packet.extend_from_slice(&destination.octets());
    packet.extend_from_slice(body);
    packet
}

fn udp(source: u16, destination: u16, body: &[u8]) -> Vec<u8> {
    let mut datagram = Vec::new();
    datagram.extend_from_slice(&source.to_be_bytes());
    datagram.extend_from_slice(&destination.to_be_bytes());
    datagram.extend_from_slice(&u16::try_from(8 + body.len()).expect("length").to_be_bytes());
    datagram.extend_from_slice(&[0, 0]);
    datagram.extend_from_slice(body);
    datagram
}

fn arp(operation: u16, sender_ip: [u8; 4], target_ip: [u8; 4]) -> Vec<u8> {
    let mut body = vec![0, 1, 8, 0, 6, 4];
    body.extend_from_slice(&operation.to_be_bytes());
    body.extend_from_slice(&GATEWAY);
    body.extend_from_slice(&sender_ip);
    body.extend_from_slice(&[0; 6]);
    body.extend_from_slice(&target_ip);
    ethernet(0x0806, None, &body)
}

fn dns_response() -> Vec<u8> {
    let mut message = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
    for label in ["www", "Example", "com"] {
        message.push(u8::try_from(label.len()).expect("label"));
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    message.extend_from_slice(&[0, 1, 0, 1]);
    message.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6]);
    message.extend_from_slice(&[3, b'c', b'd', b'n', 0xc0, 16]);
    message.extend_from_slice(&[0xc0, 45, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 93, 184, 216, 34]);
    message
}

fn dhcp_offer() -> Vec<u8> {
    let mut message = vec![2, 1, 6, 0];
    message.extend_from_slice(&0xdead_beefu32.to_be_bytes());
    message.extend_from_slice(&[0; 4]);
    message.extend_from_slice(&[0; 4]);
    message.extend_from_slice(&[192, 168, 1, 50]);
    message.extend_from_slice(&[0; 4]);
    message.extend_from_slice(&[0; 4]);
    let mut hardware = [0u8; 16];
    hardware[..6].copy_from_slice(&HOST);
    message.extend_from_slice(&hardware);
    message.extend_from_slice(&[0; 192]);
    message.extend_from_slice(&[0x63, 0x82, 0x53, 0x63]);
    message.extend_from_slice(&[53, 1, 2]);
    message.extend_from_slice(&[54, 4, 192, 168, 1, 1]);
    message.extend_from_slice(&[1, 4, 255, 255, 255, 0]);
    message.extend_from_slice(&[3, 4, 192, 168, 1, 1]);
    message.extend_from_slice(&[6, 8, 192, 168, 1, 1, 9, 9, 9, 9]);
    message.extend_from_slice(&[51, 4, 0, 0, 0x0e, 0x10]);
    message.extend_from_slice(&[15, 4, b'h', b'o', b'm', b'e']);
    message.extend_from_slice(&[121, 6, 8, 10, 192, 168, 1, 254]);
    message.push(0);
    message.extend_from_slice(&[252, 4, b'w', b'p', b'a', b'd']);
    message.push(0);
    message.push(255);
    message
}

fn router_advertisement() -> Vec<u8> {
    let mut message = vec![134, 0, 0, 0, 64, 0x08, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0];
    message.extend_from_slice(&[1, 1]);
    message.extend_from_slice(&GATEWAY);
    message.extend_from_slice(&[3, 4, 64, 0xc0]);
    message.extend_from_slice(&86_400u32.to_be_bytes());
    message.extend_from_slice(&14_400u32.to_be_bytes());
    message.extend_from_slice(&[0; 4]);
    message.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0).octets());
    message.extend_from_slice(&[25, 3, 0, 0]);
    message.extend_from_slice(&600u32.to_be_bytes());
    message.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x53).octets());
    message
}

fn link_local(last: u16) -> Ipv6Addr {
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, last)
}

fn udp_application(frame: &Frame) -> Option<&Application> {
    match frame.transport()? {
        Transport::Udp { application, .. } => application.as_deref(),
        _ => None,
    }
}

#[test]
fn arp_messages_are_classified() {
    let cases = [
        (
            arp(2, [192, 168, 1, 1], [192, 168, 1, 1]),
            ArpKind::GratuitousReply,
        ),
        (
            arp(1, [192, 168, 1, 1], [192, 168, 1, 1]),
            ArpKind::GratuitousRequest,
        ),
        (arp(1, [0, 0, 0, 0], [192, 168, 1, 7]), ArpKind::Probe),
        (
            arp(1, [192, 168, 1, 1], [192, 168, 1, 10]),
            ArpKind::Request,
        ),
        (arp(2, [192, 168, 1, 1], [192, 168, 1, 10]), ArpKind::Reply),
        (arp(9, [192, 168, 1, 1], [192, 168, 1, 10]), ArpKind::Other),
    ];
    for (bytes, kind) in cases {
        let frame = parse_ethernet(&bytes).expect("arp");
        let Network::Arp(message) = frame.network else {
            panic!("not arp");
        };
        assert_eq!(message.kind, kind);
        assert_eq!(message.sender_mac, Mac(GATEWAY));
        assert_eq!(frame.source_mac, Some(Mac(GATEWAY)));
    }
    let mut wrong = arp(2, [192, 168, 1, 1], [192, 168, 1, 10]);
    wrong[18] = 8;
    assert_eq!(parse_ethernet(&wrong), Err(ParseError::BadHardware));
}

#[test]
fn dns_response_follows_compression_and_lowercases_names() {
    let bytes = ethernet(
        0x0800,
        Some(20),
        &ipv4(
            17,
            [9, 9, 9, 9],
            [192, 168, 1, 50],
            &udp(53, 50_000, &dns_response()),
        ),
    );
    let frame = parse_ethernet(&bytes).expect("frame");
    assert_eq!(frame.vlans, vec![20]);
    let Some(Application::Dns(message)) = udp_application(&frame) else {
        panic!("dns {frame:?}");
    };
    assert!(message.response && message.recursion_available() && !message.truncated());
    assert_eq!(message.questions[0].name, "www.example.com.");
    assert_eq!(
        message.answers[0].data,
        RecordData::Cname {
            name: "cdn.example.com.".to_owned()
        }
    );
    assert_eq!(message.answers[1].name, "cdn.example.com.");
    assert_eq!(
        message.answers[1].data,
        RecordData::A {
            address: Ipv4Addr::new(93, 184, 216, 34)
        }
    );
    assert_eq!(message.records_declared, 3);
}

#[test]
fn dns_rejects_loops_forward_pointers_and_floods() {
    let mut looped = vec![0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    looped.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
    assert_eq!(parse_dns(&looped), Err(ParseError::NameLoop));
    let mut forward = vec![0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    forward.extend_from_slice(&[0xc0, 14, 1, b'a', 0, 0, 1, 0, 1]);
    assert_eq!(parse_dns(&forward), Err(ParseError::NameLoop));
    let mut flood = vec![0, 1, 0x80, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0];
    for _ in 0..100 {
        flood.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 1, 2, 3, 4]);
    }
    assert_eq!(parse_dns(&flood), Err(ParseError::TooManyRecords));
    let mut long = vec![0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for _ in 0..5 {
        long.push(63);
        long.extend_from_slice(&[b'a'; 63]);
    }
    long.extend_from_slice(&[0, 0, 1, 0, 1]);
    assert_eq!(parse_dns(&long), Err(ParseError::NameTooLong));
    let mut odd = vec![0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    odd.extend_from_slice(&[3, b'a', b'.', 0x07, 0, 0, 1, 0, 1]);
    assert_eq!(
        parse_dns(&odd).expect("escaped").questions[0].name,
        "a\\.\\007."
    );
}

#[test]
fn dhcp_offer_options_are_extracted() {
    let bytes = ethernet(
        0x0800,
        None,
        &ipv4(
            17,
            [192, 168, 1, 1],
            [255, 255, 255, 255],
            &udp(67, 68, &dhcp_offer()),
        ),
    );
    let frame = parse_ethernet(&bytes).expect("frame");
    let Some(Application::Dhcpv4(offer)) = udp_application(&frame) else {
        panic!("dhcp {frame:?}");
    };
    assert_eq!(offer.message_name(), "offer");
    assert_eq!(offer.transaction_id, 0xdead_beef);
    assert_eq!(offer.client_mac, Some(Mac(HOST)));
    assert_eq!(offer.server_identifier, Some(Ipv4Addr::new(192, 168, 1, 1)));
    assert_eq!(offer.routers, vec![Ipv4Addr::new(192, 168, 1, 1)]);
    assert_eq!(
        offer.dns_servers,
        vec![Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(9, 9, 9, 9)]
    );
    assert_eq!(offer.lease_seconds, Some(3600));
    assert_eq!(offer.domain_name.as_deref(), Some("home"));
    assert_eq!(offer.classless_routes.len(), 1);
    assert_eq!(
        offer.classless_routes[0].destination,
        Ipv4Addr::new(10, 0, 0, 0)
    );
    assert_eq!(offer.classless_routes[0].prefix_length, 8);
    assert_eq!(
        offer.classless_routes[0].router,
        Ipv4Addr::new(192, 168, 1, 254)
    );
    assert_eq!(offer.wpad.as_deref(), Some("wpad"));
    assert_eq!(offer.option_codes, vec![53, 54, 1, 3, 6, 51, 15, 121, 252]);
    let mut bad = dhcp_offer();
    bad[236] = 0;
    let frame = parse_ethernet(&ethernet(
        0x0800,
        None,
        &ipv4(
            17,
            [192, 168, 1, 1],
            [255, 255, 255, 255],
            &udp(67, 68, &bad),
        ),
    ))
    .expect("frame survives a bad application payload");
    assert_eq!(frame.application_error(), Some(ParseError::BadCookie));
}

#[test]
fn router_advertisement_behind_an_extension_header() {
    let mut body = vec![58, 0, 0, 0, 0, 0, 0, 0];
    body.extend_from_slice(&router_advertisement());
    let bytes = ethernet(
        0x86dd,
        None,
        &ipv6(
            0,
            255,
            link_local(1),
            Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1),
            &body,
        ),
    );
    let frame = parse_ethernet(&bytes).expect("frame");
    let Network::Ipv6 { header, transport } = &frame.network else {
        panic!("ipv6");
    };
    assert_eq!((header.hop_limit, header.next_header), (255, 58));
    let Transport::Icmpv6(message) = transport else {
        panic!("icmpv6 {transport:?}");
    };
    let Icmpv6::RouterAdvertisement {
        current_hop_limit,
        preference,
        router_lifetime_seconds,
        options,
        ..
    } = message
    else {
        panic!("ra");
    };
    assert_eq!(*current_hop_limit, 64);
    assert_eq!(*preference, RouterPreference::High);
    assert_eq!(*router_lifetime_seconds, 1800);
    assert_eq!(message.link_address(), Some(Mac(GATEWAY)));
    assert!(options.iter().any(|option| matches!(option, NdpOption::Prefix(info) if info.prefix_length == 64 && info.on_link && info.autonomous)));
    assert!(options.iter().any(|option| matches!(option, NdpOption::RecursiveDns { lifetime_seconds: 600, servers } if servers.len() == 1)));
}

#[test]
fn neighbor_advertisement_and_zero_length_option() {
    let mut message = vec![136, 0, 0, 0, 0xa0, 0, 0, 0];
    message.extend_from_slice(&link_local(1).octets());
    message.extend_from_slice(&[2, 1]);
    message.extend_from_slice(&HOST);
    let bytes = ethernet(
        0x86dd,
        None,
        &ipv6(58, 255, link_local(9), link_local(2), &message),
    );
    let frame = parse_ethernet(&bytes).expect("frame");
    let Some(Transport::Icmpv6(Icmpv6::NeighborAdvertisement {
        router,
        solicited,
        override_flag,
        target,
        ..
    })) = frame.transport()
    else {
        panic!("na");
    };
    assert!(*router && !*solicited && *override_flag);
    assert_eq!(*target, link_local(1));
    message.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
    let frame = parse_ethernet(&ethernet(
        0x86dd,
        None,
        &ipv6(58, 255, link_local(9), link_local(2), &message),
    ))
    .expect("frame");
    assert_eq!(frame.application_error(), Some(ParseError::BadOption));
}

#[test]
fn icmp_redirect_names_the_new_gateway() {
    let mut message = vec![5, 1, 0, 0, 192, 168, 1, 66];
    message.extend_from_slice(&ipv4(6, [192, 168, 1, 50], [8, 8, 8, 8], &[0; 8]));
    let bytes = ethernet(
        0x0800,
        None,
        &ipv4(1, [192, 168, 1, 1], [192, 168, 1, 50], &message),
    );
    let frame = parse_ethernet(&bytes).expect("frame");
    assert_eq!(
        frame.transport(),
        Some(&Transport::Icmpv4(Icmpv4::Redirect {
            code: 1,
            gateway: Ipv4Addr::new(192, 168, 1, 66),
            original_destination: Some(Ipv4Addr::new(8, 8, 8, 8)),
        }))
    );
}

#[test]
fn loopback_null_link_and_fragments() {
    let mut bytes = 2u32.to_le_bytes().to_vec();
    bytes.extend_from_slice(&ipv4(
        17,
        [127, 0, 0, 1],
        [127, 0, 0, 1],
        &udp(53, 40_000, &dns_response()),
    ));
    let frame = parse_null(&bytes).expect("null");
    assert!(frame.source_mac.is_none());
    assert!(matches!(udp_application(&frame), Some(Application::Dns(_))));
    assert_eq!(parse_null(&[9, 0, 0, 0]), Err(ParseError::BadVersion));
    let mut fragment = ipv4(17, [1, 1, 1, 1], [2, 2, 2, 2], &[0; 16]);
    fragment[6] = 0x00;
    fragment[7] = 0x10;
    let frame = parse_ethernet(&ethernet(0x0800, None, &fragment)).expect("fragment");
    assert_eq!(frame.transport(), Some(&Transport::Fragment));
}

#[test]
fn every_truncation_of_every_sample_is_handled() {
    let samples = [
        arp(2, [192, 168, 1, 1], [192, 168, 1, 1]),
        ethernet(
            0x0800,
            Some(5),
            &ipv4(17, [9, 9, 9, 9], [1, 1, 1, 1], &udp(53, 1, &dns_response())),
        ),
        ethernet(
            0x0800,
            None,
            &ipv4(17, [1, 1, 1, 1], [2, 2, 2, 2], &udp(67, 68, &dhcp_offer())),
        ),
        ethernet(
            0x86dd,
            None,
            &ipv6(
                58,
                255,
                link_local(1),
                link_local(2),
                &router_advertisement(),
            ),
        ),
    ];
    let mut counters = ParseCounters::default();
    for sample in &samples {
        for end in 0..=sample.len() {
            let result = parse_ethernet(&sample[..end]);
            counters.record(&result);
            if let Ok(frame) = result {
                let text = serde_json::to_string(&frame).expect("serialize");
                let back: Frame = serde_json::from_str(&text).expect("round trip");
                assert_eq!(back, frame);
            }
        }
    }
    assert!(counters.parsed > 0);
    assert!(
        counters
            .failed
            .get(&ParseError::Truncated)
            .copied()
            .unwrap_or(0)
            > 0
    );
    assert!(!counters.application_failed.is_empty());
}

#[test]
fn mac_text_round_trips() {
    let mac = Mac::try_from("02:00:00:00:00:0a".to_owned()).expect("mac");
    assert_eq!(mac.to_string(), "02:00:00:00:00:0a");
    assert!(!mac.is_multicast() && !mac.is_broadcast() && !mac.is_zero());
    assert!(Mac::try_from("02:00:00:00:00".to_owned()).is_err());
    assert!(Mac::try_from("02:00:00:00:00:0a:0b".to_owned()).is_err());
    assert!(Mac::try_from("zz:00:00:00:00:0a".to_owned()).is_err());
}

#[test]
fn pcap_files_replay_into_frames() {
    let first = arp(2, [192, 168, 1, 1], [192, 168, 1, 1]);
    let second = ethernet(
        0x0800,
        None,
        &ipv4(17, [9, 9, 9, 9], [1, 1, 1, 1], &udp(53, 1, &dns_response())),
    );
    let file = svka_parse::write_pcap(&[(1_500_000_000, &first), (2_000_000_001, &second)]);
    let packets: Vec<_> = svka_parse::CaptureReader::new(&file)
        .expect("pcap")
        .collect::<Result<_, _>>()
        .expect("packets");
    assert_eq!(packets.len(), 2);
    assert_eq!(packets[0].timestamp_ns, 1_500_000_000);
    assert_eq!(packets[1].timestamp_ns, 2_000_000_001);
    assert!(matches!(
        packets[0]
            .link
            .parse(&packets[0].data)
            .expect("frame")
            .network,
        Network::Arp(_)
    ));
    let mut cut = file.clone();
    cut.truncate(file.len() - 3);
    let results: Vec<_> = svka_parse::CaptureReader::new(&cut)
        .expect("pcap")
        .collect();
    assert_eq!(results.len(), 2);
    assert_eq!(results[1], Err(ParseError::Truncated));
    let mut big = vec![0xa1, 0xb2, 0xc3, 0xd4, 0, 2, 0, 4];
    big.extend_from_slice(&[0; 8]);
    big.extend_from_slice(&65_535u32.to_be_bytes());
    big.extend_from_slice(&1u32.to_be_bytes());
    big.extend_from_slice(&3u32.to_be_bytes());
    big.extend_from_slice(&7u32.to_be_bytes());
    big.extend_from_slice(&u32::try_from(first.len()).expect("length").to_be_bytes());
    big.extend_from_slice(&u32::try_from(first.len()).expect("length").to_be_bytes());
    big.extend_from_slice(&first);
    let packet = svka_parse::CaptureReader::new(&big)
        .expect("big endian")
        .next()
        .expect("one")
        .expect("packet");
    assert_eq!(packet.timestamp_ns, 3_000_007_000);
    assert!(svka_parse::CaptureReader::new(&[0; 24]).is_err());
}

fn block(kind: u32, body: &[u8]) -> Vec<u8> {
    let padded = body.len().div_ceil(4) * 4;
    let total = u32::try_from(12 + padded).expect("length");
    let mut out = kind.to_le_bytes().to_vec();
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(body);
    out.resize(8 + padded, 0);
    out.extend_from_slice(&total.to_le_bytes());
    out
}

#[test]
fn pcapng_sections_interfaces_and_resolution() {
    let frame = arp(1, [192, 168, 1, 50], [192, 168, 1, 1]);
    let mut section = 0x1a2b_3c4du32.to_le_bytes().to_vec();
    section.extend_from_slice(&[1, 0, 0, 0]);
    section.extend_from_slice(&u64::MAX.to_le_bytes());
    let mut interface = vec![1, 0, 0, 0];
    interface.extend_from_slice(&65_535u32.to_le_bytes());
    interface.extend_from_slice(&[9, 0, 1, 0, 9, 0, 0, 0, 0, 0, 0, 0]);
    let ticks: u64 = 5_000_000_123;
    let mut enhanced = 0u32.to_le_bytes().to_vec();
    enhanced.extend_from_slice(&u32::try_from(ticks >> 32).expect("high").to_le_bytes());
    enhanced.extend_from_slice(
        &u32::try_from(ticks & 0xffff_ffff)
            .expect("low")
            .to_le_bytes(),
    );
    enhanced.extend_from_slice(&u32::try_from(frame.len()).expect("length").to_le_bytes());
    enhanced.extend_from_slice(&u32::try_from(frame.len()).expect("length").to_le_bytes());
    enhanced.extend_from_slice(&frame);
    let mut file = block(0x0a0d_0d0a, &section);
    file.extend(block(1, &interface));
    file.extend(block(6, &enhanced));
    file.extend(block(0x0bad, &[1, 2, 3, 4]));
    let packets: Vec<_> = svka_parse::CaptureReader::new(&file)
        .expect("pcapng")
        .collect::<Result<_, _>>()
        .expect("packets");
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].timestamp_ns, 5_000_000_123);
    assert_eq!(packets[0].link, svka_parse::LinkType::Ethernet);
    let mut orphan = block(0x0a0d_0d0a, &section);
    orphan.extend(block(6, &enhanced));
    let results: Vec<_> = svka_parse::CaptureReader::new(&orphan)
        .expect("pcapng")
        .collect();
    assert_eq!(results, vec![Err(ParseError::BadOption)]);
}

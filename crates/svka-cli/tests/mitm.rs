use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use svka_parse::write_pcap;

const HOST: [u8; 6] = [0x02, 0, 0, 0, 0, 0x50];
const GATEWAY: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
const ATTACKER: [u8; 6] = [0x02, 0, 0, 0, 0, 0x66];
const GATEWAY_IP: [u8; 4] = [192, 168, 7, 1];
const ATTACKER_IP: [u8; 4] = [192, 168, 7, 66];
const HOST_IP: [u8; 4] = [192, 168, 7, 50];

fn ethernet(source: [u8; 6], destination: [u8; 6], ethertype: u16, body: &[u8]) -> Vec<u8> {
    let mut frame = destination.to_vec();
    frame.extend_from_slice(&source);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(body);
    frame
}

fn arp(operation: u16, sender: [u8; 6], sender_ip: [u8; 4], target_ip: [u8; 4]) -> Vec<u8> {
    let mut body = vec![0, 1, 8, 0, 6, 4];
    body.extend_from_slice(&operation.to_be_bytes());
    body.extend_from_slice(&sender);
    body.extend_from_slice(&sender_ip);
    body.extend_from_slice(&[0; 6]);
    body.extend_from_slice(&target_ip);
    ethernet(sender, [0xff; 6], 0x0806, &body)
}

fn ipv4(protocol: u8, source: [u8; 4], destination: [u8; 4], body: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x45, 0];
    packet.extend_from_slice(
        &u16::try_from(20 + body.len())
            .expect("length")
            .to_be_bytes(),
    );
    packet.extend_from_slice(&[0, 0, 0, 0, 64, protocol, 0, 0]);
    packet.extend_from_slice(&source);
    packet.extend_from_slice(&destination);
    packet.extend_from_slice(body);
    packet
}

fn udp(source: u16, destination: u16, body: &[u8]) -> Vec<u8> {
    let mut datagram = source.to_be_bytes().to_vec();
    datagram.extend_from_slice(&destination.to_be_bytes());
    datagram.extend_from_slice(&u16::try_from(8 + body.len()).expect("length").to_be_bytes());
    datagram.extend_from_slice(&[0, 0]);
    datagram.extend_from_slice(body);
    datagram
}

fn dhcp(kind: u8, xid: u32, server: [u8; 4], router: [u8; 4]) -> Vec<u8> {
    let mut message = vec![2, 1, 6, 0];
    message.extend_from_slice(&xid.to_be_bytes());
    message.extend_from_slice(&[0; 8]);
    message.extend_from_slice(&HOST_IP);
    message.extend_from_slice(&[0; 8]);
    let mut hardware = [0u8; 16];
    hardware[..6].copy_from_slice(&HOST);
    message.extend_from_slice(&hardware);
    message.extend_from_slice(&[0; 192]);
    message.extend_from_slice(&[0x63, 0x82, 0x53, 0x63, 53, 1, kind, 54, 4]);
    message.extend_from_slice(&server);
    message.extend_from_slice(&[3, 4]);
    message.extend_from_slice(&router);
    message.extend_from_slice(&[6, 4]);
    message.extend_from_slice(&router);
    message.push(255);
    message
}

fn dhcp_frame(source: [u8; 6], kind: u8, xid: u32, server: [u8; 4], router: [u8; 4]) -> Vec<u8> {
    ethernet(
        source,
        [0xff; 6],
        0x0800,
        &ipv4(
            17,
            server,
            [255; 4],
            &udp(67, 68, &dhcp(kind, xid, server, router)),
        ),
    )
}

fn router_advertisement(source: [u8; 6], last: u8, lifetime: u16) -> Vec<u8> {
    let mut message = vec![134, 0, 0, 0, 64, 0];
    message.extend_from_slice(&lifetime.to_be_bytes());
    message.extend_from_slice(&[0; 8]);
    message.extend_from_slice(&[1, 1]);
    message.extend_from_slice(&source);
    let mut packet = vec![0x60, 0, 0, 0];
    packet.extend_from_slice(&u16::try_from(message.len()).expect("length").to_be_bytes());
    packet.extend_from_slice(&[58, 255]);
    let mut link_local = [0u8; 16];
    link_local[0] = 0xfe;
    link_local[1] = 0x80;
    link_local[15] = last;
    packet.extend_from_slice(&link_local);
    let mut all_nodes = [0u8; 16];
    all_nodes[0] = 0xff;
    all_nodes[1] = 0x02;
    all_nodes[15] = 1;
    packet.extend_from_slice(&all_nodes);
    packet.extend_from_slice(&message);
    ethernet(source, [0x33, 0x33, 0, 0, 0, 1], 0x86dd, &packet)
}

fn redirect() -> Vec<u8> {
    let mut message = vec![5, 1, 0, 0];
    message.extend_from_slice(&ATTACKER_IP);
    message.extend_from_slice(&ipv4(6, HOST_IP, [8, 8, 8, 8], &[0; 8]));
    ethernet(
        ATTACKER,
        HOST,
        0x0800,
        &ipv4(1, GATEWAY_IP, HOST_IP, &message),
    )
}

fn baseline() -> Vec<(u64, Vec<u8>)> {
    let mut packets = vec![
        (1_000, dhcp_frame(GATEWAY, 5, 1, GATEWAY_IP, GATEWAY_IP)),
        (1_100, router_advertisement(GATEWAY, 1, 1800)),
    ];
    for second in 2..20u64 {
        packets.push((second * 1_000, arp(1, HOST, HOST_IP, GATEWAY_IP)));
        packets.push((second * 1_000 + 2, arp(2, GATEWAY, GATEWAY_IP, HOST_IP)));
    }
    packets
}

fn capture(name: &str, packets: &[(u64, Vec<u8>)]) -> PathBuf {
    let directory = std::env::temp_dir().join(format!("svka-mitm-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("directory");
    let path = directory.join(format!("{name}.pcap"));
    let records: Vec<(u64, &[u8])> = packets
        .iter()
        .map(|(millis, data)| (millis * 1_000_000, data.as_slice()))
        .collect();
    std::fs::write(&path, write_pcap(&records)).expect("write capture");
    path
}

fn run(path: &Path) -> (i32, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_svka"))
        .args(["mitm", path.to_str().expect("path"), "--json"])
        .output()
        .expect("run svka");
    let code = output.status.code().unwrap_or(-1);
    let value = serde_json::from_slice(&output.stdout).expect("json output");
    (code, value)
}

fn confidences(report: &Value, section: &str) -> Vec<String> {
    report["report"][section]
        .as_array()
        .map(|findings| {
            findings
                .iter()
                .map(|finding| {
                    finding["confidence"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned()
                })
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn s_normal_01_ordinary_traffic_has_no_indicators() {
    let (code, report) = run(&capture("normal", &baseline()));
    assert_eq!(code, 0);
    for section in ["arp", "dhcp", "ndp", "gateway", "redirects"] {
        assert!(
            confidences(&report, section).is_empty(),
            "{section} {report}"
        );
    }
    assert_eq!(report["report"]["counters"]["arp"], 36);
}

#[test]
fn s_mitm_arp_01_poisoning_the_gateway() {
    let mut packets = baseline();
    for tick in 0..40u64 {
        packets.push((20_000 + tick * 500, arp(2, ATTACKER, GATEWAY_IP, HOST_IP)));
    }
    packets.sort_by_key(|(millis, _)| *millis);
    let (code, report) = run(&capture("arp", &packets));
    assert_eq!(code, 0);
    assert_eq!(confidences(&report, "arp"), vec!["high".to_owned()]);
    let indicators = &report["report"]["arp"][0]["indicators"];
    assert!(
        indicators.as_array().is_some_and(|items| items.len() >= 3),
        "{indicators}"
    );
}

#[test]
fn s_mitm_dhcp_01_rogue_server_races_the_real_one() {
    let mut packets = baseline();
    packets.push((30_000, dhcp_frame(ATTACKER, 2, 9, ATTACKER_IP, ATTACKER_IP)));
    packets.push((30_004, dhcp_frame(GATEWAY, 2, 9, GATEWAY_IP, GATEWAY_IP)));
    let (_, report) = run(&capture("dhcp", &packets));
    assert_eq!(confidences(&report, "dhcp"), vec!["high".to_owned()]);
}

#[test]
fn s_mitm_ra_01_rogue_router_after_deprecation() {
    let mut packets = baseline();
    packets.push((40_000, router_advertisement(GATEWAY, 1, 0)));
    packets.push((40_500, router_advertisement(ATTACKER, 0x66, 9000)));
    let (_, report) = run(&capture("ra", &packets));
    assert_eq!(confidences(&report, "ndp"), vec!["high".to_owned()]);
}

#[test]
fn s_mitm_icmp_01_redirect_is_reported() {
    let mut packets = baseline();
    packets.push((50_000, redirect()));
    let (_, report) = run(&capture("icmp", &packets));
    assert_eq!(confidences(&report, "redirects"), vec!["low".to_owned()]);
    assert_eq!(
        report["report"]["redirects"][0]["redirect"]["new_gateway"],
        "192.168.7.66"
    );
}

#[test]
fn s_malformed_01_damaged_captures_keep_partial_results() {
    let mut packets = baseline();
    packets.push((60_000, vec![0xff; 9]));
    packets.push((
        60_001,
        arp(2, ATTACKER, GATEWAY_IP, GATEWAY_IP)[..20].to_vec(),
    ));
    let path = capture("malformed", &packets);
    let mut bytes = std::fs::read(&path).expect("read");
    bytes.extend_from_slice(&[1, 2, 3]);
    std::fs::write(&path, bytes).expect("write");
    let (code, report) = run(&path);
    assert_eq!(code, 65);
    assert_eq!(report["frames"], 40);
    assert_eq!(report["unparsed"]["truncated"], 2);
    assert_eq!(report["file_error"], "truncated");
    let output = Command::new(env!("CARGO_BIN_EXE_svka"))
        .args(["mitm", "Cargo.toml"])
        .output()
        .expect("run svka");
    assert_eq!(output.status.code(), Some(65));
}

fn dns_query(destination: [u8; 4]) -> Vec<u8> {
    let mut message = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["www", "example", "com"] {
        message.push(u8::try_from(label.len()).expect("label"));
        message.extend_from_slice(label.as_bytes());
    }
    message.extend_from_slice(&[0, 0, 1, 0, 1]);
    ethernet(
        HOST,
        GATEWAY,
        0x0800,
        &ipv4(17, HOST_IP, destination, &udp(53_000, 53, &message)),
    )
}

#[test]
fn s_dns_resolver_01_queries_to_a_resolver_the_network_did_not_hand_out() {
    let mut packets = baseline();
    packets.push((20_000, dns_query(GATEWAY_IP)));
    packets.push((20_100, dns_query([203, 0, 113, 53])));
    let path = capture("resolver", &packets);
    let gateway = format!("dns={}", std::net::Ipv4Addr::from(GATEWAY_IP));
    let output = Command::new(env!("CARGO_BIN_EXE_svka"))
        .args(["mitm", path.to_str().expect("path"), &gateway, "--json"])
        .output()
        .expect("run svka");
    let report: Value = serde_json::from_slice(&output.stdout).expect("json");
    let resolvers = report["report"]["resolvers"].as_array().expect("resolvers");
    assert_eq!(resolvers.len(), 1, "{report}");
    assert_eq!(resolvers[0]["resolver"], "203.0.113.53");
    assert_eq!(resolvers[0]["transport"], "do53");
    let (_, learned) = run(&path);
    assert_eq!(
        learned["report"]["resolvers"].as_array().map(Vec::len),
        Some(1),
        "{learned}"
    );
    let bare = capture("resolver-bare", &[(1_000, dns_query([203, 0, 113, 53]))]);
    let (_, unconfigured) = run(&bare);
    assert!(
        unconfigured["report"]["resolvers"]
            .as_array()
            .is_none_or(Vec::is_empty)
    );
}

use std::net::IpAddr;

use svka_analyze::resolver::{DnsTransport, Protocol, ResolverContact, ResolverWatch, transport};

fn ip(text: &str) -> IpAddr {
    text.parse().expect("address")
}

#[test]
fn transports_by_port_and_known_doh_address() {
    assert_eq!(
        transport(Protocol::Udp, ip("192.0.2.1"), 53),
        Some(DnsTransport::Do53)
    );
    assert_eq!(
        transport(Protocol::Tcp, ip("192.0.2.1"), 53),
        Some(DnsTransport::Do53)
    );
    assert_eq!(
        transport(Protocol::Tcp, ip("192.0.2.1"), 853),
        Some(DnsTransport::Dot)
    );
    assert_eq!(
        transport(Protocol::Udp, ip("192.0.2.1"), 853),
        Some(DnsTransport::Doq)
    );
    assert_eq!(
        transport(Protocol::Tcp, ip("2606:4700:4700::1111"), 443),
        Some(DnsTransport::Doh)
    );
    assert_eq!(transport(Protocol::Tcp, ip("192.0.2.1"), 443), None);
    assert_eq!(transport(Protocol::Udp, ip("192.0.2.1"), 5353), None);
}

#[test]
fn loopback_stubs_and_configured_servers_are_quiet() {
    let mut watch = ResolverWatch::new();
    watch.configured(7, &[ip("192.168.1.1"), ip("fe80::1")]);
    let contact = |remote: &str, port: u16| ResolverContact {
        pid: Some(1),
        remote: ip(remote),
        remote_port: port,
        protocol: Protocol::Udp,
        at_ms: 10,
    };
    assert!(!watch.observe(&contact("127.0.0.1", 53)));
    assert!(!watch.observe(&contact("::1", 53)));
    assert!(!watch.observe(&contact("192.168.1.1", 53)));
    assert!(!watch.observe(&contact("fe80::1", 53)));
    assert!(watch.observe(&contact("192.0.2.9", 853)));
    watch.forget_interface(7);
    assert!(!watch.observe(&contact("192.0.2.10", 53)));
    assert_eq!(watch.unevaluated, 1);
    assert_eq!(watch.findings()[0].transport, DnsTransport::Doq);
}

#![cfg(windows)]

use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream, UdpSocket};

use svka_collect_windows::{ProcessAccess, TcpState, snapshot};

#[test]
fn own_sockets_appear_with_our_pid() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind tcp");
    let listen_port = listener.local_addr().expect("addr").port();
    let client = TcpStream::connect(("127.0.0.1", listen_port)).expect("connect");
    let client_port = client.local_addr().expect("addr").port();
    let udp = UdpSocket::bind("127.0.0.1:0").expect("bind udp");
    let udp_port = udp.local_addr().expect("addr").port();
    let pid = std::process::id();
    let host = snapshot().expect("windows snapshot");
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    assert!(host.tcp.iter().any(|entry| entry.pid == pid
        && entry.state == TcpState::Listen
        && entry.local_address == loopback
        && entry.local_port == listen_port));
    assert!(host.tcp.iter().any(|entry| entry.pid == pid
        && entry.state == TcpState::Established
        && entry.local_port == client_port
        && entry.remote_port == listen_port));
    assert!(
        host.udp
            .iter()
            .any(|entry| entry.pid == pid && entry.local_port == udp_port)
    );
    let own = host
        .processes
        .iter()
        .find(|record| record.pid == pid)
        .expect("own process");
    assert_eq!(own.access, ProcessAccess::Full);
    assert!(
        own.image_path
            .as_deref()
            .is_some_and(|path| path.to_ascii_lowercase().ends_with(".exe"))
    );
    assert!(
        own.user_sid
            .as_deref()
            .is_some_and(|sid| sid.starts_with("S-1-"))
    );
    drop((listener, client, udp));
}

#[test]
fn host_tables_are_populated() {
    let host = snapshot().expect("windows snapshot");
    assert!(host.failures.is_empty(), "{:?}", host.failures);
    assert!(host.adapters.iter().any(|adapter| {
        adapter
            .unicast
            .iter()
            .any(|unicast| unicast.address.is_loopback())
    }));
    assert!(!host.routes.is_empty());
    assert!(!host.interface_metrics.is_empty());
    assert_eq!(host.boot.boot_id_material.len(), 64);
    let again = snapshot().expect("second snapshot");
    assert_eq!(host.boot.boot_id_material, again.boot.boot_id_material);
    assert_eq!(host.boot.boot_id_source, again.boot.boot_id_source);
}

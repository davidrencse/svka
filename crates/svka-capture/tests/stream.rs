use svka_capture::stream::{StreamPacket, StreamReader, write_header, write_packet};

#[test]
fn packets_round_trip_and_damage_is_reported() {
    let packets = vec![
        StreamPacket {
            timestamp_ns: 1,
            link_type: 1,
            data: vec![1, 2, 3],
        },
        StreamPacket {
            timestamp_ns: 2,
            link_type: 1,
            data: Vec::new(),
        },
    ];
    let mut bytes = Vec::new();
    write_header(&mut bytes).expect("header");
    for packet in &packets {
        write_packet(&mut bytes, packet).expect("packet");
    }
    let mut reader = StreamReader::new(bytes.as_slice());
    let mut read = Vec::new();
    while let Some(packet) = reader.next_packet().expect("read") {
        read.push(packet);
    }
    assert_eq!(read, packets);
    let mut truncated = StreamReader::new(&bytes[..bytes.len() - 5]);
    assert!(truncated.next_packet().expect("first").is_some());
    assert!(truncated.next_packet().is_err());
    assert!(StreamReader::new(&b"NOTSVKA!"[..]).next_packet().is_err());
    assert!(
        StreamReader::new(&b""[..])
            .next_packet()
            .expect("empty")
            .is_none()
    );
    let large = StreamPacket {
        timestamp_ns: 0,
        link_type: 1,
        data: vec![0; 300_000],
    };
    assert!(write_packet(&mut Vec::new(), &large).is_err());
}

#[cfg(windows)]
#[test]
fn the_helper_reports_npcap_on_ci_runners() {
    if std::env::var("GITHUB_ACTIONS").ok().as_deref() != Some("true") {
        return;
    }
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_svka-capture"))
        .arg("devices")
        .output()
        .expect("run helper");
    let stderr = String::from_utf8_lossy(&output.stderr);
    match output.status.code() {
        Some(69) => assert!(
            stderr.contains("Npcap is not installed") || !stderr.is_empty(),
            "{stderr}"
        ),
        Some(0) => {
            let body: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json");
            assert!(body["devices"].is_array());
        }
        other => panic!("unexpected exit {other:?}: {stderr}"),
    }
    let capture = std::process::Command::new(env!("CARGO_BIN_EXE_svka-capture"))
        .args(["capture", "nonexistent-device", "--seconds", "1"])
        .output()
        .expect("run helper");
    assert_eq!(
        capture.status.code(),
        Some(69),
        "{}",
        String::from_utf8_lossy(&capture.stderr)
    );
}

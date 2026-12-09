use std::io::{Cursor, Read, Write};

use serde_json::{Map, Value, json};
use svka_ipc::{
    BATCH_MAX_EVENTS, Batcher, FrameError, HandshakeError, Hello, MAX_FRAME, Message, Role,
    check_hello, encode, handshake, read_frame, write_frame,
};
use svka_model::{
    BootId, EventKind, EventOperation, NetworkEvent, SchemaVersion, SourceClock, Timestamp,
};

fn event(sequence: u64, padding: usize) -> NetworkEvent {
    let mut payload = Map::new();
    payload.insert("padding".to_owned(), Value::String("p".repeat(padding)));
    NetworkEvent {
        schema_version: SchemaVersion::new(0, 1, 0),
        sequence,
        collector_id: "C-WIN-IPHLP".to_owned(),
        collector_version: SchemaVersion::new(0, 1, 0),
        time: Timestamp {
            boot_id: BootId::derive(b"boot"),
            monotonic_ns: sequence,
            realtime_ns: None,
            source_clock: SourceClock::Boottime,
            clock_discontinuity: None,
        },
        kind: EventKind::Route,
        operation: Some(EventOperation::Add),
        payload,
    }
}

struct Duplex {
    incoming: Cursor<Vec<u8>>,
    outgoing: Vec<u8>,
}

impl Read for Duplex {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.incoming.read(buffer)
    }
}

impl Write for Duplex {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.outgoing.write(buffer)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn duplex(incoming: &[Message]) -> Duplex {
    let mut bytes = Vec::new();
    for message in incoming {
        bytes.extend(encode(message).expect("encode"));
    }
    Duplex {
        incoming: Cursor::new(bytes),
        outgoing: Vec::new(),
    }
}

#[test]
fn frames_round_trip_every_message_kind() {
    let messages = vec![
        Message::Hello(Hello::new(Role::Collector)),
        Message::Batch {
            events: vec![event(1, 3), event(2, 0)],
        },
        Message::Health(svka_ipc::CollectorHealth {
            account: "S-1-5-18".to_owned(),
            events_sent: 4,
            events_dropped: 1,
            trace_events_discarded_while_disconnected: 2,
            connections: 3,
            limitations: vec![svka_ipc::LimitationReport {
                source: "event_trace".to_owned(),
                reason: "needs elevation".to_owned(),
            }],
            packets_relayed: 9,
            packets_dropped: 1,
        }),
        Message::Packets {
            interface: 7,
            packets: vec![
                svka_ipc::Packet {
                    at_ms: 5,
                    wall_ns: 0,
                    link_type: 1,
                    data: vec![0, 0x7f, 0x80, 0xff],
                },
                svka_ipc::Packet {
                    at_ms: 6,
                    wall_ns: 0,
                    link_type: 1,
                    data: Vec::new(),
                },
            ],
        },
        Message::Goodbye {
            reason: "stopping".to_owned(),
        },
        Message::Request {
            method: "status".to_owned(),
        },
        Message::Response {
            ok: true,
            body: json!({"a": [1, 2]}),
        },
    ];
    let mut wire = Vec::new();
    for message in &messages {
        write_frame(&mut wire, message).expect("write");
    }
    let mut reader = Cursor::new(wire);
    for message in &messages {
        assert_eq!(&read_frame(&mut reader).expect("read"), message);
    }
    assert!(matches!(read_frame(&mut reader), Err(FrameError::Closed)));
}

#[test]
fn hostile_headers_are_rejected_before_allocation() {
    let length = u32::try_from(MAX_FRAME + 1).expect("fits");
    let mut reader = Cursor::new(length.to_le_bytes().to_vec());
    assert!(matches!(
        read_frame(&mut reader),
        Err(FrameError::TooLarge(size)) if size == MAX_FRAME + 1
    ));
    let mut reader = Cursor::new(u32::MAX.to_le_bytes().to_vec());
    assert!(matches!(
        read_frame(&mut reader),
        Err(FrameError::TooLarge(_))
    ));
    let mut reader = Cursor::new(0u32.to_le_bytes().to_vec());
    assert!(matches!(read_frame(&mut reader), Err(FrameError::Empty)));
    let mut truncated = 10u32.to_le_bytes().to_vec();
    truncated.extend_from_slice(b"{\"ty");
    assert!(matches!(
        read_frame(&mut Cursor::new(truncated)),
        Err(FrameError::Closed)
    ));
    let mut wrong = 15u32.to_le_bytes().to_vec();
    wrong.extend_from_slice(b"{\"type\":\"nope\"}");
    assert!(matches!(
        read_frame(&mut Cursor::new(wrong)),
        Err(FrameError::Malformed(_))
    ));
    let mut extra = Vec::new();
    let body = br#"{"type":"goodbye","reason":"x","extra":1}"#;
    extra.extend_from_slice(&u32::try_from(body.len()).expect("fits").to_le_bytes());
    extra.extend_from_slice(body);
    assert!(matches!(
        read_frame(&mut Cursor::new(extra)),
        Err(FrameError::Malformed(_))
    ));
    let huge = Message::Response {
        ok: true,
        body: Value::String("x".repeat(MAX_FRAME)),
    };
    assert!(matches!(encode(&huge), Err(FrameError::TooLarge(_))));
}

#[test]
fn handshake_accepts_the_expected_peer_and_refuses_mismatches() {
    let mut stream = duplex(&[Message::Hello(Hello::new(Role::Daemon))]);
    let peer = handshake(&mut stream, Role::Collector, Role::Daemon).expect("handshake");
    assert_eq!(peer.role, Role::Daemon);
    let sent = read_frame(&mut Cursor::new(stream.outgoing)).expect("our hello");
    assert_eq!(sent, Message::Hello(Hello::new(Role::Collector)));

    let mut stream = duplex(&[Message::Hello(Hello::new(Role::Client))]);
    assert!(matches!(
        handshake(&mut stream, Role::Collector, Role::Daemon),
        Err(HandshakeError::Role { .. })
    ));
    let mut reader = Cursor::new(stream.outgoing);
    let _ = read_frame(&mut reader).expect("hello");
    assert!(matches!(
        read_frame(&mut reader),
        Ok(Message::Goodbye { .. })
    ));

    let mut stream = duplex(&[Message::Goodbye {
        reason: "x".to_owned(),
    }]);
    assert!(matches!(
        handshake(&mut stream, Role::Collector, Role::Daemon),
        Err(HandshakeError::NotHello)
    ));

    let ours = Hello::new(Role::Collector);
    let mut other = Hello::new(Role::Daemon);
    other.protocol_version += 1;
    assert!(matches!(
        check_hello(&ours, &other, Role::Daemon),
        Err(HandshakeError::Version { .. })
    ));
    let mut other = Hello::new(Role::Daemon);
    other.build_id.push_str("-other");
    assert!(matches!(
        check_hello(&ours, &other, Role::Daemon),
        Err(HandshakeError::Build { .. })
    ));
}

#[test]
fn batches_stay_under_the_frame_limit_and_keep_order() {
    let mut batcher = Batcher::default();
    let mut frames = Vec::new();
    for sequence in 0..3000u64 {
        let padding = if sequence % 500 == 0 { 600_000 } else { 200 };
        if let Some(frame) = batcher.push(event(sequence, padding)) {
            frames.push(frame);
        }
    }
    assert!(batcher.push(event(9999, MAX_FRAME)).is_none());
    assert_eq!(batcher.oversized, 1);
    frames.extend(batcher.take());
    assert!(batcher.take().is_none());
    let mut sequences = Vec::new();
    for frame in &frames {
        let bytes = encode(frame).expect("every batch encodes under the limit");
        assert!(bytes.len() <= MAX_FRAME + 4);
        let Message::Batch { events } = frame else {
            panic!("batch");
        };
        assert!(!events.is_empty() && events.len() <= BATCH_MAX_EVENTS);
        sequences.extend(events.iter().map(|event| event.sequence));
    }
    assert_eq!(sequences, (0..3000).collect::<Vec<_>>());
}

#[test]
fn packet_bytes_reject_bad_hex_and_batches_stay_under_the_frame_cap() {
    for data in ["\"0g\"", "\"abc\"", "\"AB\""] {
        let text = format!(
            r#"{{"type":"packets","interface":1,"packets":[{{"at_ms":1,"link_type":1,"data":{data}}}]}}"#
        );
        assert!(serde_json::from_str::<Message>(&text).is_err(), "{data}");
    }
    let mut batcher = svka_ipc::PacketBatcher::default();
    let mut largest = 0;
    for index in 0..2_000u64 {
        let size = if index % 7 == 0 {
            svka_ipc::MAX_PACKET_BYTES
        } else {
            1_514
        };
        let packet = svka_ipc::Packet {
            at_ms: index,
            wall_ns: 0,
            link_type: 1,
            data: vec![0xab; size],
        };
        if let Some(batch) = batcher.push(packet) {
            let mut wire = Vec::new();
            svka_ipc::write_frame(
                &mut wire,
                &Message::Packets {
                    interface: 1,
                    packets: batch,
                },
            )
            .expect("fits");
            largest = largest.max(wire.len());
        }
    }
    assert!(largest > svka_ipc::PACKET_BATCH_BYTES);
    assert!(largest <= svka_ipc::MAX_FRAME + 4);
    let oversized = svka_ipc::Packet {
        at_ms: 0,
        wall_ns: 0,
        link_type: 1,
        data: vec![0; svka_ipc::MAX_PACKET_BYTES + 1],
    };
    assert!(batcher.push(oversized).is_none());
}

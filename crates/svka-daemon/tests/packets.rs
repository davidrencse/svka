use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use svka_capture::stream::StreamPacket;
use svka_collect_windows::Adapter;
use svka_daemon::relay::{capture_targets, npcap_device, uptime_ms_at};
use svka_daemon::state::DaemonState;
use svka_daemon::worker::{FrameParser, WorkerLine};
use svka_ipc::Packet;
use svka_parse::LinkType;

struct Local {
    lines: VecDeque<WorkerLine>,
    room: usize,
    log: Arc<Mutex<Vec<StreamPacket>>>,
}

impl FrameParser for Local {
    fn try_send(&mut self, packet: StreamPacket) -> bool {
        if self.room == 0 {
            return false;
        }
        self.room -= 1;
        self.lines.push_back(
            match LinkType::from_code(packet.link_type).parse(&packet.data) {
                Ok(frame) => WorkerLine::Frame {
                    timestamp_ns: packet.timestamp_ns,
                    frame: Box::new(frame),
                },
                Err(error) => WorkerLine::Unparsed {
                    timestamp_ns: packet.timestamp_ns,
                    error: format!("{error:?}"),
                },
            },
        );
        if let Ok(mut log) = self.log.lock() {
            log.push(packet);
        }
        true
    }

    fn poll(&mut self) -> Vec<WorkerLine> {
        self.lines.drain(..).collect()
    }
}

fn dns_query() -> Vec<u8> {
    let mut message = vec![
        0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 3, b'w', b'w', b'w', 7,
    ];
    message.extend_from_slice(b"example");
    message.extend_from_slice(&[3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
    let udp_length = u16::try_from(8 + message.len()).expect("length");
    let mut udp = vec![0xc3, 0x50, 0, 53];
    udp.extend_from_slice(&udp_length.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(&message);
    let total = u16::try_from(20 + udp.len()).expect("length");
    let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00, 0x45, 0];
    frame.extend_from_slice(&total.to_be_bytes());
    frame.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0, 192, 0, 2, 2, 192, 0, 2, 1]);
    frame.extend_from_slice(&udp);
    frame
}

fn packet(at_ms: u64, data: Vec<u8>) -> Packet {
    Packet {
        at_ms,
        link_type: 1,
        data,
    }
}

fn status_packets(state: &DaemonState) -> serde_json::Value {
    state.status()["packets"].clone()
}

#[test]
fn captured_packets_reach_the_mitm_engine_through_the_parser() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let shared = Arc::clone(&log);
    let mut state = DaemonState::default();
    state.set_parser(Box::new(move || {
        Ok(Box::new(Local {
            lines: VecDeque::new(),
            room: 3,
            log: Arc::clone(&shared),
        }) as Box<dyn FrameParser>)
    }));
    state.packets(
        4,
        vec![
            packet(10, dns_query()),
            packet(11, vec![1, 2, 3]),
            packet(12, dns_query()),
            packet(13, dns_query()),
        ],
    );
    let counters = state.answer("mitm").expect("mitm")["counters"].clone();
    assert_eq!(counters["frames"], 2);
    assert_eq!(counters["dns"], 2);
    let packets = status_packets(&state);
    assert_eq!(packets["received"], 4);
    assert_eq!(packets["parsed"], 2);
    assert_eq!(packets["unparsed"], 1);
    assert_eq!(packets["dropped"], 1);
    assert_eq!(packets["unmatched"], 0);
    assert_eq!(packets["parser_starts"], 1);
    let sequences: Vec<u64> = log
        .lock()
        .expect("log")
        .iter()
        .map(|packet| packet.timestamp_ns)
        .collect();
    assert_eq!(sequences, vec![1, 2, 3]);
}

#[test]
fn a_parser_that_cannot_start_drops_packets_and_says_why() {
    let mut state = DaemonState::default();
    state.packets(1, vec![packet(1, dns_query())]);
    assert_eq!(
        status_packets(&state)["parser_error"],
        "no packet parser is configured"
    );
    state.set_parser(Box::new(|| {
        Err("AppContainer profile could not be created".to_owned())
    }));
    state.packets(1, vec![packet(2, dns_query()), packet(3, dns_query())]);
    state.packets(1, vec![packet(4, dns_query())]);
    let packets = status_packets(&state);
    assert_eq!(packets["dropped"], 4);
    assert_eq!(packets["parser_starts"], 1);
    assert_eq!(
        packets["parser_error"],
        "AppContainer profile could not be created"
    );
}

struct Dying;

impl FrameParser for Dying {
    fn try_send(&mut self, _packet: StreamPacket) -> bool {
        true
    }

    fn poll(&mut self) -> Vec<WorkerLine> {
        vec![WorkerLine::Failed(
            "the parser worker wrote a line over 4 MiB".to_owned(),
        )]
    }
}

#[test]
fn a_failed_parser_is_dropped_and_its_pending_packets_counted() {
    let mut state = DaemonState::default();
    state.set_parser(Box::new(|| Ok(Box::new(Dying) as Box<dyn FrameParser>)));
    state.packets(2, vec![packet(1, dns_query()), packet(2, dns_query())]);
    let packets = status_packets(&state);
    assert_eq!(packets["dropped"], 2);
    assert_eq!(
        packets["parser_error"],
        "the parser worker wrote a line over 4 MiB"
    );
}

fn adapter(if_index: u32, name: &str, if_type: u32, oper_status: i32) -> Adapter {
    serde_json::from_value(serde_json::json!({
        "if_index": if_index, "ipv6_if_index": if_index, "luid": u64::from(if_index), "adapter_name": name,
        "friendly_name": "x", "description": "x", "dns_suffix": "", "if_type": if_type, "tunnel_type": 0,
        "oper_status": oper_status, "mtu": 1500, "physical_address": "", "unicast": [], "gateways": [],
        "dns_servers": [], "ipv4_metric": 0, "ipv6_metric": 0, "transmit_link_speed": 0, "receive_link_speed": 0
    }))
    .expect("adapter")
}

#[test]
fn capture_targets_and_clock_mapping() {
    let guid = "{6D3A0F4E-1111-2222-3333-444455556666}";
    assert_eq!(npcap_device(guid), format!("\\Device\\NPF_{guid}"));
    let adapters = vec![
        adapter(7, guid, 71, 1),
        adapter(3, "{AAAAAAAA-1111-2222-3333-444455556666}", 6, 1),
        adapter(5, "{BBBBBBBB-1111-2222-3333-444455556666}", 6, 2),
        adapter(1, "{CCCCCCCC-1111-2222-3333-444455556666}", 24, 1),
        adapter(9, "not-a-guid", 6, 1),
    ];
    let targets = capture_targets(&adapters);
    assert_eq!(
        targets.iter().map(|target| target.0).collect::<Vec<_>>(),
        vec![3, 7]
    );
    let now_100ns = 116_444_736_000_000_000 + 1_700_000_000_000 * 10_000;
    assert_eq!(
        uptime_ms_at(1_699_999_999_000 * 1_000_000, 50_000, now_100ns),
        49_000
    );
    assert_eq!(
        uptime_ms_at(1_700_000_002_000 * 1_000_000, 50_000, now_100ns),
        50_000
    );
    assert_eq!(uptime_ms_at(0, 50_000, now_100ns), 0);
}

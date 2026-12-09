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
        wall_ns: 0,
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

struct PlainWrap;

impl svka_capture::KeyWrap for PlainWrap {
    fn wrap(&self, key: &[u8; 32]) -> Result<Vec<u8>, svka_capture::CaptureError> {
        Ok(key.to_vec())
    }

    fn unwrap_key(&self, wrapped: &[u8]) -> Result<[u8; 32], svka_capture::CaptureError> {
        wrapped
            .try_into()
            .map_err(|_| svka_capture::CaptureError::Key("length".to_owned()))
    }
}

#[test]
fn relayed_packets_are_kept_in_the_capture_store_only_when_enabled() {
    let directory =
        std::env::temp_dir().join(format!("svka-daemon-capture-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    let mut without = DaemonState::default();
    without.packets(3, vec![packet(1, dns_query())]);
    assert_eq!(without.status()["capture"]["state"]["enabled"], false);
    assert!(without.status()["capture"]["store"].is_null());

    let caps = svka_capture::Caps::new(64 << 20, 3_600 * 1_000_000_000);
    let store = svka_capture::CaptureStore::open(&directory, caps, &PlainWrap).expect("open");
    let mut state = DaemonState::default();
    state.attach_capture(store);
    let base = 1_700_000_000_000_000_000u64;
    let mut first = packet(1, dns_query());
    first.wall_ns = base;
    let mut second = packet(2, vec![9; 40]);
    second.wall_ns = base + 1_000;
    let mut raw = packet(3, vec![0x45; 28]);
    raw.wall_ns = base + 2_000;
    raw.link_type = 101;
    state.packets(3, vec![first, second, raw]);
    let capture = state.status()["capture"].clone();
    assert_eq!(capture["state"]["stored"], 2, "{capture}");
    assert_eq!(capture["state"]["skipped_link_type"], 1, "{capture}");
    assert_eq!(capture["store"]["packets_written"], 2, "{capture}");
    let listed = state.answer("capture").expect("capture");
    let segments = listed["segments"].as_array().expect("segments");
    assert_eq!(segments.len(), 1, "{listed}");
    assert_eq!(segments[0]["packets"], 2, "{listed}");
    assert_eq!(segments[0]["first_ns"], base, "{listed}");
    assert!(!listed.to_string().contains("\"data\""), "{listed}");
    assert!(
        without.answer("capture").expect("capture")["segments"]
            .as_array()
            .is_some_and(Vec::is_empty)
    );
    drop(state);

    let mut reopened =
        svka_capture::CaptureStore::open(&directory, caps, &PlainWrap).expect("reopen");
    let read = reopened.read(base, base + 10_000, None).expect("read");
    assert_eq!(read.len(), 2);
    assert_eq!(read[0].interface, 3);
    assert_eq!(read[0].data, dns_query());
    assert_eq!(read[1].data, vec![9; 40]);
    drop(reopened);
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn capture_arguments() {
    let absolute = std::env::temp_dir()
        .join("svka-capture")
        .to_string_lossy()
        .into_owned();
    let arguments: Vec<String> = [
        "service",
        "--capture",
        absolute.as_str(),
        "--capture-max-gib",
        "2",
        "--capture-max-hours",
        "6",
    ]
    .iter()
    .map(|text| (*text).to_owned())
    .collect();
    let parsed = svka_daemon::parse(&arguments).expect("parse");
    let (directory, caps) = svka_daemon::capture_config(&parsed).expect("capture");
    assert_eq!(directory, std::path::PathBuf::from(&absolute));
    assert_eq!(caps.size_bytes, 2 << 30);
    assert_eq!(caps.age_ns, 6 * 3_600 * 1_000_000_000);
    let defaults = svka_daemon::parse(&[
        "service".to_owned(),
        "--capture".to_owned(),
        absolute.clone(),
    ])
    .expect("parse");
    let (_, caps) = svka_daemon::capture_config(&defaults).expect("capture");
    assert_eq!(caps, svka_capture::Caps::default());
    assert!(
        svka_daemon::capture_config(&svka_daemon::parse(&["service".to_owned()]).expect("parse"))
            .is_none()
    );
    for bad in [
        ["--capture", "relative"],
        ["--capture-max-gib", "0"],
        ["--capture-max-hours", "9000"],
    ] {
        let arguments: Vec<String> = std::iter::once("service")
            .chain(bad)
            .map(str::to_owned)
            .collect();
        assert!(svka_daemon::parse(&arguments).is_err(), "{bad:?}");
    }
}

#[test]
fn capture_purge_needs_an_administrator_and_is_journaled() {
    let root = std::env::temp_dir().join(format!("svka-daemon-purge-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let store_directory = root.join("capture");
    let journal_directory = root.join("journal");
    let caps = svka_capture::Caps::new(64 << 20, 3_600 * 1_000_000_000);
    let mut state = DaemonState::default();
    state.attach_journal(
        svka_daemon::record::FindingJournal::open(&journal_directory, None).expect("journal"),
    );
    let opener_directory = store_directory.clone();
    state.enable_capture(Box::new(move || {
        svka_capture::CaptureStore::open(&opener_directory, caps, &PlainWrap)
            .map_err(|error| error.to_string())
    }));
    let mut stored = packet(1, dns_query());
    stored.wall_ns = 1_700_000_000_000_000_000;
    state.packets(2, vec![stored]);
    let user = svka_daemon::state::Caller {
        administrator: false,
        sid: Some("S-1-5-21-1-2-3-1001".to_owned()),
    };
    let refused = state.command("capture purge", &user).expect_err("refused");
    assert!(refused.contains("Administrator"), "{refused}");
    assert_eq!(
        state.answer("capture").expect("capture")["segments"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );

    let admin = svka_daemon::state::Caller {
        administrator: true,
        sid: Some("S-1-5-21-1-2-3-500".to_owned()),
    };
    let purged = state.command("capture purge", &admin).expect("purge");
    assert_eq!(purged["files_removed"], 2, "{purged}");
    assert_eq!(purged["reopened"], true, "{purged}");
    assert_eq!(purged["journaled"], true, "{purged}");
    assert_eq!(
        state.answer("capture").expect("capture")["segments"]
            .as_array()
            .map(Vec::len),
        Some(0)
    );
    drop(state);

    let mut audits = Vec::new();
    svka_journal::visit(&journal_directory, |entry: &svka_journal::Entry| {
        if entry.category == "capture_access" {
            audits.push(entry.record.clone());
        }
    })
    .expect("journal verifies");
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0]["action"], "purge");
    assert_eq!(audits[0]["caller"], "S-1-5-21-1-2-3-500");
    let _ = std::fs::remove_dir_all(&root);
}

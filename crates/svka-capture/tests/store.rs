use std::path::PathBuf;

use svka_capture::{Caps, CaptureError, CaptureStore, KeyWrap, Packet, flow_hash, flow_key};

const MARKER: &[u8] = b"SVKA-MARKER-7f3a1c";
const SECOND: u64 = 1_000_000_000;

struct TestWrap(u8);

impl KeyWrap for TestWrap {
    fn wrap(&self, key: &[u8; 32]) -> Result<Vec<u8>, CaptureError> {
        Ok(key.iter().map(|byte| byte ^ self.0).collect())
    }

    fn unwrap_key(&self, wrapped: &[u8]) -> Result<[u8; 32], CaptureError> {
        let bytes: Vec<u8> = wrapped.iter().map(|byte| byte ^ self.0).collect();
        bytes
            .try_into()
            .map_err(|_| CaptureError::Key("length".to_owned()))
    }
}

fn directory(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("svka-capture-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    path
}

fn http_frame(port: u16, body: &[u8]) -> Vec<u8> {
    let mut tcp = Vec::new();
    tcp.extend_from_slice(&port.to_be_bytes());
    tcp.extend_from_slice(&80u16.to_be_bytes());
    tcp.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
    tcp.extend_from_slice(body);
    let total = u16::try_from(20 + tcp.len()).expect("length");
    let mut ip = vec![0x45, 0];
    ip.extend_from_slice(&total.to_be_bytes());
    ip.extend_from_slice(&[0, 0, 0x40, 0, 64, 6, 0, 0, 192, 0, 2, 10, 198, 51, 100, 80]);
    ip.extend_from_slice(&tcp);
    let mut frame = vec![2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x08, 0x00];
    frame.extend_from_slice(&ip);
    frame
}

fn files_contain(path: &PathBuf, needle: &[u8]) -> bool {
    std::fs::read_dir(path)
        .expect("dir")
        .filter_map(Result::ok)
        .any(|entry| {
            let bytes = std::fs::read(entry.path()).expect("read");
            bytes.windows(needle.len()).any(|window| window == needle)
        })
}

#[test]
fn s_capture_01_caps_hold_contents_stay_encrypted_and_retained_flows_read_back() {
    let path = directory("caps");
    let caps = Caps::new(512 << 10, 1_000 * SECOND);
    let mut store = CaptureStore::open(&path, caps, &TestWrap(0x5a)).expect("open");
    let body = [MARKER, &[b'x'; 900][..]].concat();
    for index in 0..400u64 {
        let port = 40_000 + u16::try_from(index % 4).expect("port");
        let packet = Packet {
            timestamp_ns: index * 10 * SECOND,
            interface: 1,
            data: http_frame(port, &body),
        };
        store.append(&packet).expect("append");
        let total: u64 = store.segments().iter().map(|segment| segment.bytes).sum();
        assert!(
            total <= caps.size_bytes + caps.segment_bytes,
            "store grew to {total}"
        );
    }
    store.flush().expect("flush");
    assert!(store.health.segments_deleted_for_age > 0);
    assert_eq!(store.health.segments_deleted_for_size, 0);
    let disk: u64 = std::fs::read_dir(&path)
        .expect("dir")
        .filter_map(Result::ok)
        .map(|entry| entry.metadata().expect("meta").len())
        .sum();
    assert!(
        disk <= caps.size_bytes + caps.segment_bytes + 1_024,
        "{disk} bytes on disk"
    );
    assert!(
        !files_contain(&path, MARKER),
        "a marker string reached the disk in plaintext"
    );
    let oldest = store.segments()[0].first_ns;
    assert!(oldest >= 3_990 * SECOND - caps.age_ns - caps.age_ns / 8);
    let flow = flow_hash(&http_frame(40_001, b"")).expect("flow");
    let from = 3_900 * SECOND;
    let packets = store.read(from, u64::MAX, Some(flow)).expect("read");
    assert!(!packets.is_empty());
    assert!(
        packets
            .iter()
            .all(|packet| packet.timestamp_ns >= from && flow_hash(&packet.data) == Some(flow))
    );
    assert!(
        packets[0]
            .data
            .windows(MARKER.len())
            .any(|window| window == MARKER)
    );
    drop(store);
    let mut reopened = CaptureStore::open(&path, caps, &TestWrap(0x5a)).expect("reopen");
    assert!(
        reopened.health.limitations.is_empty(),
        "{:?}",
        reopened.health.limitations
    );
    assert_eq!(
        reopened
            .read(from, u64::MAX, Some(flow))
            .expect("read")
            .len(),
        packets.len()
    );
    reopened
        .append(&Packet {
            timestamp_ns: 4_000 * SECOND,
            interface: 1,
            data: http_frame(40_001, MARKER),
        })
        .expect("append after reopen");
    assert!(reopened.purge().expect("purge") > 0);
    assert_eq!(std::fs::read_dir(&path).expect("dir").count(), 0);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn size_pressure_before_the_age_cap_is_a_limitation() {
    let path = directory("size");
    let caps = Caps::new(256 << 10, 3_600 * SECOND);
    let mut store = CaptureStore::open(&path, caps, &TestWrap(1)).expect("open");
    for index in 0..1_000u64 {
        store
            .append(&Packet {
                timestamp_ns: index * 1_000_000,
                interface: 0,
                data: http_frame(1_000, &[7; 1_200]),
            })
            .expect("append");
    }
    assert!(store.health.segments_deleted_for_size > 0);
    assert_eq!(store.health.segments_deleted_for_age, 0);
    assert!(!store.health.limitations.is_empty());
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn tampering_and_the_wrong_key_are_refused() {
    let path = directory("tamper");
    let caps = Caps::new(1 << 20, 3_600 * SECOND);
    let mut store = CaptureStore::open(&path, caps, &TestWrap(9)).expect("open");
    for index in 0..10u64 {
        store
            .append(&Packet {
                timestamp_ns: index,
                interface: 0,
                data: http_frame(2_000, MARKER),
            })
            .expect("append");
    }
    store.flush().expect("flush");
    drop(store);
    let wrong = CaptureStore::open(&path, caps, &TestWrap(10)).expect("open with the wrong key");
    assert_eq!(wrong.segments().len(), 0);
    assert_eq!(wrong.health.limitations.len(), 1);
    drop(wrong);
    let mut store = CaptureStore::open(&path, caps, &TestWrap(9)).expect("open");
    store
        .append(&Packet {
            timestamp_ns: 20,
            interface: 0,
            data: http_frame(2_000, MARKER),
        })
        .expect("append");
    store.flush().expect("flush");
    let name = store.segments()[0].name.clone();
    drop(store);
    let segment = path.join(&name);
    let mut bytes = std::fs::read(&segment).expect("read");
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::fs::write(&segment, bytes).expect("write");
    let reopened = CaptureStore::open(&path, caps, &TestWrap(9)).expect("open");
    assert!(reopened.segments().is_empty());
    assert!(reopened.health.limitations[0].contains("failed authentication"));
    assert!(matches!(
        CaptureStore::open(&path, caps, &TestWrap(9))
            .expect("open")
            .append(&Packet {
                timestamp_ns: 0,
                interface: 0,
                data: vec![0; 300_000]
            }),
        Err(CaptureError::TooLarge(_))
    ));
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn flow_keys_ignore_direction() {
    let a = ("192.0.2.1".parse().expect("ip"), 1_000);
    let b = ("198.51.100.2".parse().expect("ip"), 443);
    assert_eq!(flow_key(6, a, b), flow_key(6, b, a));
    assert_ne!(flow_key(6, a, b), flow_key(17, a, b));
}

#[cfg(windows)]
#[test]
fn dpapi_wraps_the_data_key_on_ci_runners() {
    if std::env::var("GITHUB_ACTIONS").ok().as_deref() != Some("true") {
        return;
    }
    let path = directory("dpapi");
    let caps = Caps::new(1 << 20, 3_600 * SECOND);
    let wrap = svka_capture::Dpapi::default();
    let mut store = CaptureStore::open(&path, caps, &wrap).expect("open");
    store
        .append(&Packet {
            timestamp_ns: 1,
            interface: 0,
            data: http_frame(3_000, MARKER),
        })
        .expect("append");
    drop(store);
    let wrapped = std::fs::read(path.join(svka_capture::KEY_FILE)).expect("key");
    assert!(wrapped.len() > 32);
    let mut reopened = CaptureStore::open(&path, caps, &wrap).expect("reopen");
    assert_eq!(reopened.read(0, u64::MAX, None).expect("read").len(), 1);
    let _ = std::fs::remove_dir_all(&path);
}

#![no_main]

use libfuzzer_sys::fuzz_target;
use svka_collect_windows::{DnsQueryEvent, decode_dns_query};

fuzz_target!(|data: &[u8]| {
    let Some((head, payload)) = data.split_first_chunk::<6>() else {
        return;
    };
    let event_id = u16::from_le_bytes([head[0], head[1]]);
    let pid = u32::from_le_bytes([head[2], head[3], head[4], head[5]]);
    if let Some(query) = decode_dns_query(event_id, pid, payload, 7) {
        assert_eq!((query.pid, query.observed_100ns), (pid, 7));
        assert!(query.name.encode_utf16().count() <= payload.len() / 2);
        let value = serde_json::to_value(&query).expect("serializes");
        let back: DnsQueryEvent = serde_json::from_value(value).expect("round trips");
        assert_eq!(back, query);
    }
});

#![no_main]

use libfuzzer_sys::fuzz_target;
use svka_collect_windows::{ConnectionEvent, decode_kernel_network};

fuzz_target!(|data: &[u8]| {
    let Some((id, payload)) = data.split_first_chunk::<2>() else {
        return;
    };
    let event_id = u16::from_le_bytes(*id);
    if let Some(connection) = decode_kernel_network(event_id, payload, 7) {
        assert_eq!(connection.observed_100ns, 7);
        let value = serde_json::to_value(&connection).expect("serializes");
        let back: ConnectionEvent = serde_json::from_value(value).expect("round trips");
        assert_eq!(back, connection);
    }
});

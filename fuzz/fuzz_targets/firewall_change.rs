#![no_main]

use libfuzzer_sys::fuzz_target;
use svka_collect_windows::{MAX_PROPERTIES, TraceEvent, decode_firewall_change};

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    let mut properties = Vec::new();
    while let Some((head, tail)) = rest.split_first_chunk::<3>() {
        let in_type = u16::from_le_bytes([head[0], head[1]]);
        let take = usize::from(head[2]).min(tail.len());
        properties.push((
            format!("p{}", properties.len()),
            in_type,
            tail[..take].to_vec(),
        ));
        rest = &tail[take..];
    }
    let TraceEvent::FirewallChange(change) = decode_firewall_change(2097, 4, &properties, 7) else {
        panic!("firewall provider decoded into another source");
    };
    assert!(change.properties.len() <= MAX_PROPERTIES);
    for value in change.properties.values() {
        assert!(value.len() <= 4 * 4096 + 600);
    }
    let value = serde_json::to_value(&change).expect("serializes");
    let back: svka_collect_windows::FirewallChangeEvent =
        serde_json::from_value(value).expect("round trips");
    assert_eq!(back, change);
});

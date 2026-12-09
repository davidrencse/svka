#![no_main]

use libfuzzer_sys::fuzz_target;
use svka_model::NetworkEvent;
use svka_normalize::events::fold;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let events: Vec<NetworkEvent> = text
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    let folded = fold(&events);
    assert_eq!(folded.events, events.len() as u64);
});

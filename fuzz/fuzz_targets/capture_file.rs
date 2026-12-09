#![no_main]

use libfuzzer_sys::fuzz_target;
use svka_analyze::mitm::MitmEngine;
use svka_parse::{CaptureReader, MAX_CAPTURED_PACKET};

fuzz_target!(|data: &[u8]| {
    let Ok(reader) = CaptureReader::new(data) else {
        return;
    };
    let mut engine = MitmEngine::default();
    for packet in reader.take(4096) {
        let Ok(packet) = packet else {
            break;
        };
        assert!(packet.data.len() <= MAX_CAPTURED_PACKET);
        if let Ok(frame) = packet.link.parse(&packet.data) {
            engine.observe_frame(
                packet.interface,
                "fuzz",
                &frame,
                packet.timestamp_ns / 1_000_000,
            );
        }
    }
    let report = engine.report();
    serde_json::to_string(&report).expect("serializes");
});

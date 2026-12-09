#![no_main]

use libfuzzer_sys::fuzz_target;
use svka_parse::{Frame, ParseCounters, parse_ethernet, parse_null};

fuzz_target!(|data: &[u8]| {
    let mut counters = ParseCounters::default();
    for result in [parse_ethernet(data), parse_null(data)] {
        counters.record(&result);
        if let Ok(frame) = result {
            let text = serde_json::to_string(&frame).expect("serializes");
            assert!(text.len() <= 64 * 1024 + data.len() * 8);
            let back: Frame = serde_json::from_str(&text).expect("round trips");
            assert_eq!(back, frame);
        }
    }
});

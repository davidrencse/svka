#![no_main]

use libfuzzer_sys::fuzz_target;
use svka_parse::{Icmpv6, MAX_OPTIONS, parse_icmpv6};

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = parse_icmpv6(data) {
        assert!(message.options().len() <= MAX_OPTIONS);
        let back: Icmpv6 =
            serde_json::from_value(serde_json::to_value(&message).expect("serializes"))
                .expect("round trips");
        assert_eq!(back, message);
    }
});

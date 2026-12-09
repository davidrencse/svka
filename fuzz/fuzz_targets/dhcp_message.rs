#![no_main]

use libfuzzer_sys::fuzz_target;
use svka_parse::{Dhcpv4, Dhcpv6, MAX_ADDRESSES, MAX_OPTIONS, parse_dhcpv4, parse_dhcpv6};

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = parse_dhcpv4(data) {
        assert!(message.option_codes.len() <= MAX_OPTIONS);
        assert!(
            message.routers.len() <= MAX_ADDRESSES && message.dns_servers.len() <= MAX_ADDRESSES
        );
        assert!(message.classless_routes.len() <= MAX_ADDRESSES);
        let back: Dhcpv4 =
            serde_json::from_value(serde_json::to_value(&message).expect("serializes"))
                .expect("round trips");
        assert_eq!(back, message);
    }
    if let Ok(message) = parse_dhcpv6(data) {
        assert!(message.option_codes.len() <= MAX_OPTIONS);
        let back: Dhcpv6 =
            serde_json::from_value(serde_json::to_value(&message).expect("serializes"))
                .expect("round trips");
        assert_eq!(back, message);
    }
});

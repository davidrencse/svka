#![no_main]

use libfuzzer_sys::fuzz_target;
use svka_parse::{DnsMessage, MAX_DNS_QUESTIONS, MAX_DNS_RECORDS, parse_dns};

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = parse_dns(data) {
        assert!(message.questions.len() <= MAX_DNS_QUESTIONS);
        let records = message.answers.len() + message.authority.len() + message.additional.len();
        assert!(records <= MAX_DNS_RECORDS);
        for question in &message.questions {
            assert!(question.name.len() <= 4 * 255);
        }
        let value = serde_json::to_value(&message).expect("serializes");
        let back: DnsMessage = serde_json::from_value(value).expect("round trips");
        assert_eq!(back, message);
    }
});

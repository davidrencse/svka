#![no_main]

use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use svka_collect_windows::{TraceEvent, decode_kernel_process};

const NAMES: [&str; 7] = [
    "ProcessID",
    "CreateTime",
    "ParentProcessID",
    "SessionID",
    "ImageName",
    "ExitTime",
    "ExitCode",
];

fuzz_target!(|data: &[u8]| {
    let Some((id, mut rest)) = data.split_first_chunk::<2>() else {
        return;
    };
    let event_id = u16::from_le_bytes(*id);
    let mut properties: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
    for name in NAMES {
        let Some((&length, tail)) = rest.split_first() else {
            break;
        };
        if length == u8::MAX {
            rest = tail;
            continue;
        }
        let take = usize::from(length).min(tail.len());
        properties.insert(name, tail[..take].to_vec());
        rest = &tail[take..];
    }
    let lookup = |name: &str| properties.get(name).cloned();
    if let Some(event) = decode_kernel_process(event_id, &lookup, 7) {
        match &event {
            TraceEvent::ProcessStart(start) => assert_eq!(start.observed_100ns, 7),
            TraceEvent::ProcessStop(stop) => assert_eq!(stop.observed_100ns, 7),
            _ => panic!("kernel process decoded into another source"),
        }
        let value = serde_json::to_value(&event).expect("serializes");
        let back: TraceEvent = serde_json::from_value(value).expect("round trips");
        assert_eq!(back, event);
    }
});

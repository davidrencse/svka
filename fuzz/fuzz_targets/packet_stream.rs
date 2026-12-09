#![no_main]

use libfuzzer_sys::fuzz_target;
use svka_capture::MAX_PACKET;
use svka_capture::stream::StreamReader;

fuzz_target!(|data: &[u8]| {
    let mut reader = StreamReader::new(data);
    while let Ok(Some(packet)) = reader.next_packet() {
        assert!(packet.data.len() <= MAX_PACKET);
    }
});

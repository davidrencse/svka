#![no_main]

use libfuzzer_sys::fuzz_target;
use svka_capture::decode_segment;

fuzz_target!(|data: &[u8]| {
    let _ = decode_segment(&[7; 32], data);
});

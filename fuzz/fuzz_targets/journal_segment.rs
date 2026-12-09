#![no_main]

use libfuzzer_sys::fuzz_target;
use svka_journal::verify_bytes;

fuzz_target!(|data: &[u8]| {
    if let Ok(verification) = verify_bytes(data) {
        assert!(verification.entries as usize <= data.len());
    }
});

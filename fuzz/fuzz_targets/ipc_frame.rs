#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use svka_ipc::{MAX_FRAME, encode, read_frame};

fuzz_target!(|data: &[u8]| {
    let mut reader = Cursor::new(data);
    for _ in 0..64 {
        let Ok(message) = read_frame(&mut reader) else {
            break;
        };
        let bytes = encode(&message).expect("a decoded frame re-encodes");
        assert!(bytes.len() <= MAX_FRAME + 4);
        let again = read_frame(&mut Cursor::new(bytes)).expect("re-encoded frame decodes");
        assert_eq!(again, message);
    }
});

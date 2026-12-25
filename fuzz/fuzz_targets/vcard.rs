#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(card) = std::str::from_utf8(data) {
        // Most bytes are no card: frame them, so that the lines are reached.
        tuta_unofficial_sdk::fuzz_vcard(card);
        tuta_unofficial_sdk::fuzz_vcard(&format!("BEGIN:VCARD\nVERSION:4.0\n{card}\nEND:VCARD\n"));
    }
});

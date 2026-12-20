#![no_main]
use libfuzzer_sys::fuzz_target;
use tuta_unofficial_sdk::ImportMessage;

fuzz_target!(|data: &[u8]| {
    let _ = ImportMessage::parse(data, false);
});

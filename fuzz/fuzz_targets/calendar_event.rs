#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (i64, &str)| {
    tuta_unofficial_sdk::fuzz_calendar_event(input.1, input.0);
});

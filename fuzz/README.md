# Fuzz targets

Standalone `cargo-fuzz` crate (excluded from the root workspace). Needs nightly
and `cargo install cargo-fuzz`; run `sh prepare.sh` first.

    cargo +nightly fuzz build
    cargo +nightly fuzz run import_mime -- -max_total_time=30
    cargo +nightly fuzz run html_text -- -max_total_time=30
    cargo +nightly fuzz run vcard -- -max_total_time=30
    cargo +nightly fuzz run calendar_event -- -max_total_time=30

- `import_mime`: `ImportMessage::parse` on arbitrary bytes.
- `html_text`: `search::html_text` (exposed as `fuzz_html_text` under `--cfg fuzzing` only).
- `vcard`: an arbitrary vCard put onto a contact; one that is taken has to
  survive being written and read again (`fuzz_vcard`).
- `calendar_event`: an event of arbitrary text written as iCalendar, which has
  to stay well-formed (`fuzz_calendar_event`).

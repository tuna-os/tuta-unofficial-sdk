# Fuzz targets

Standalone `cargo-fuzz` crate (excluded from the root workspace). Needs nightly
and `cargo install cargo-fuzz`; run `sh prepare.sh` first.

    cargo +nightly fuzz build
    cargo +nightly fuzz run import_mime -- -max_total_time=30
    cargo +nightly fuzz run html_text -- -max_total_time=30

- `import_mime`: `ImportMessage::parse` on arbitrary bytes.
- `html_text`: `search::html_text` (exposed as `fuzz_html_text` under `--cfg fuzzing` only).

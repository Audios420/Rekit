# Fuzzing rekit

[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets for the code that reads untrusted input. They need a nightly toolchain:

    cargo install cargo-fuzz
    cd fuzz
    cargo +nightly fuzz run parse -- -max_total_time=300 -timeout=10
    cargo +nightly fuzz run json  -- -max_total_time=300

- `parse`: bytes through the PE/ELF parsers, strings, code analysis (and its cache encoding) and disassembly.
- `json`: text through `json::parse`; what parses must print and parse back the same.

A crash is saved under `fuzz/artifacts/<target>/`; rerun it with `cargo +nightly fuzz run parse <file>`. CI (`.github/workflows/linux.yml`) runs each target for a few minutes on every pull request and push to main, seeded with a couple of system binaries; crashing inputs are uploaded as a build artifact.

`tests/fuzz_smoke.rs` is a smaller mutation fuzz that runs with the normal `cargo test` on stable.

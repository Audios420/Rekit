//! Any text through rekit's JSON parser (MCP messages, batch rules, project
//! files): must never panic, and what it parses must print and parse again.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(j) = rekit::json::parse(text) {
        let again = rekit::json::parse(&j.compact()).expect("compact output parses");
        assert_eq!(again.compact(), j.compact());
        let _ = j.pretty();
    }
});

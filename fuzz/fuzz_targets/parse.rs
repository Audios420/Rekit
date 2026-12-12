//! Any bytes through the PE/ELF parsers, strings, code analysis and
//! disassembly: must never panic, and must stay fast (libFuzzer's -timeout).
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(bin) = rekit::binary::parse(data) else {
        return;
    };
    let _ = bin.to_json().compact();
    let _ = bin.symbol_index();
    let _ = rekit::strings::find(data, 0, Default::default());
    if let Some(dec) = rekit::default_decoder() {
        let limits = rekit::analysis::Limits {
            max_functions: 2_000,
            max_insns_per_function: 20_000,
            max_total_insns: 300_000,
            prologue_scan: true,
        };
        let an = rekit::analysis::analyze(&bin, data, &*dec, limits).ok();
        if let Some(an) = &an {
            // The cache encoding must round-trip whatever analysis produced.
            let bytes = an.to_cache_bytes();
            assert!(rekit::analysis::Analysis::from_cache_bytes(&bytes).is_some());
        }
        if let Some(e) = bin.entry {
            let opts = rekit::disasm::Options {
                max_instructions: 64,
                stop_at_ret: false,
            };
            let _ = rekit::disasm::disassemble(&bin, data, e, opts, an.as_ref());
        }
    }
});

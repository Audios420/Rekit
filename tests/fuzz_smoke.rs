//! A small, deterministic mutation fuzz that runs with every `cargo test`
//! (stable, debug build, so overflow checks are on). The cargo-fuzz targets in
//! fuzz/ go much deeper; this keeps the basics from regressing in between.

mod common;
use std::time::{Duration, Instant};

fn rng(s: &mut u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s
}

fn run(d: &[u8]) {
    let Ok(bin) = rekit::binary::parse(d) else {
        return;
    };
    let _ = bin.to_json().compact();
    let _ = bin.symbol_index();
    let _ = rekit::strings::find(d, 0, Default::default());
    let limits = rekit::analysis::Limits {
        max_functions: 500,
        max_insns_per_function: 5_000,
        max_total_insns: 50_000,
        prologue_scan: true,
    };
    let an = rekit::analysis::analyze(&bin, d, &common::MiniDecoder, limits).ok();
    if let Some(an) = &an {
        assert!(rekit::analysis::Analysis::from_cache_bytes(&an.to_cache_bytes()).is_some());
    }
    if let Some(e) = bin.entry {
        let opts = rekit::disasm::Options {
            max_instructions: 32,
            stop_at_ret: false,
        };
        let _ = rekit::disasm::disassemble(&bin, d, e, opts, an.as_ref());
    }
}

fn mutate(seed: &[u8], s: &mut u64) -> Vec<u8> {
    let mut d = seed.to_vec();
    for _ in 0..1 + rng(s) % 16 {
        // Headers matter most: half the edits land in the first 4 KB.
        let lim = if rng(s).is_multiple_of(2) {
            d.len().min(4096)
        } else {
            d.len()
        };
        let p = (rng(s) as usize) % lim.max(1);
        match rng(s) % 5 {
            0 => d[p] = rng(s) as u8,
            1 => d[p] = 0xff,
            2 => d[p] = 0,
            3 if p + 8 <= d.len() => d[p..p + 8].copy_from_slice(&rng(s).to_le_bytes()),
            _ if p + 4 <= d.len() => d[p..p + 4].copy_from_slice(&(rng(s) as u32).to_le_bytes()),
            _ => {}
        }
    }
    if rng(s).is_multiple_of(20) {
        let t = (rng(s) as usize) % d.len();
        d.truncate(t.max(4));
    }
    d
}

#[test]
fn mutated_executables_never_panic_or_hang() {
    let seeds = [
        common::build_pe(),
        common::build_pe_with_version(),
        std::fs::read(std::env::current_exe().unwrap())
            .unwrap()
            .into_iter()
            .take(64 * 1024)
            .collect(),
    ];
    let mut s = 0x9e37_79b9_7f4a_7c15u64;
    let start = Instant::now();
    for (k, seed) in seeds.iter().enumerate() {
        for i in 0..1500 {
            let d = mutate(seed, &mut s);
            let t = Instant::now();
            let r = std::panic::catch_unwind(|| run(&d));
            if r.is_err() {
                let p = std::env::temp_dir().join(format!("rekit-fuzz-crash-{k}-{i}.bin"));
                std::fs::write(&p, &d).unwrap();
                panic!("seed {k} input {i} panicked; saved to {}", p.display());
            }
            assert!(
                t.elapsed() < Duration::from_secs(10),
                "seed {k} input {i} took {:?}",
                t.elapsed()
            );
        }
    }
    eprintln!("4500 mutated inputs in {:?}", start.elapsed());
}

#[test]
fn json_parser_survives_mutations() {
    let seed = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"a":[1,2.5e3,-0,"\u00e9\n",true,null]}}}"#;
    let mut s = 0x1234_5678u64;
    for _ in 0..20_000 {
        let d = mutate(seed, &mut s);
        let Ok(text) = std::str::from_utf8(&d) else {
            continue;
        };
        if let Ok(j) = rekit::json::parse(text) {
            let again = rekit::json::parse(&j.compact()).expect("compact output parses");
            assert_eq!(again.compact(), j.compact());
        }
    }
}

/// Inputs the cargo-fuzz targets once crashed on (tests/data/fuzz-crash-*.bin).
#[test]
fn fuzz_crashes_stay_fixed() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
    let mut n = 0;
    for e in std::fs::read_dir(&dir).unwrap().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with("fuzz-crash-") && name.ends_with(".bin") {
            run(&std::fs::read(e.path()).unwrap());
            n += 1;
        }
    }
    assert!(n > 0);
}

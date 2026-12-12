//! Compiles Ghidra's decompiler (ghidra/cpp, unmodified), its bundled zlib
//! (ghidra/zlib) and rekit's driver (rekit_decomp.cc) into this program.
//! Uses whatever C++ compiler `cc` finds: MSVC on Windows, g++/clang elsewhere.

use std::path::Path;

/// Files in ghidra/cpp that rekit doesn't use: Ghidra's Java bridge, the
/// interactive console, BFD loaders, the SLEIGH compiler and test programs.
const SKIP: &[&str] = &[
    "bfd_arch", "loadimage_bfd", "consolemain", "sleighexample", "test", "analyzesigs", "codedata",
    "ghidra_arch", "ghidra_context", "ghidra_process", "ghidra_translate", "inject_ghidra",
    "loadimage_ghidra", "typegrp_ghidra", "database_ghidra", "cpool_ghidra", "comment_ghidra",
    "string_ghidra", "signature_ghidra", "slgh_compile", "slghparse", "slghscan",
];

fn main() {
    let cpp = Path::new("ghidra/cpp");
    let zlib = Path::new("ghidra/zlib");
    let msvc = std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    let windows = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows");


    let mut b = cc::Build::new();
    b.cpp(true).warnings(false).include(cpp).define("LOCAL_ZLIB", None).opt_level(2);
    if windows {
        b.define("_WINDOWS", None).define("_CRT_SECURE_NO_WARNINGS", None).define("NOMINMAX", None);
    }
    if msvc {
        b.flag("/EHsc").flag("/bigobj").flag("/std:c++14");
    } else {
        b.flag("-std=c++11");
    }
    let mut n = 0;
    for e in std::fs::read_dir(cpp).expect("ghidra/cpp") {
        let p = e.unwrap().path();
        let stem = p.file_stem().unwrap().to_string_lossy().to_string();
        if p.extension().is_some_and(|x| x == "cc") && !SKIP.contains(&stem.as_str()) {
            b.file(&p);
            n += 1;
        }
    }
    b.file("rekit_decomp.cc");
    // Ghidra registers its C printer and other capabilities through static
    // objects nothing calls directly. A normal static-library link (MSVC's in
    // particular) drops those objects ("No print languages registered"), so
    // the whole library is linked in.
    b.cargo_metadata(false);
    b.compile("ghidra_decomp");
    let out = std::env::var("OUT_DIR").unwrap();
    println!("cargo:rustc-link-search=native={out}");
    println!("cargo:rustc-link-lib=static:+whole-archive=ghidra_decomp");
    if !msvc {
        let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
        let stdlib = if os == "macos" || os == "freebsd" { "c++" } else { "stdc++" };
        println!("cargo:rustc-link-lib=dylib={stdlib}");
    }

    // zlib after the decompiler, which uses it.
    let mut z = cc::Build::new();
    z.warnings(false).include(zlib).define("NO_GZIP", None); // Ghidra bundles no crc32.c: no gzip framing
    for e in std::fs::read_dir(zlib).expect("ghidra/zlib") {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "c") {
            z.file(&p);
        }
    }
    z.compile("ghidra_zlib");

    println!("cargo:warning=compiled {n} Ghidra decompiler sources");
    println!("cargo:rerun-if-changed=rekit_decomp.cc");
    println!("cargo:rerun-if-changed=ghidra");
}

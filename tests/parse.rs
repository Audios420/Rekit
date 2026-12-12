//! Integration tests: a hand-built PE32+ and the test binary itself (ELF on Linux).

mod common;
use common::build_pe;
use rekit::binary::{self, Arch, Format};

#[test]
fn parses_handbuilt_pe() {
    let f = build_pe();
    let b = binary::parse(&f).expect("parse");
    assert_eq!(b.format, Format::Pe);
    assert_eq!(b.arch, Arch::X86_64);
    assert_eq!(b.bits, 64);
    assert_eq!(b.kind, "executable");
    assert_eq!(b.entry, Some(0x1_4000_1000));
    assert_eq!(
        b.sections
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>(),
        [".text", ".idata", ".edata"]
    );
    assert_eq!(b.sections[0].perms(), "r-x");
    assert_eq!(b.addr_to_offset(0x1_4000_1000), Some(0x400));
    let imps: Vec<_> = b
        .imports
        .iter()
        .map(|i| format!("{}!{}", i.library, i.name))
        .collect();
    assert_eq!(imps, ["KERNEL32.dll!ExitProcess", "USER32.dll!#5"]);
    assert_eq!(b.symbols.len(), 1);
    assert_eq!(b.symbols[0].name, "GameMain");
    assert_eq!(b.symbols[0].addr, 0x1_4000_1000);
    assert!(b.notes.iter().any(|n| n.contains("console")));
    assert!(b.warnings.is_empty(), "{:?}", b.warnings);
    // IAT slots: KERNEL32's FirstThunk is RVA 0x20a0, USER32's is 0x2110.
    assert_eq!(b.imports[0].slot, Some(0x1_4000_20a0));
    assert_eq!(b.imports[1].slot, Some(0x1_4000_2110));
    assert_eq!(b.imports[0].display_name(), "KERNEL32!ExitProcess");
}

#[test]
fn strings_in_pe() {
    let f = build_pe();
    let s = rekit::strings::find(&f, 0, Default::default());
    assert!(s.iter().any(|x| x.text == "HIGH SCORE"));
    assert!(s
        .iter()
        .any(|x| x.text == "Press Start" && x.encoding == rekit::strings::Encoding::Utf16Le));
}

#[test]
fn truncated_and_garbage_inputs_never_panic() {
    let f = build_pe();
    for cut in (0..f.len()).step_by(7) {
        let _ = binary::parse(&f[..cut]);
    }
    // Flip bytes throughout the headers and tables.
    for i in (0..0x900).step_by(3) {
        let mut g = f.clone();
        g[i] ^= 0xff;
        let _ = binary::parse(&g);
    }
    for junk in [&b"MZ"[..], b"\x7fELF", b"\x7fELF\x02\x01\x01", b"nope", b""] {
        let _ = binary::parse(junk);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn parses_own_elf() {
    let exe = std::env::current_exe().unwrap();
    let data = std::fs::read(exe).unwrap();
    let b = binary::parse(&data).expect("parse self");
    assert_eq!(b.format, Format::Elf);
    assert!(b.entry.is_some());
    assert!(b.sections.iter().any(|s| s.name == ".text" && s.executable));
    assert!(
        b.imports.iter().any(|i| i.library.starts_with("libc.so")),
        "{:?}",
        &b.imports[..b.imports.len().min(5)]
    );
    let entry = b.entry.unwrap();
    assert!(b.addr_to_offset(entry).is_some());
    // Relocations give imports their GOT slot addresses.
    assert!(b.imports.iter().any(|i| i.slot.is_some()));
}

#[test]
fn reads_pe_version_info() {
    let f = common::build_pe_with_version();
    let b = binary::parse(&f).unwrap();
    assert!(b.warnings.is_empty(), "{:?}", b.warnings);
    let get = |k: &str| {
        b.version_info
            .iter()
            .find(|(kk, _)| kk == k)
            .map(|(_, v)| v.as_str())
    };
    assert_eq!(get("FixedFileVersion"), Some("1.2.3.4"));
    assert_eq!(get("ProductName"), Some("My Game"));
    assert_eq!(get("CompanyName"), Some("Me, in high school"));
    // the earlier tables still parse with a 4th section present
    assert_eq!(b.sections.len(), 4);
    assert_eq!(b.imports.len(), 2);
}

#[test]
fn version_blob_truncations_never_panic() {
    let blob = common::version_blob();
    for cut in 0..blob.len() {
        let _ = rekit::binary::pe::version_strings(&blob[..cut]);
    }
    let f = common::build_pe_with_version();
    for i in (0xc00..0xd00).step_by(2) {
        let mut g = f.clone();
        g[i] ^= 0xff;
        let _ = binary::parse(&g);
    }
}

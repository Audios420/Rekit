//! MS-DOS, 16-bit Windows (NE) and installers: recognized, laid out, and
//! unpacked. Small files are built here byte by byte, like the other tests.

use rekit::binary::{self, Arch, Format};
use rekit::installer;
use rekit::zip::write_stored;
use std::path::PathBuf;
use std::process::Command;

fn rekit() -> Command {
    Command::new(env!("CARGO_BIN_EXE_rekit"))
}

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rekit-old-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A DOS program: code at paragraph 0, data at paragraph 2, one relocation
/// (the segment in `mov ax, seg data`), a near call and a far call.
fn dos_exe() -> Vec<u8> {
    let code: &[u8] = &[
        0xb8, 0x02, 0x00, // 0: mov ax, 0002   (relocated)
        0x8e, 0xd8, // 3: mov ds, ax
        0xe8, 0x08, 0x00, // 5: call 0010
        0x9a, 0x14, 0x00, 0x00, 0x00, // 8: call far 0000:0014
        0xb8, 0x00, 0x4c, // d: mov ax, 4c00
        0xcd, 0x21, // 10?  (int 21h at 0x10 is overwritten below)
    ];
    let mut img = vec![0x90u8; 0x20];
    img[..code.len()].copy_from_slice(code);
    // 0x10: near function: mov ah,9 ; ret
    img[0x10..0x13].copy_from_slice(&[0xb4, 0x09, 0xc3]);
    // 0x14: far function: push bp ; pop bp ; retf
    img[0x14..0x17].copy_from_slice(&[0x55, 0x5d, 0xcb]);
    img.extend_from_slice(b"Hello, DOS!$\0\0\0\0");
    let mut f = vec![0u8; 0x20];
    let total = (0x20 + img.len()) as u16;
    f[0..2].copy_from_slice(b"MZ");
    f[2..4].copy_from_slice(&(total % 512).to_le_bytes());
    f[4..6].copy_from_slice(&total.div_ceil(512).to_le_bytes());
    f[6..8].copy_from_slice(&1u16.to_le_bytes());
    f[8..10].copy_from_slice(&2u16.to_le_bytes());
    f[0x0e..0x10].copy_from_slice(&2u16.to_le_bytes()); // ss = data
    f[0x10..0x12].copy_from_slice(&0x100u16.to_le_bytes());
    f[0x18..0x1a].copy_from_slice(&0x1cu16.to_le_bytes());
    f[0x1c..0x20].copy_from_slice(&[1, 0, 0, 0]); // relocation at 0000:0001
    f.extend_from_slice(&img);
    f
}

/// A 16-bit Windows program: one code segment that calls KERNEL.91
/// (InitTask) far, one exported function, one data segment.
fn ne_exe() -> Vec<u8> {
    let mut f = vec![0u8; 0x220];
    f[0..2].copy_from_slice(b"MZ");
    f[0x3c] = 0x40;
    let ne = 0x40;
    let w16 = |f: &mut Vec<u8>, at: usize, v: u16| f[at..at + 2].copy_from_slice(&v.to_le_bytes());
    f[ne..ne + 2].copy_from_slice(b"NE");
    w16(&mut f, ne + 0x04, 0x70); // entry table at 0xb0
    w16(&mut f, ne + 0x06, 8);
    w16(&mut f, ne + 0x0e, 2); // autodata: segment 2
    w16(&mut f, ne + 0x14, 0); // IP
    w16(&mut f, ne + 0x16, 1); // CS = segment 1
    w16(&mut f, ne + 0x1c, 2); // 2 segments
    w16(&mut f, ne + 0x1e, 1); // 1 module
    w16(&mut f, ne + 0x22, 0x40); // segment table at 0x80
    w16(&mut f, ne + 0x24, 0x50);
    w16(&mut f, ne + 0x26, 0x50); // resident names at 0x90
    w16(&mut f, ne + 0x28, 0x60); // module refs at 0xa0
    w16(&mut f, ne + 0x2a, 0x62); // imported names at 0xa2
    w16(&mut f, ne + 0x32, 4); // 16-byte sectors
    f[ne + 0x36] = 2; // Windows
    w16(&mut f, ne + 0x3e, 0x030a);
    // segments: code at 0x100 (16 bytes, has relocations), data at 0x200
    w16(&mut f, 0x80, 0x10);
    w16(&mut f, 0x82, 0x10);
    w16(&mut f, 0x84, 0x0100);
    w16(&mut f, 0x86, 0x10);
    w16(&mut f, 0x88, 0x20);
    w16(&mut f, 0x8a, 0x10);
    w16(&mut f, 0x8c, 0x0001);
    w16(&mut f, 0x8e, 0x10);
    // resident names: module TEST, MYFUNC = ordinal 1
    let names: &[u8] = b"\x04TEST\0\0\x06MYFUNC\x01\0\0";
    f[0x90..0x90 + names.len()].copy_from_slice(names);
    w16(&mut f, 0xa0, 1); // module 1's name at imported-names + 1
    f[0xa2..0xa2 + 8].copy_from_slice(b"\0\x06KERNEL");
    // entry table: one fixed entry in segment 1 at offset 6
    f[0xb0..0xb6].copy_from_slice(&[1, 1, 1, 6, 0, 0]);
    // code: call far KERNEL.91 ; retf ; MYFUNC: push bp ; mov bp,sp ; pop bp ; retf
    let code: &[u8] = &[0x9a, 0xff, 0xff, 0, 0, 0xcb, 0x55, 0x8b, 0xec, 0x5d, 0xcb];
    f[0x100..0x100 + code.len()].copy_from_slice(code);
    // relocations after the segment: 1 record, far pointer, import by ordinal
    w16(&mut f, 0x110, 1);
    f[0x112..0x11a].copy_from_slice(&[3, 1, 1, 0, 1, 0, 91, 0]);
    f[0x200..0x205].copy_from_slice(b"data!");
    f
}

#[test]
fn dos_programs_are_laid_out_by_segment() {
    let b = binary::parse(&dos_exe()).unwrap();
    assert_eq!(b.format, Format::Mz);
    assert_eq!(b.arch, Arch::X86_16);
    assert_eq!(b.bits, 16);
    assert_eq!(b.entry, Some(0x1000_0000));
    assert_eq!(b.sections.len(), 2);
    assert_eq!(b.sections[1].addr, 0x1002_0000);
    assert!(b.sections[0].executable && !b.sections[1].executable);
    assert_eq!(b.data_seg, Some(0x1002_0000));
    // The relocated word: the loader writes 1000 + 2.
    assert_eq!(b.patches, vec![(0x1000_0001, 0x1002)]);
    assert!(b.notes.iter().any(|n| n.contains("MS-DOS")));
}

#[cfg(feature = "disasm")]
#[test]
fn sixteen_bit_branches_stay_in_their_segment() {
    use rekit::decode::{Flow, IcedDecoder, InsnDecoder};
    let d = IcedDecoder;
    // call 0010 from 1000:0005
    let i = d.decode(&[0xe8, 0x08, 0x00], 0x1000_0005, 16).unwrap();
    assert_eq!((i.flow, i.target), (Flow::Call, Some(0x1000_0010)));
    // a near jump that wraps around the end of segment 1234
    let i = d.decode(&[0xeb, 0x10], 0x1234_fff8, 16).unwrap();
    assert_eq!(i.target, Some(0x1234_000a));
    // call far 0012:0034 -> loaded at 1012:0034
    let i = d
        .decode(&[0x9a, 0x34, 0x00, 0x12, 0x00], 0x1000_0000, 16)
        .unwrap();
    assert_eq!((i.flow, i.target), (Flow::Call, Some(0x1012_0034)));

    let data = dos_exe();
    let b = binary::parse(&data).unwrap();
    let an = rekit::analysis::analyze(&b, &data, &d, rekit::analysis::Limits::default()).unwrap();
    for f in [0x1000_0000u64, 0x1000_0010, 0x1000_0014] {
        assert!(
            an.functions.contains_key(&f),
            "{f:#x}: {:x?}",
            an.functions.keys().collect::<Vec<_>>()
        );
    }
}

#[test]
fn windows_3x_programs_have_imports_and_exports() {
    let b = binary::parse(&ne_exe()).unwrap();
    assert_eq!(b.format, Format::Ne);
    assert_eq!(b.arch, Arch::X86_16);
    assert_eq!(b.entry, Some(0x1_0000));
    assert_eq!(b.data_seg, Some(0x2_0000));
    assert!(b.notes.iter().any(|n| n.contains("16-bit Windows")));
    assert!(
        b.notes.iter().any(|n| n.contains("Windows 3.1")),
        "{:?}",
        b.notes
    );
    assert_eq!(b.imports.len(), 1);
    assert_eq!(b.imports[0].library, "KERNEL");
    assert_eq!(b.imports[0].name, "InitTask");
    assert_eq!(
        b.fixups.get(&0x1_0001).map(String::as_str),
        Some("KERNEL.InitTask")
    );
    // The far pointer the loader writes: offset, then a made-up segment for the import.
    assert_eq!(b.stubs, vec![(0xf000_0000, "KERNEL.InitTask".to_string())]);
    assert_eq!(b.patches, vec![(0x1_0001, 0), (0x1_0003, 0xf000)]);
    let f = b.symbols.iter().find(|s| s.name == "MYFUNC").unwrap();
    assert_eq!(f.addr, 0x1_0006);
    assert!(f.is_function);
}

#[test]
fn hostile_old_headers_dont_panic() {
    let ne = ne_exe();
    for i in 0..ne.len() {
        for v in [0u8, 0xff, 0x7f] {
            let mut g = ne.clone();
            g[i] = v;
            let _ = binary::parse(&g);
        }
    }
    let dos = dos_exe();
    for i in 0..0x40 {
        let mut g = dos.clone();
        g[i] = 0xff;
        let _ = binary::parse(&g);
        let _ = installer::identify(&g);
    }
}

#[test]
fn recover_explains_an_old_install_exe() {
    let d = tmp("install");
    let f = d.join("INSTALL.EXE");
    std::fs::write(&f, dos_exe()).unwrap();
    let o = rekit()
        .args(["recover", f.to_str().unwrap(), "--detect", "--json"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let j = rekit::json::parse(&String::from_utf8_lossy(&o.stdout)).unwrap();
    assert_eq!(j.get("kind").unwrap().as_str(), Some("native"));
    assert_eq!(
        j.get("what").unwrap().as_str(),
        Some("MS-DOS program (16-bit real mode)")
    );
    let notes = format!("{:?}", j.get("notes").unwrap());
    assert!(notes.contains("installer from an old floppy"), "{notes}");
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn self_extracting_zips_are_unpacked() {
    let d = tmp("sfx");
    let mut sfx = dos_exe();
    sfx.extend_from_slice(&write_stored(&[
        ("GAME/GAME.EXE", &ne_exe()),
        (
            "GAME/README.TXT",
            b"a readme that is long enough to be a file and not a program header",
        ),
    ]));
    let found = installer::identify(&sfx).unwrap();
    assert_eq!(found.key, "zip-sfx");
    let f = d.join("GAMESFX.EXE");
    std::fs::write(&f, &sfx).unwrap();
    let out = d.join("out");
    let o = rekit()
        .args([
            "unzip",
            f.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let text = String::from_utf8_lossy(&o.stdout);
    let j = rekit::json::parse(&text).unwrap();
    assert_eq!(j.get("kind").unwrap().as_str(), Some("zip-sfx"));
    assert!(
        j.get("summary")
            .unwrap()
            .as_str()
            .unwrap()
            .contains("1 program (GAME.EXE)"),
        "{text}"
    );
    assert_eq!(std::fs::read(out.join("GAME/GAME.EXE")).unwrap(), ne_exe());
    assert!(out.join("GAME/README.TXT").is_file());
    // Recover says it's an installer and what it needs.
    let o = rekit()
        .args(["recover", f.to_str().unwrap(), "--detect", "--json"])
        .output()
        .unwrap();
    let j = rekit::json::parse(&String::from_utf8_lossy(&o.stdout)).unwrap();
    assert_eq!(j.get("kind").unwrap().as_str(), Some("installer"));
    // Ordinary programs are not archives.
    let p = d.join("plain.exe");
    std::fs::write(&p, dos_exe()).unwrap();
    let o = rekit()
        .args(["unzip", p.to_str().unwrap(), "--if-archive", "--json"])
        .output()
        .unwrap();
    assert!(o.status.success());
    let j = rekit::json::parse(&String::from_utf8_lossy(&o.stdout)).unwrap();
    assert!(matches!(
        j.get("archive"),
        Some(rekit::json::Json::Bool(false))
    ));
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn seven_zip_archives_are_unpacked_when_7z_is_installed() {
    let Some(sz) = installer::find_7z() else {
        eprintln!("7-Zip not installed; skipped");
        return;
    };
    let d = tmp("7z");
    std::fs::create_dir_all(d.join("src/bin")).unwrap();
    std::fs::write(d.join("src/bin/APP.EXE"), dos_exe()).unwrap();
    std::fs::write(d.join("src/notes.txt"), "notes").unwrap();
    let arc = d.join("app.7z");
    let ok = Command::new(sz)
        .arg("a")
        .arg("-bd")
        .arg(&arc)
        .arg(".")
        .current_dir(d.join("src"))
        .output()
        .unwrap();
    assert!(ok.status.success());
    assert_eq!(
        installer::identify(&std::fs::read(&arc).unwrap())
            .unwrap()
            .key,
        "7z"
    );
    let out = d.join("out");
    let o = rekit()
        .args([
            "unzip",
            arc.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let j = rekit::json::parse(&String::from_utf8_lossy(&o.stdout)).unwrap();
    assert!(j
        .get("summary")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("APP.EXE"));
    assert!(out.join("bin/APP.EXE").is_file());
    let _ = std::fs::remove_dir_all(d);
}

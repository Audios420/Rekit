//! Shared test helpers: a PE builder and a mini x86-64 decoder.
#![allow(dead_code)]

use rekit::decode::{Flow, Insn, InsnDecoder};

pub const IMAGE_BASE: u64 = 0x1_4000_0000;

/// Build a minimal 64-bit PE with:
///   .text  at RVA 0x1000 (entry point, 0xC3 = ret)
///   .idata at RVA 0x2000 importing KERNEL32.dll!ExitProcess and ordinal #5 from USER32.dll
///   .edata at RVA 0x3000 exporting "GameMain" -> 0x1000
pub fn build_pe() -> Vec<u8> {
    let mut f = vec![0u8; 0x1000];
    f[0] = b'M';
    f[1] = b'Z';
    f[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let pe = 0x80;
    f[pe..pe + 4].copy_from_slice(b"PE\0\0");
    let coff = pe + 4;
    put16(&mut f, coff, 0x8664); // machine x86-64
    put16(&mut f, coff + 2, 3); // sections
    put16(&mut f, coff + 16, 240); // optional header size
    put16(&mut f, coff + 18, 0x0022); // executable, large address aware
    let opt = coff + 20;
    put16(&mut f, opt, 0x20b); // PE32+
    put32(&mut f, opt + 16, 0x1000); // entry RVA
    put64(&mut f, opt + 24, 0x1_4000_0000); // image base
    put32(&mut f, opt + 60, 0x400); // size of headers
    put16(&mut f, opt + 68, 3); // console
    put32(&mut f, opt + 108, 16); // number of data dirs
    let dirs = opt + 112;
    put32(&mut f, dirs, 0x3000); // export dir
    put32(&mut f, dirs + 4, 0x100);
    put32(&mut f, dirs + 8, 0x2000); // import dir
    put32(&mut f, dirs + 12, 0x100);

    let st = opt + 240;
    section(&mut f, st, b".text", 0x1000, 0x200, 0x400, 0x6000_0020);
    section(
        &mut f,
        st + 40,
        b".idata",
        0x2000,
        0x200,
        0x600,
        0xC000_0040,
    );
    section(
        &mut f,
        st + 80,
        b".edata",
        0x3000,
        0x200,
        0x800,
        0x4000_0040,
    );
    f[0x400] = 0xc3;

    // .idata (file 0x600 <-> RVA 0x2000)
    let rva = |file: usize| (file - 0x600 + 0x2000) as u32;
    let d = 0x600; // descriptors: 2 + null
                   // KERNEL32: ILT at 0x680, name at 0x6c0, IAT at 0x6a0
    put32(&mut f, d, rva(0x680));
    put32(&mut f, d + 12, rva(0x6c0));
    put32(&mut f, d + 16, rva(0x6a0));
    put64(&mut f, 0x680, rva(0x6e0) as u64); // -> hint/name
    put64(&mut f, 0x6a0, rva(0x6e0) as u64);
    f[0x6c0..0x6c0 + 13].copy_from_slice(b"KERNEL32.dll\0");
    f[0x6e2..0x6e2 + 12].copy_from_slice(b"ExitProcess\0");
    // USER32: ILT at 0x700 with ordinal 5, name at 0x720
    put32(&mut f, d + 20, rva(0x700));
    put32(&mut f, d + 20 + 12, rva(0x720));
    put32(&mut f, d + 20 + 16, rva(0x710));
    put64(&mut f, 0x700, (1u64 << 63) | 5);
    f[0x720..0x720 + 11].copy_from_slice(b"USER32.dll\0");

    // .edata (file 0x800 <-> RVA 0x3000)
    let e = 0x800;
    put32(&mut f, e + 20, 1); // functions
    put32(&mut f, e + 24, 1); // names
    put32(&mut f, e + 28, 0x3040); // AddressOfFunctions
    put32(&mut f, e + 32, 0x3050); // AddressOfNames
    put32(&mut f, e + 36, 0x3060); // AddressOfNameOrdinals
    put32(&mut f, 0x840, 0x1000);
    put32(&mut f, 0x850, 0x3070);
    put16(&mut f, 0x860, 0);
    f[0x870..0x870 + 9].copy_from_slice(b"GameMain\0");

    // Some strings for the strings test
    f[0xa00..0xa00 + 10].copy_from_slice(b"HIGH SCORE");
    for (i, c) in "Press Start".bytes().enumerate() {
        f[0xb00 + i * 2] = c;
    }
    f
}

pub fn section(f: &mut [u8], at: usize, name: &[u8], va: u32, size: u32, raw: u32, ch: u32) {
    f[at..at + name.len()].copy_from_slice(name);
    put32(f, at + 8, size);
    put32(f, at + 12, va);
    put32(f, at + 16, size);
    put32(f, at + 20, raw);
    put32(f, at + 36, ch);
}
pub fn put16(f: &mut [u8], at: usize, v: u16) {
    f[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
pub fn put32(f: &mut [u8], at: usize, v: u32) {
    f[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
pub fn put64(f: &mut [u8], at: usize, v: u64) {
    f[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// Decodes only the handful of x86-64 encodings our test programs use.
/// Anything else returns None, which the analysis counts as a decode failure.
pub struct MiniDecoder;

fn rel32(b: &[u8], at: usize) -> Option<i64> {
    Some(i32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?) as i64)
}

impl InsnDecoder for MiniDecoder {
    fn decode(&self, b: &[u8], addr: u64, _bitness: u32) -> Option<Insn> {
        let mk =
            |len: usize, flow: Flow, target: Option<u64>, mem_ref: Option<u64>, is_lea: bool| {
                Some(Insn {
                    addr,
                    len,
                    flow,
                    target,
                    mem_ref,
                    is_lea,
                    ..Default::default()
                })
            };
        let rel = |len: usize, d: i64| (addr as i64 + len as i64 + d) as u64;
        match b {
            [0x55, ..] | [0x5d, ..] | [0x90, ..] => mk(1, Flow::Next, None, None, false),
            [0xc3, ..] => mk(1, Flow::Return, None, None, false),
            [0xcc, ..] => mk(1, Flow::Stop, None, None, false),
            [0xf3, 0x0f, 0x1e, 0xfa, ..] => mk(4, Flow::Next, None, None, false), // endbr64
            [0x48, 0x89, 0xe5, ..] => mk(3, Flow::Next, None, None, false),       // mov rbp, rsp
            [0x48, 0x8d, m, ..] if m & 0xc7 == 0x05 => {
                mk(7, Flow::Next, None, Some(rel(7, rel32(b, 3)?)), true)
            } // lea r, [rip+d]
            [0xe8, ..] => mk(5, Flow::Call, Some(rel(5, rel32(b, 1)?)), None, false),
            [0xe9, ..] => mk(5, Flow::Jump, Some(rel(5, rel32(b, 1)?)), None, false),
            [0xeb, d, ..] => mk(2, Flow::Jump, Some(rel(2, *d as i8 as i64)), None, false),
            [op, d, ..] if (0x70..=0x7f).contains(op) => mk(
                2,
                Flow::CondJump,
                Some(rel(2, *d as i8 as i64)),
                None,
                false,
            ),
            [0xff, 0x15, ..] => mk(
                6,
                Flow::IndirectCall,
                None,
                Some(rel(6, rel32(b, 2)?)),
                false,
            ), // call [rip+d]
            // --- switch building blocks ---
            [0x83, 0xf8, n, ..] => Some(Insn {
                addr,
                len: 3,
                cmp_imm: Some(*n as u64),
                ..Default::default()
            }), // cmp eax, imm8
            [0x48, 0x63, 0x04, 0x82, ..] => Some(Insn {
                addr,
                len: 4,
                indexed: Some((0, 4)),
                ..Default::default()
            }), // movsxd rax, [rdx+rax*4]
            [0x8b, 0x84, 0x8a, ..] => Some(Insn {
                addr,
                len: 7,
                indexed: Some((rel32(b, 3)? as u32 as u64, 4)),
                ..Default::default()
            }), // mov eax, [rdx+rcx*4+disp32]
            [0x48, 0x01, 0xd0, ..] => mk(3, Flow::Next, None, None, false), // add rax, rdx
            [0xff, 0xe0, ..] => mk(2, Flow::IndirectJump, None, None, false), // jmp rax
            [0xff, 0x24, 0xc5, ..] => Some(Insn {
                addr,
                len: 7,
                flow: Flow::IndirectJump,
                indexed: Some((rel32(b, 3)? as u32 as u64, 8)),
                ..Default::default()
            }), // jmp [rax*8+disp32]
            [0xff, 0x25, ..] => mk(
                6,
                Flow::IndirectJump,
                None,
                Some(rel(6, rel32(b, 2)?)),
                false,
            ), // jmp [rip+d]
            _ => None,
        }
    }
}

/// Little assembler: write bytes at a virtual address, with helpers for rel32 operands.
pub struct Asm<'a> {
    pub buf: &'a mut [u8],
    /// Virtual address of buf[0].
    pub base: u64,
}

impl Asm<'_> {
    pub fn bytes(&mut self, at: u64, b: &[u8]) {
        let o = (at - self.base) as usize;
        self.buf[o..o + b.len()].copy_from_slice(b);
    }
    /// Instruction `prefix` + rel32 to `target`, of total length prefix.len()+4.
    pub fn rel(&mut self, at: u64, prefix: &[u8], target: u64) {
        let len = prefix.len() as u64 + 4;
        let d = (target as i64 - (at + len) as i64) as i32;
        let mut v = prefix.to_vec();
        v.extend(d.to_le_bytes());
        self.bytes(at, &v);
    }
}

/// One VS_VERSIONINFO node: header, UTF-16 key, aligned value, aligned children.
pub fn vs_node(key: &str, value: &[u8], text: bool, children: &[Vec<u8>]) -> Vec<u8> {
    let mut v = vec![0u8; 6];
    for u in key.encode_utf16().chain([0]) {
        v.extend(u.to_le_bytes());
    }
    while !v.len().is_multiple_of(4) {
        v.push(0);
    }
    v.extend(value);
    while !v.len().is_multiple_of(4) {
        v.push(0);
    }
    for c in children {
        v.extend(c);
        while !v.len().is_multiple_of(4) {
            v.push(0);
        }
    }
    let len = v.len() as u16;
    let vlen = if text {
        (value.len() / 2) as u16
    } else {
        value.len() as u16
    };
    v[0..2].copy_from_slice(&len.to_le_bytes());
    v[2..4].copy_from_slice(&vlen.to_le_bytes());
    v[4..6].copy_from_slice(&(text as u16).to_le_bytes());
    v
}

pub fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain([0])
        .flat_map(|u| u.to_le_bytes())
        .collect()
}

/// A version resource blob for "My Game" 1.2.3.4.
pub fn version_blob() -> Vec<u8> {
    let mut fixed = vec![0u8; 52];
    fixed[0..4].copy_from_slice(&0xfeef_04bdu32.to_le_bytes());
    fixed[8..12].copy_from_slice(&((1u32 << 16) | 2).to_le_bytes());
    fixed[12..16].copy_from_slice(&((3u32 << 16) | 4).to_le_bytes());
    let strings = [
        ("CompanyName", "Me, in high school"),
        ("ProductName", "My Game"),
        ("FileVersion", "1.2.3.4"),
    ];
    let entries: Vec<Vec<u8>> = strings
        .iter()
        .map(|(k, v)| vs_node(k, &utf16z(v), true, &[]))
        .collect();
    let table = vs_node("040904b0", &[], true, &entries);
    let sfi = vs_node("StringFileInfo", &[], true, &[table]);
    vs_node("VS_VERSION_INFO", &fixed, false, &[sfi])
}

/// build_pe() plus a .rsrc section (RVA 0x4000, file 0xc00) holding a version resource.
pub fn build_pe_with_version() -> Vec<u8> {
    let mut f = build_pe();
    let coff = 0x84;
    put16(&mut f, coff + 2, 4); // 4 sections
    let opt = coff + 20;
    let dirs = opt + 112;
    put32(&mut f, dirs + 16, 0x4000); // resource directory
    put32(&mut f, dirs + 20, 0x200);
    section(
        &mut f,
        opt + 240 + 120,
        b".rsrc",
        0x4000,
        0x200,
        0xc00,
        0x4000_0040,
    );
    let r = 0xc00;
    // root: 1 id entry -> type 16 (RT_VERSION), subdir at 0x18
    put16(&mut f, r + 14, 1);
    put32(&mut f, r + 16, 16);
    put32(&mut f, r + 20, 0x8000_0018);
    // type dir: 1 entry -> name 1, subdir at 0x30
    put16(&mut f, r + 0x18 + 14, 1);
    put32(&mut f, r + 0x28, 1);
    put32(&mut f, r + 0x2c, 0x8000_0030);
    // name dir: 1 entry -> lang 0x409, data entry at 0x48
    put16(&mut f, r + 0x30 + 14, 1);
    put32(&mut f, r + 0x40, 0x409);
    put32(&mut f, r + 0x44, 0x48);
    let blob = version_blob();
    put32(&mut f, r + 0x48, 0x4060); // data RVA
    put32(&mut f, r + 0x4c, blob.len() as u32);
    f[r + 0x60..r + 0x60 + blob.len()].copy_from_slice(&blob);
    f
}

/// A folder under the temp directory that is removed when the test ends,
/// so test runs don't leave rekit-* folders behind.
pub struct TempDir(pub std::path::PathBuf);

impl TempDir {
    pub fn new(name: &str) -> TempDir {
        let d = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        TempDir(d)
    }
}

impl std::ops::Deref for TempDir {
    type Target = std::path::Path;
    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

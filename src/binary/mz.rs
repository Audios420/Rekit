//! Old executable formats that start with "MZ" but aren't PE:
//!
//! - plain MS-DOS programs (MZ), 16-bit real mode;
//! - NE, 16-bit Windows 3.x and OS/2 1.x programs and DLLs;
//! - LE / LX, 32-bit DOS-extender programs (DOS/4GW), Windows VxDs and OS/2 2.x.
//!
//! 16-bit code is segmented, so addresses here are `segment << 16 | offset`:
//! `0x1012_0034` is 1012:0034. For DOS programs the segment is the one the
//! program sees when DOS loads it at 1000:0000 (as Ghidra does), so a far call
//! `call 0012:0034` in the file goes to 1012:0034. For NE files the segment is
//! the segment's number in the file (1, 2, ...): the loader picks the real ones.
//!
//! References: Microsoft "MS-DOS Encyclopedia" (EXE header), Microsoft
//! "Executable-File Header Format" (NE, 1991), IBM "LX - Linear eXecutable
//! Module Format Description" (LE/LX).

use super::{Arch, Binary, Format, FuncHint, Import, ParseError, Section, Symbol, MAX_IMPORTS};
use crate::reader::{Endian, Reader};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Where DOS programs are taken to be loaded (paragraph 0x1000, like Ghidra).
pub const DOS_LOAD_SEG: u64 = 0x1000;
const MAX_NE_SEGMENTS: u16 = 1024;
const MAX_RELOCS: usize = 200_000;
const MAX_LE_OBJECTS: u32 = 256;

/// What follows the DOS header at e_lfanew, if anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewHeader {
    Pe,
    Ne,
    Le,
    Lx,
    None,
}

/// Look at e_lfanew: is there a PE, NE, LE or LX header there?
pub fn new_header(data: &[u8]) -> (NewHeader, u64) {
    let r = Reader::new(data, Endian::Little);
    let Ok(off) = r.u32(0x3c).map(u64::from) else {
        return (NewHeader::None, 0);
    };
    if off < 0x40 {
        return (NewHeader::None, 0);
    }
    let kind = match r.bytes(off, 4) {
        Ok(b"PE\0\0") => NewHeader::Pe,
        Ok([b'N', b'E', ..]) => NewHeader::Ne,
        Ok([b'L', b'E', ..]) => NewHeader::Le,
        Ok([b'L', b'X', ..]) => NewHeader::Lx,
        _ => NewHeader::None,
    };
    (kind, off)
}

/// Build tools, packers and DOS extenders that leave a mark in the file.
pub fn dos_signatures(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let has = |n: &[u8]| find(data, n).is_some();
    let at = |o: usize, n: &[u8]| data.get(o..o + n.len()) == Some(n);
    // Packers first: a packed program shows only its unpacker until it's unpacked.
    if at(0x1c, b"LZ91") || at(0x1c, b"LZ09") {
        out.push(
            "packed with LZEXE: the code you see is the unpacker. UNLZEXE (or `unp`) restores the original .exe"
                .into(),
        );
    } else if has(b"PKLITE Copr.") || at(0x1e, b"PKLITE") {
        out.push(
            "packed with PKLITE: the code you see is the unpacker. `unp` or PKLITE's own -x restores the original .exe"
                .into(),
        );
    } else if has(b"Packed file is corrupt") {
        out.push(
            "packed with Microsoft EXEPACK: the code you see is the unpacker. `unp` or `exepack -d` restores the original"
                .into(),
        );
    } else if has(b"DIET") && at(0x1c, b"diet") {
        out.push("packed with DIET: `unp` restores the original .exe".into());
    }
    let tools: &[(&[u8], &str)] = &[
        (
            b"DOS/4G",
            "uses the DOS/4GW extender (32-bit protected mode)",
        ),
        (
            b"PMODE/W",
            "uses the PMODE/W extender (32-bit protected mode)",
        ),
        (
            b"CauseWay",
            "uses the CauseWay extender (32-bit protected mode)",
        ),
        (b"go32stub", "DJGPP program (GCC for DOS, 32-bit)"),
        (b"Turbo Pascal", "built with Turbo Pascal"),
        (
            b"Portions Copyright (c) 1983,9",
            "built with Borland Turbo Pascal / Borland Pascal",
        ),
        (b"Turbo C++", "built with Borland Turbo C++"),
        (b"Turbo-C", "built with Borland Turbo C"),
        (b"Borland C++", "built with Borland C++"),
        (b"Borland Intl", "built with a Borland compiler"),
        (b"MS Run-Time Library", "built with Microsoft C"),
        (b"Microsoft C", "built with Microsoft C"),
        (b"WATCOM C", "built with Watcom C"),
        (b"Open Watcom", "built with Open Watcom"),
        (b"QuickBASIC", "built with Microsoft QuickBASIC"),
        (b"BC7 Error", "built with Microsoft BASIC PDS"),
        (b"Clipper", "built with CA-Clipper (dBase)"),
        (b"FBOV", "has Borland overlays (FBOV) appended"),
    ];
    let mut seen = HashSet::new();
    for (needle, what) in tools {
        if has(needle) && seen.insert(*what) {
            out.push((*what).to_string());
        }
    }
    out
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// A plain MS-DOS program, or the DOS stub of a file whose newer header we
/// can't use.
pub fn parse_dos(data: &[u8]) -> Result<Binary, ParseError> {
    let r = Reader::new(data, Endian::Little);
    if !matches!(r.u16(0)?, 0x5a4d | 0x4d5a) {
        return Err(ParseError::Unrecognized);
    }
    let mut b = Binary::empty(Format::Mz, data.len() as u64);
    b.arch = Arch::X86_16;
    b.bits = 16;
    b.kind = "MS-DOS program".into();
    let last = u64::from(r.u16(2)?);
    let pages = u64::from(r.u16(4)?);
    let nrel = r.u16(6)? as usize;
    let hdr = u64::from(r.u16(8)?) * 16;
    let minalloc = u64::from(r.u16(0x0a)?);
    let ss = u64::from(r.u16(0x0e)?);
    let sp = r.u16(0x10)?;
    let ip = u64::from(r.u16(0x14)?);
    let cs = u64::from(r.u16(0x16)?);
    let lfarlc = u64::from(r.u16(0x18)?);

    let mut end = pages * 512;
    if last != 0 && pages > 0 {
        end = end.saturating_sub(512 - last.min(512));
    }
    if end > b.file_size || end == 0 {
        if end > b.file_size {
            b.warnings.push(format!(
                "header says the program is {end} bytes but the file has {}",
                b.file_size
            ));
        }
        end = b.file_size;
    }
    if hdr > end {
        return Err(ParseError::Malformed(
            "DOS header is larger than the program".into(),
        ));
    }
    let image = end - hdr;
    let overlay = b.file_size - end;

    // Segments: every segment value the relocations point at or patch in, plus CS and SS.
    let mut segs: BTreeSet<u64> = BTreeSet::new();
    segs.insert(0);
    segs.insert(cs);
    let mut relocs = 0usize;
    for i in 0..nrel.min(MAX_RELOCS) {
        let o = lfarlc + i as u64 * 4;
        let (Ok(off), Ok(seg)) = (r.u16(o), r.u16(o + 2)) else {
            b.warnings
                .push("relocation table runs past the end of the file".into());
            break;
        };
        relocs += 1;
        let at = u64::from(seg) * 16 + u64::from(off);
        segs.insert(u64::from(seg));
        if let Ok(v) = r.u16(hdr + at) {
            segs.insert(u64::from(v));
        }
    }
    let reloc_at: Vec<(u64, u16)> = (0..relocs)
        .filter_map(|i| {
            let o = lfarlc + i as u64 * 4;
            let at = u64::from(r.u16(o + 2).ok()?) * 16 + u64::from(r.u16(o).ok()?);
            Some((at, r.u16(hdr + at).ok()?))
        })
        .collect();
    let ss_in_image = ss * 16 < image;
    if ss_in_image {
        segs.insert(ss);
    }
    let segs: Vec<u64> = segs.into_iter().filter(|s| s * 16 < image).collect();
    // Code usually comes first and the data group (where SS points for C
    // programs) last; if CS is past SS, mark everything as code.
    // When the stack is past the file's bytes (in memory DOS adds), the data
    // group is taken to be the last segment, as C compilers lay programs out.
    let data_from = if ss_in_image {
        (ss > cs).then_some(ss)
    } else {
        segs.iter()
            .copied()
            .filter(|&s| s <= ss)
            .max()
            .filter(|&s| s > cs)
    };
    for (i, &s) in segs.iter().enumerate() {
        let start = s * 16;
        let stop = segs
            .get(i + 1)
            .map(|n| n * 16)
            .unwrap_or(image)
            .min(start + 0x10000)
            .min(image);
        let exec = data_from.is_none_or(|d| s < d);
        let is_last = i + 1 == segs.len();
        b.sections.push(Section {
            name: format!(
                "seg{:04x}{}",
                s + DOS_LOAD_SEG,
                if exec { "" } else { "_data" }
            ),
            addr: (s + DOS_LOAD_SEG) << 16,
            vsize: if is_last {
                (stop - start + minalloc * 16).min(0x10000)
            } else {
                stop - start
            },
            offset: hdr + start,
            size: stop - start,
            readable: true,
            writable: !exec,
            executable: exec,
        });
    }
    for (at, v) in reloc_at {
        if let Some(a) = b.offset_to_addr(hdr + at) {
            let seg = (u64::from(v) + DOS_LOAD_SEG) & 0xffff;
            b.patches.push((a, seg as u16));
            b.fixups.insert(a, format!("segment {seg:04x}"));
        }
    }
    b.entry = Some(((cs + DOS_LOAD_SEG) << 16) | ip);
    b.symbols.push(Symbol {
        name: "entry".into(),
        addr: ((cs + DOS_LOAD_SEG) << 16) | ip,
        size: 0,
        is_function: true,
    });
    if let Some(d) = data_from {
        b.data_seg = Some((d + DOS_LOAD_SEG) << 16);
    }
    b.notes.push("MS-DOS program (16-bit real mode)".into());
    b.notes.push(format!(
        "{} KiB of code and data, {relocs} relocations, stack at {:04x}:{sp:04x}",
        image.div_ceil(1024),
        ss + DOS_LOAD_SEG
    ));
    if overlay > 0 {
        b.notes.push(format!(
            "{overlay} bytes after the program (overlays, data, or an archive the program reads)"
        ));
    }
    b.notes.extend(dos_signatures(data));
    Ok(b)
}

fn pstr(r: &Reader, off: u64) -> Option<(String, u64)> {
    let n = u64::from(r.u8(off).ok()?);
    let s = r.bytes(off + 1, n).ok()?;
    Some((String::from_utf8_lossy(s).into_owned(), n))
}

/// Length-prefixed names with an ordinal after each (NE and LE/LX name tables).
fn name_table(r: &Reader, mut off: u64, limit: u64, out: &mut Vec<(String, u16)>) {
    let stop = off.saturating_add(limit);
    while off < stop && out.len() < 65_536 {
        let Some((name, n)) = pstr(r, off) else { break };
        if n == 0 {
            break;
        }
        let Ok(ord) = r.u16(off + 1 + n) else { break };
        out.push((name, ord));
        off += 3 + n;
    }
}

/// 16-bit Windows / OS/2 1.x (NE).
pub fn parse_ne(data: &[u8], ne: u64) -> Result<Binary, ParseError> {
    let r = Reader::new(data, Endian::Little);
    let mut b = Binary::empty(Format::Ne, data.len() as u64);
    b.arch = Arch::X86_16;
    b.bits = 16;
    let entry_off = ne + u64::from(r.u16(ne + 4)?);
    let entry_len = u64::from(r.u16(ne + 6)?);
    let flags = r.u16(ne + 0x0c)?;
    let autodata = u64::from(r.u16(ne + 0x0e)?);
    let ip = u64::from(r.u16(ne + 0x14)?);
    let cs = u64::from(r.u16(ne + 0x16)?);
    let nseg = r.u16(ne + 0x1c)?;
    let nmod = r.u16(ne + 0x1e)?;
    let nonres_size = u64::from(r.u16(ne + 0x20)?);
    let seg_tab = ne + u64::from(r.u16(ne + 0x22)?);
    let res_names = ne + u64::from(r.u16(ne + 0x26)?);
    let mod_tab = ne + u64::from(r.u16(ne + 0x28)?);
    let imp_names = ne + u64::from(r.u16(ne + 0x2a)?);
    let nonres = u64::from(r.u32(ne + 0x2c)?);
    let shift = u32::from(r.u16(ne + 0x32)?);
    let shift = if shift == 0 { 9 } else { shift.min(16) };
    let os = r.u8(ne + 0x36).unwrap_or(0);
    let winver = r.u16(ne + 0x3e).unwrap_or(0);

    let dll = flags & 0x8000 != 0;
    b.kind = if dll { "DLL" } else { "executable" }.into();
    let (osname, what) = match os {
        1 => ("OS/2", "16-bit OS/2 program"),
        4 => ("Windows/386", "Windows/386 program"),
        _ => ("Windows", "16-bit Windows program (Windows 3.x era)"),
    };
    b.notes.push(if dll {
        format!("16-bit {osname} DLL")
    } else {
        what.to_string()
    });
    if os != 1 && winver != 0 {
        b.notes.push(format!(
            "needs Windows {}.{}",
            winver >> 8,
            format!("{:02}", winver & 0xff)
                .trim_end_matches('0')
                .max("0")
        ));
    }

    // Module names (imports refer to them by index, 1-based).
    let mut modules = Vec::new();
    for i in 0..u64::from(nmod.min(1024)) {
        let name = r
            .u16(mod_tab + i * 2)
            .ok()
            .and_then(|o| pstr(&r, imp_names + u64::from(o)))
            .map(|(s, _)| s)
            .unwrap_or_else(|| format!("MODULE{}", i + 1));
        modules.push(name);
    }

    // Names of exported entry points.
    let mut names = Vec::new();
    name_table(&r, res_names, 0x10000, &mut names);
    if nonres != 0 {
        name_table(&r, nonres, nonres_size, &mut names);
    }
    if let Some((m, _)) = names.first() {
        b.notes.push(format!("module name {m}"));
    }
    if let Some((desc, _)) = names.iter().skip(1).find(|(_, o)| *o == 0) {
        if !desc.is_empty() {
            b.version_info.push(("Description".into(), desc.clone()));
        }
    }
    let by_ord: BTreeMap<u16, String> = names
        .iter()
        .skip(1)
        .filter(|(_, o)| *o != 0)
        .map(|(n, o)| (*o, n.clone()))
        .collect();

    // Segments.
    if nseg > MAX_NE_SEGMENTS {
        b.warnings.push(format!(
            "{nseg} segments claimed; reading {MAX_NE_SEGMENTS}"
        ));
    }
    let mut seg_data = Vec::new(); // (file offset, length, has relocs)
    for i in 0..u64::from(nseg.min(MAX_NE_SEGMENTS)) {
        let o = seg_tab + i * 8;
        let (Ok(sector), Ok(len), Ok(f), Ok(min)) =
            (r.u16(o), r.u16(o + 2), r.u16(o + 4), r.u16(o + 6))
        else {
            b.warnings.push("segment table truncated".into());
            break;
        };
        let off = u64::from(sector) << shift;
        let len = if len == 0 && sector != 0 {
            0x10000
        } else {
            u64::from(len)
        };
        let min = if min == 0 { 0x10000 } else { u64::from(min) };
        let size = if sector == 0 {
            0
        } else {
            len.min(b.file_size.saturating_sub(off))
        };
        let code = f & 1 == 0;
        let n = i + 1;
        b.sections.push(Section {
            name: format!("seg{n}_{}", if code { "code" } else { "data" }),
            addr: n << 16,
            vsize: min.max(size),
            offset: if size == 0 { 0 } else { off },
            size,
            readable: true,
            writable: !code,
            executable: code,
        });
        seg_data.push((off, len, f & 0x100 != 0 && sector != 0));
    }
    if autodata != 0 && autodata <= seg_data.len() as u64 {
        b.data_seg = Some(autodata << 16);
    }

    // Entry table: ordinal -> segment:offset.
    let mut entries: BTreeMap<u16, u64> = BTreeMap::new();
    let mut o = entry_off;
    let stop = entry_off + entry_len.max(2);
    let mut ord: u32 = 1;
    while o < stop && ord < 65_536 {
        let Ok(count) = r.u8(o) else { break };
        if count == 0 {
            break;
        }
        let Ok(kind) = r.u8(o + 1) else { break };
        o += 2;
        for _ in 0..count {
            match kind {
                0 => {}
                0xff => {
                    if let (Ok(seg), Ok(off)) = (r.u8(o + 3), r.u16(o + 4)) {
                        entries.insert(ord as u16, (u64::from(seg) << 16) | u64::from(off));
                    }
                    o += 6;
                }
                0xfe => o += 3, // constant, not code
                seg => {
                    if let Ok(off) = r.u16(o + 1) {
                        entries.insert(ord as u16, (u64::from(seg) << 16) | u64::from(off));
                    }
                    o += 3;
                }
            }
            ord += 1;
        }
    }
    for (ord, addr) in &entries {
        let name = by_ord
            .get(ord)
            .cloned()
            .unwrap_or_else(|| format!("ordinal_{ord}"));
        b.symbols.push(Symbol {
            name,
            addr: *addr,
            size: 0,
            is_function: b.is_code(*addr),
        });
    }

    // Relocations: imports by name or ordinal, and far pointers inside the program.
    let mut seen_imports = HashSet::new();
    let mut stub_of: std::collections::HashMap<String, u64> = Default::default();
    let mut hints = BTreeSet::new();
    for (i, &(off, len, has)) in seg_data.iter().enumerate() {
        if !has {
            continue;
        }
        let seg = (i as u64 + 1) << 16;
        let rel = off + len.min(b.sections[i].size);
        let Ok(count) = r.u16(rel) else {
            b.warnings
                .push(format!("segment {} relocations are cut off", i + 1));
            continue;
        };
        for k in 0..u64::from(count) {
            let ro = rel + 2 + k * 8;
            let Ok(rec) = r.bytes(ro, 8) else { break };
            let src_type = rec[0];
            let flags = rec[1];
            let mut src = u16::from_le_bytes([rec[2], rec[3]]);
            let a = u16::from_le_bytes([rec[4], rec[5]]);
            let c = u16::from_le_bytes([rec[6], rec[7]]);
            // What the loader writes: a far pointer as (segment, offset).
            let mut value: Option<(u64, u64)> = None;
            let target = match flags & 3 {
                0 => {
                    // Internal: fixed segment:offset, or a movable one by entry ordinal.
                    let t = if rec[4] == 0xff {
                        entries.get(&c).copied()
                    } else {
                        Some((u64::from(rec[4]) << 16) | u64::from(c))
                    };
                    if let Some(t) = t {
                        if src_type == 3 && b.is_code(t) {
                            hints.insert(t);
                        }
                        value = Some((t >> 16, t & 0xffff));
                    }
                    t.map(|t| format!("{:04x}:{:04x}", t >> 16, t & 0xffff))
                }
                1 | 2 => {
                    let m = modules
                        .get(usize::from(a).wrapping_sub(1))
                        .cloned()
                        .unwrap_or_else(|| format!("MODULE{a}"));
                    let name = if flags & 3 == 1 {
                        ne_ordinal_name(&m, c)
                            .map(str::to_string)
                            .unwrap_or_else(|| format!("#{c}"))
                    } else {
                        pstr(&r, imp_names + u64::from(c))
                            .map(|(s, _)| s)
                            .unwrap_or_else(|| format!("#{c}"))
                    };
                    let full = format!("{m}.{name}");
                    if b.imports.len() < MAX_IMPORTS
                        && seen_imports.insert((m.clone(), name.clone()))
                    {
                        b.imports.push(Import {
                            library: m.clone(),
                            name: name.clone(),
                            slot: None,
                        });
                        // A made-up far address per import: segment 0xF000 and up.
                        let n = stub_of.len() as u64;
                        let at = ((0xf000 + n / 0x4000) << 16) | ((n % 0x4000) * 4);
                        stub_of.insert(full.clone(), at);
                        b.stubs.push((at, full.clone()));
                    }
                    if let Some(&at) = stub_of.get(&full) {
                        value = Some((at >> 16, at & 0xffff));
                    }
                    Some(full)
                }
                _ => None, // OS fixups (floating point emulation)
            };
            let Some(target) = target else { continue };
            // Not additive: `src` heads a chain of places that all get this target.
            let additive = flags & 4 != 0;
            let mut guard = 0;
            loop {
                if b.fixups.len() >= MAX_RELOCS || guard > 0x8000 {
                    break;
                }
                guard += 1;
                let at = seg | u64::from(src);
                b.fixups.insert(at, target.clone());
                if let Some((vs, vo)) = value {
                    match src_type {
                        2 => b.patches.push((at, vs as u16)),
                        3 => {
                            b.patches.push((at, vo as u16));
                            b.patches.push((at + 2, vs as u16));
                        }
                        5 => b.patches.push((at, vo as u16)),
                        _ => {}
                    }
                }
                if additive || src_type == 0 {
                    break;
                }
                let next = r.u16(off + u64::from(src)).unwrap_or(0xffff);
                if next == 0xffff || u64::from(next) >= len {
                    break;
                }
                src = next;
            }
        }
    }
    for t in hints {
        b.func_hints.push(FuncHint {
            addr: t,
            end: None,
            source: "NE far pointer",
        });
    }
    if cs != 0 {
        let e = (cs << 16) | ip;
        b.entry = Some(e);
        if !b.symbols.iter().any(|s| s.addr == e) {
            b.symbols.push(Symbol {
                name: "entry".into(),
                addr: e,
                size: 0,
                is_function: true,
            });
        }
    }
    Ok(b)
}

/// Names of the most used 16-bit Windows API ordinals, so the common calls
/// read as names. Anything else shows as `#ordinal`.
pub fn ne_ordinal_name(module: &str, ord: u16) -> Option<&'static str> {
    let t: &[(u16, &str)] = match module.to_ascii_uppercase().as_str() {
        "KERNEL" => &[
            (1, "FatalExit"),
            (3, "GetVersion"),
            (4, "LocalInit"),
            (5, "LocalAlloc"),
            (6, "LocalReAlloc"),
            (7, "LocalFree"),
            (8, "LocalLock"),
            (9, "LocalUnlock"),
            (15, "GlobalAlloc"),
            (16, "GlobalReAlloc"),
            (17, "GlobalFree"),
            (18, "GlobalLock"),
            (19, "GlobalUnlock"),
            (20, "GlobalSize"),
            (23, "LockSegment"),
            (24, "UnlockSegment"),
            (30, "WaitEvent"),
            (45, "LoadModule"),
            (46, "FreeModule"),
            (47, "GetModuleHandle"),
            (49, "GetModuleFileName"),
            (50, "GetProcAddress"),
            (51, "MakeProcInstance"),
            (57, "GetProfileInt"),
            (58, "GetProfileString"),
            (59, "WriteProfileString"),
            (60, "FindResource"),
            (61, "LoadResource"),
            (62, "LockResource"),
            (63, "FreeResource"),
            (74, "OpenFile"),
            (81, "_lclose"),
            (82, "_lread"),
            (83, "_lcreat"),
            (84, "_llseek"),
            (85, "_lopen"),
            (86, "_lwrite"),
            (88, "lstrcpy"),
            (89, "lstrcat"),
            (90, "lstrlen"),
            (91, "InitTask"),
            (95, "LoadLibrary"),
            (96, "FreeLibrary"),
            (102, "DOS3Call"),
            (107, "SetErrorMode"),
            (127, "GetPrivateProfileInt"),
            (128, "GetPrivateProfileString"),
            (129, "WritePrivateProfileString"),
            (134, "GetWindowsDirectory"),
            (135, "GetSystemDirectory"),
            (137, "FatalAppExit"),
            (178, "__WINFLAGS"),
        ],
        "USER" => &[
            (1, "MessageBox"),
            (5, "InitApp"),
            (32, "GetWindowRect"),
            (33, "GetClientRect"),
            (36, "GetWindowText"),
            (37, "SetWindowText"),
            (56, "MoveWindow"),
            (6, "PostQuitMessage"),
            (10, "SetTimer"),
            (12, "KillTimer"),
            (13, "GetTickCount"),
            (39, "BeginPaint"),
            (40, "EndPaint"),
            (41, "CreateWindow"),
            (42, "ShowWindow"),
            (53, "DestroyWindow"),
            (57, "RegisterClass"),
            (66, "GetDC"),
            (68, "ReleaseDC"),
            (87, "DialogBox"),
            (88, "EndDialog"),
            (107, "DefWindowProc"),
            (108, "GetMessage"),
            (109, "PeekMessage"),
            (110, "PostMessage"),
            (111, "SendMessage"),
            (113, "TranslateMessage"),
            (114, "DispatchMessage"),
            (124, "UpdateWindow"),
            (125, "InvalidateRect"),
            (173, "LoadCursor"),
            (174, "LoadIcon"),
            (175, "LoadBitmap"),
            (176, "LoadString"),
            (177, "LoadAccelerators"),
            (178, "TranslateAccelerator"),
            (179, "GetSystemMetrics"),
            (420, "wsprintf"),
        ],
        "GDI" => &[
            (1, "SetBkColor"),
            (2, "SetBkMode"),
            (9, "SetTextColor"),
            (19, "LineTo"),
            (20, "MoveTo"),
            (27, "Rectangle"),
            (29, "PatBlt"),
            (33, "TextOut"),
            (34, "BitBlt"),
            (45, "SelectObject"),
            (48, "CreateBitmap"),
            (52, "CreateCompatibleDC"),
            (57, "CreateFontIndirect"),
            (61, "CreatePen"),
            (66, "CreateSolidBrush"),
            (68, "DeleteDC"),
            (69, "DeleteObject"),
            (87, "GetStockObject"),
        ],
        _ => return None,
    };
    t.iter().find(|(o, _)| *o == ord).map(|(_, n)| *n)
}

/// 32-bit DOS-extender programs, VxDs and OS/2 2.x (LE / LX).
pub fn parse_le(data: &[u8], le: u64, lx: bool) -> Result<Binary, ParseError> {
    let r = Reader::new(data, Endian::Little);
    let mut b = Binary::empty(Format::Le, data.len() as u64);
    if r.u8(le + 2)? != 0 || r.u8(le + 3)? != 0 {
        return Err(ParseError::Malformed(
            "big-endian LE/LX files aren't supported".into(),
        ));
    }
    let os = r.u16(le + 0x0a)?;
    let mflags = r.u32(le + 0x10)?;
    let eip_obj = r.u32(le + 0x18)?;
    let eip = u64::from(r.u32(le + 0x1c)?);
    let page_size = u64::from(r.u32(le + 0x28)?);
    let shift_or_last = u64::from(r.u32(le + 0x2c)?);
    let obj_tab = le + u64::from(r.u32(le + 0x40)?);
    let nobj = r.u32(le + 0x44)?;
    let page_tab = le + u64::from(r.u32(le + 0x48)?);
    let res_names = le + u64::from(r.u32(le + 0x58)?);
    let imp_mods = le + u64::from(r.u32(le + 0x70)?);
    let nimp = r.u32(le + 0x74)?;
    let data_pages = u64::from(r.u32(le + 0x80)?);
    let npages = u64::from(r.u32(le + 0x14)?);
    if page_size == 0 || page_size > 0x10000 {
        return Err(ParseError::Malformed(format!("odd page size {page_size}")));
    }
    let mtype = mflags & 0x38000;
    b.kind = match mtype {
        0x8000 => "DLL",
        0x20000 | 0x28000 => "device driver",
        _ => "executable",
    }
    .into();
    b.notes.push(
        match (os, mtype) {
            (4, _) | (_, 0x28000) => "Windows virtual device driver (VxD, LE)",
            // A big DOS stub is a DOS extender's loader; OS/2 programs carry a tiny one.
            _ if !lx || le >= 0x1000 => {
                if lx {
                    "32-bit DOS-extender program (LX)"
                } else {
                    "32-bit DOS-extender program (LE, e.g. DOS/4GW)"
                }
            }
            (1, _) => "32-bit OS/2 program (LX)",
            _ => "32-bit protected-mode program (LX)",
        }
        .into(),
    );
    let page_offset = |idx: u64| -> Option<(u64, u64)> {
        // 1-based page number -> (file offset, bytes in the file)
        if idx == 0 || idx > npages {
            return None;
        }
        let e = page_tab + (idx - 1) * if lx { 8 } else { 4 };
        if lx {
            let off = u64::from(r.u32(e).ok()?) << shift_or_last.min(16);
            let size = u64::from(r.u16(e + 4).ok()?);
            let flags = r.u16(e + 6).ok()?;
            if flags != 0 {
                return None; // iterated, compressed or zero pages: not plain bytes
            }
            Some((data_pages + off, size))
        } else {
            let bts = r.bytes(e, 4).ok()?;
            let num = (u64::from(bts[0]) << 16) | (u64::from(bts[1]) << 8) | u64::from(bts[2]);
            if num == 0 {
                return None;
            }
            let size = if num == npages && shift_or_last != 0 {
                shift_or_last
            } else {
                page_size
            };
            Some((data_pages + (num - 1) * page_size, size))
        }
    };
    let mut big_entry = true;
    for i in 0..nobj.min(MAX_LE_OBJECTS) {
        let o = obj_tab + u64::from(i) * 24;
        let (Ok(vsize), Ok(base), Ok(f), Ok(pidx), Ok(pcount)) = (
            r.u32(o),
            r.u32(o + 4),
            r.u32(o + 8),
            r.u32(o + 12),
            r.u32(o + 16),
        ) else {
            b.warnings.push("object table truncated".into());
            break;
        };
        let (vsize, base, pidx, pcount) = (
            u64::from(vsize),
            u64::from(base),
            u64::from(pidx),
            u64::from(pcount),
        );
        // The object's bytes, as long as its pages sit one after another in the file.
        let mut start = None;
        let mut size = 0u64;
        for p in 0..pcount.min(0x10000) {
            let Some((off, sz)) = page_offset(pidx + p) else {
                break;
            };
            match start {
                None => start = Some(off),
                Some(s) if s + size == off => {}
                Some(_) => {
                    b.warnings.push(format!(
                        "object {}: pages aren't contiguous in the file; reading the first {size} bytes",
                        i + 1
                    ));
                    break;
                }
            }
            size += sz;
            if sz < page_size {
                break;
            }
        }
        let start = start.unwrap_or(0);
        let size = size
            .min(vsize.max(1))
            .min(b.file_size.saturating_sub(start));
        let exec = f & 4 != 0;
        if u64::from(i) + 1 == u64::from(eip_obj) {
            big_entry = f & 0x2000 != 0;
            b.entry = Some(base + eip);
        }
        b.sections.push(Section {
            name: format!("obj{}_{}", i + 1, if exec { "code" } else { "data" }),
            addr: base,
            vsize,
            offset: start,
            size,
            readable: f & 1 != 0,
            writable: f & 2 != 0,
            executable: exec,
        });
    }
    b.arch = if big_entry { Arch::X86 } else { Arch::X86_16 };
    b.bits = if big_entry { 32 } else { 16 };
    if !big_entry {
        b.warnings
            .push("the entry point is in a 16-bit object; disassembly may be off".into());
    }
    let mut names = Vec::new();
    name_table(&r, res_names, 0x10000, &mut names);
    if let Some((m, _)) = names.first() {
        if !m.is_empty() {
            b.notes.push(format!("module name {m}"));
        }
    }
    let mut mods = Vec::new();
    let mut o = imp_mods;
    for _ in 0..nimp.min(1024) {
        let Some((m, n)) = pstr(&r, o) else { break };
        mods.push(m);
        o += 1 + n;
    }
    if !mods.is_empty() {
        b.notes.push(format!("imports from {}", mods.join(", ")));
    }
    b.warnings.push(
        "LE/LX fixups aren't applied yet: addresses of globals may read as 0 in the code".into(),
    );
    if let Some(e) = b.entry {
        b.symbols.push(Symbol {
            name: "entry".into(),
            addr: e,
            size: 0,
            is_function: true,
        });
    }
    b.notes
        .extend(dos_signatures(&data[..(le as usize).min(data.len())]));
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tiny DOS program: two segments (code at 0, data at paragraph 2), one relocation.
    pub fn tiny_dos() -> Vec<u8> {
        let mut f = vec![0u8; 0x20];
        let code: &[u8] = &[
            0xb8, 0x02, 0x00, // mov ax, 0002 (relocated: the data segment)
            0x8e, 0xd8, // mov ds, ax
            0xe8, 0x05, 0x00, // call +5
            0xb8, 0x00, 0x4c, // mov ax, 4c00
            0xcd, 0x21, // int 21h
            0x90, 0x90, // pad
            0xb4, 0x09, // mov ah, 9
            0xc3, // ret
        ];
        let mut img = code.to_vec();
        img.resize(0x20, 0x90);
        img.extend_from_slice(b"Hello$\0\0\0\0\0\0\0\0\0\0");
        let total = (0x20 + img.len()) as u16;
        f[0..2].copy_from_slice(b"MZ");
        f[2..4].copy_from_slice(&(total % 512).to_le_bytes());
        f[4..6].copy_from_slice(&total.div_ceil(512).to_le_bytes());
        f[6..8].copy_from_slice(&1u16.to_le_bytes());
        f[8..10].copy_from_slice(&2u16.to_le_bytes()); // header: 2 paragraphs
        f[0x0e..0x10].copy_from_slice(&2u16.to_le_bytes()); // ss
        f[0x10..0x12].copy_from_slice(&0x100u16.to_le_bytes()); // sp
        f[0x18..0x1a].copy_from_slice(&0x1cu16.to_le_bytes()); // relocs at 0x1c
        f[0x1c..0x20].copy_from_slice(&[1, 0, 0, 0]); // 0000:0001
        f.extend_from_slice(&img);
        f
    }

    #[test]
    fn reads_a_dos_program() {
        let f = tiny_dos();
        let b = parse_dos(&f).unwrap();
        assert_eq!(b.format, Format::Mz);
        assert_eq!(b.arch, Arch::X86_16);
        assert_eq!(b.entry, Some(0x1000_0000));
        assert_eq!(b.sections.len(), 2);
        assert!(b.sections[0].executable);
        assert!(!b.sections[1].executable);
        assert_eq!(b.sections[1].addr, 0x1002_0000);
        assert_eq!(b.addr_to_offset(0x1002_0000), Some(0x40));
        assert!(b.notes[0].contains("MS-DOS"));
    }

    #[test]
    fn hostile_headers_dont_panic() {
        let mut f = tiny_dos();
        f[6] = 0xff;
        f[7] = 0xff; // 65535 relocations, table runs off the end
        f[0x18] = 0xf0;
        let _ = parse_dos(&f);
        let mut g = vec![0u8; 0x80];
        g[0..2].copy_from_slice(b"MZ");
        g[0x3c] = 0x40;
        g[0x40..0x42].copy_from_slice(b"NE");
        g[0x42..0x80].fill(0xff);
        let _ = super::super::parse(&g);
        g[0x40..0x42].copy_from_slice(b"LE");
        g[0x42..0x80].fill(0);
        g[0x40 + 0x28] = 0x10;
        let _ = super::super::parse(&g);
    }
}

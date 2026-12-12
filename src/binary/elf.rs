//! ELF (Linux, BSD, many consoles and embedded targets) parser.
//!
//! Reads the ELF header, section headers, and the static (.symtab) and dynamic
//! (.dynsym) symbol tables. Undefined dynamic symbols become imports.

use super::{
    Arch, Binary, Format, FuncHint, Import, ParseError, Section, Symbol, MAX_IMPORTS, MAX_SYMBOLS,
};
use crate::reader::{Endian, Reader};
use std::collections::HashSet;

const MAX_SECTIONS: u64 = 4096;
const MAX_NAME: usize = 1024;

const SHT_SYMTAB: u32 = 2;
const SHT_DYNSYM: u32 = 11;
const SHT_RELA: u32 = 4;
const SHT_REL: u32 = 9;
const SHT_GNU_VERNEED: u32 = 0x6fff_fffe;
const SHT_GNU_VERSYM: u32 = 0x6fff_ffff;
const SHF_WRITE: u64 = 0x1;
const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;

struct Sh {
    name_off: u32,
    kind: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    entsize: u64,
}

pub fn parse(data: &[u8]) -> Result<Binary, ParseError> {
    let mut b = Binary::empty(Format::Elf, data.len() as u64);
    let probe = Reader::new(data, Endian::Little);
    let class = probe.u8(4)?;
    let endian = match probe.u8(5)? {
        1 => Endian::Little,
        2 => Endian::Big,
        e => return Err(ParseError::Malformed(format!("bad EI_DATA {e}"))),
    };
    let wide = match class {
        1 => false,
        2 => true,
        c => return Err(ParseError::Malformed(format!("bad EI_CLASS {c}"))),
    };
    let r = Reader::new(data, endian);
    b.bits = if wide { 64 } else { 32 };

    let e_type = r.u16(16)?;
    let e_machine = r.u16(18)?;
    b.kind = match e_type {
        1 => "relocatable object".into(),
        2 => "executable".into(),
        3 => "shared object / PIE executable".into(),
        4 => "core dump".into(),
        t => format!("type {t}"),
    };
    b.arch = match e_machine {
        3 => Arch::X86,
        62 => Arch::X86_64,
        40 => Arch::Arm,
        183 => Arch::Arm64,
        m => Arch::Other(u32::from(m)),
    };

    let (entry, shoff, shentsize, shnum, shstrndx) = if wide {
        (
            r.u64(24)?,
            r.u64(40)?,
            u64::from(r.u16(58)?),
            u64::from(r.u16(60)?),
            u64::from(r.u16(62)?),
        )
    } else {
        (
            u64::from(r.u32(24)?),
            u64::from(r.u32(32)?),
            u64::from(r.u16(46)?),
            u64::from(r.u16(48)?),
            u64::from(r.u16(50)?),
        )
    };
    if entry != 0 {
        b.entry = Some(entry);
    }

    // Section headers
    let mut shs = Vec::new();
    if shoff != 0 && shentsize >= if wide { 64 } else { 40 } {
        for i in 0..shnum.min(MAX_SECTIONS) {
            let o = shoff.wrapping_add(i.wrapping_mul(shentsize));
            let sh = if wide {
                Sh {
                    name_off: r.u32(o)?,
                    kind: r.u32(o.wrapping_add(4))?,
                    flags: r.u64(o.wrapping_add(8))?,
                    addr: r.u64(o.wrapping_add(16))?,
                    offset: r.u64(o.wrapping_add(24))?,
                    size: r.u64(o.wrapping_add(32))?,
                    link: r.u32(o.wrapping_add(40))?,
                    entsize: r.u64(o.wrapping_add(56))?,
                }
            } else {
                Sh {
                    name_off: r.u32(o)?,
                    kind: r.u32(o.wrapping_add(4))?,
                    flags: u64::from(r.u32(o.wrapping_add(8))?),
                    addr: u64::from(r.u32(o.wrapping_add(12))?),
                    offset: u64::from(r.u32(o.wrapping_add(16))?),
                    size: u64::from(r.u32(o.wrapping_add(20))?),
                    link: r.u32(o.wrapping_add(24))?,
                    entsize: u64::from(r.u32(o.wrapping_add(36))?),
                }
            };
            shs.push(sh);
        }
    } else {
        b.warnings.push(
            "no section headers (stripped hard or packed); only the entry point is known".into(),
        );
    }

    let shstr = shs.get(shstrndx as usize).map(|s| s.offset);
    let file_size = b.file_size;
    for sh in &shs {
        let name = shstr
            .and_then(|base| {
                r.cstr(base.wrapping_add(u64::from(sh.name_off)), MAX_NAME)
                    .ok()
            })
            .unwrap_or_default();
        // SHT_NOBITS (.bss) occupies no file bytes.
        let in_file = if sh.kind == 8 {
            0
        } else {
            sh.size.min(file_size.saturating_sub(sh.offset))
        };
        if sh.kind == 0 && name.is_empty() {
            continue; // the mandatory null section
        }
        b.sections.push(Section {
            name,
            addr: sh.addr,
            vsize: sh.size,
            offset: sh.offset,
            size: in_file,
            readable: sh.flags & SHF_ALLOC != 0,
            writable: sh.flags & SHF_WRITE != 0,
            executable: sh.flags & SHF_EXECINSTR != 0,
        });
    }

    // Unwind info: exact function ranges, present even in stripped binaries.
    if let Some(s) = b
        .sections
        .iter()
        .find(|s| s.name == ".eh_frame" && s.size > 0)
    {
        let ranges = super::eh_frame::function_ranges(&r, s.offset, s.size, s.addr, wide);
        let hints: Vec<FuncHint> = ranges
            .into_iter()
            .filter(|&(a, _)| b.is_code(a))
            .map(|(addr, end)| FuncHint {
                addr,
                end: Some(end),
                source: "eh_frame",
            })
            .collect();
        b.func_hints.extend(hints);
    }

    // Symbol versioning: version index -> library file (e.g. 2 -> "libc.so.6").
    let mut ver_lib: std::collections::HashMap<u16, String> = std::collections::HashMap::new();
    if let Some(vn) = shs.iter().find(|s| s.kind == SHT_GNU_VERNEED) {
        if let Some(strs) = shs.get(vn.link as usize) {
            let mut off = vn.offset;
            for _ in 0..1024 {
                let (Ok(cnt), Ok(file), Ok(aux), Ok(next)) = (
                    r.u16(off.wrapping_add(2)),
                    r.u32(off.wrapping_add(4)),
                    r.u32(off.wrapping_add(8)),
                    r.u32(off.wrapping_add(12)),
                ) else {
                    break;
                };
                let lib = r
                    .cstr(strs.offset.wrapping_add(u64::from(file)), MAX_NAME)
                    .unwrap_or_default();
                let mut a = off.wrapping_add(u64::from(aux));
                for _ in 0..cnt.min(1024) {
                    let (Ok(other), Ok(anext)) =
                        (r.u16(a.wrapping_add(6)), r.u32(a.wrapping_add(12)))
                    else {
                        break;
                    };
                    ver_lib.insert(other, lib.clone());
                    if anext == 0 {
                        break;
                    }
                    a = a.wrapping_add(u64::from(anext));
                }
                if next == 0 {
                    break;
                }
                off = off.wrapping_add(u64::from(next));
            }
        }
    }
    let versym = shs
        .iter()
        .find(|s| s.kind == SHT_GNU_VERSYM)
        .map(|s| s.offset);

    // Symbols. A crafted file can list the same table many times, or give a
    // tiny entry size so entries overlap; either way a small file would expand
    // into billions of symbols. So: only the real entry size, each table once,
    // and one budget for entries scanned and kept across all tables.
    let mut saw_symtab = false;
    let want_ent = if wide { 24 } else { 16 };
    let mut tables_seen: HashSet<(u64, u64)> = HashSet::new();
    let mut names_seen: HashSet<String> = HashSet::new();
    let mut scan_budget = MAX_SYMBOLS * 4;
    let mut capped = false;
    let mut bad_ent = 0usize;
    // .dynsym index -> position in b.imports, for relocation lookup below.
    let mut dyn_import: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    'tables: for sh in shs
        .iter()
        .filter(|s| s.kind == SHT_SYMTAB || s.kind == SHT_DYNSYM)
    {
        saw_symtab |= sh.kind == SHT_SYMTAB;
        let Some(strtab) = shs.get(sh.link as usize) else {
            continue;
        };
        if sh.entsize != 0 && sh.entsize != want_ent {
            bad_ent += 1;
            continue;
        }
        if !tables_seen.insert((sh.offset, sh.size)) {
            continue;
        }
        let ent = want_ent;
        let count = (sh.size / ent).min(MAX_SYMBOLS as u64);
        for i in 1..count {
            if scan_budget == 0 || b.symbols.len() >= MAX_SYMBOLS || b.imports.len() >= MAX_IMPORTS
            {
                capped = true;
                break 'tables;
            }
            scan_budget -= 1;
            let o = sh.offset.wrapping_add(i * ent);
            let (name_off, info, shndx, value, size) = if wide {
                let Ok(n) = r.u32(o) else { break };
                (
                    n,
                    r.u8(o.wrapping_add(4))?,
                    r.u16(o.wrapping_add(6))?,
                    r.u64(o.wrapping_add(8))?,
                    r.u64(o.wrapping_add(16))?,
                )
            } else {
                let Ok(n) = r.u32(o) else { break };
                (
                    n,
                    r.u8(o.wrapping_add(12))?,
                    r.u16(o.wrapping_add(14))?,
                    u64::from(r.u32(o.wrapping_add(4))?),
                    u64::from(r.u32(o.wrapping_add(8))?),
                )
            };
            let name = r
                .cstr(strtab.offset.wrapping_add(u64::from(name_off)), MAX_NAME)
                .unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            let sym_type = info & 0xf;
            if shndx == 0 {
                if sh.kind == SHT_DYNSYM {
                    // Undefined dynamic symbol = something imported.
                    let lib = versym
                        .and_then(|v| r.u16(v.wrapping_add(i * 2)).ok())
                        .and_then(|idx| ver_lib.get(&(idx & 0x7fff)).cloned())
                        .unwrap_or_default();
                    let n = name.split('@').next().unwrap_or_default().to_string();
                    dyn_import.insert(i, b.imports.len());
                    b.imports.push(Import {
                        library: lib,
                        name: n,
                        slot: None,
                    });
                }
            } else if (sym_type == 2 || sym_type == 1) && value != 0 && !names_seen.contains(&name)
            {
                names_seen.insert(name.clone());
                b.symbols.push(Symbol {
                    name,
                    addr: value,
                    size,
                    is_function: sym_type == 2,
                });
            }
        }
    }
    if bad_ent > 0 {
        b.warnings.push(format!(
            "skipped {bad_ent} symbol table(s) whose entry size isn't {want_ent} bytes"
        ));
    }
    if capped {
        b.warnings.push(format!(
            "symbol tables are larger than rekit's limit ({MAX_SYMBOLS} symbols, {MAX_IMPORTS} imports); the rest were skipped"
        ));
    }
    // Relocations against .dynsym tell us which GOT slot each import lands in.
    // PLT stubs and `call [rip+X]` (-fno-plt) jump through those slots.
    if let Some(dynsym_idx) = shs.iter().position(|s| s.kind == SHT_DYNSYM) {
        for sh in shs
            .iter()
            .filter(|s| (s.kind == SHT_RELA || s.kind == SHT_REL) && s.link as usize == dynsym_idx)
        {
            let rela = sh.kind == SHT_RELA;
            let ent = match (wide, rela) {
                (true, true) => 24,
                (true, false) => 16,
                (false, true) => 12,
                (false, false) => 8,
            };
            for k in 0..(sh.size / ent).min(MAX_SYMBOLS as u64) {
                let o = sh.offset.wrapping_add(k * ent);
                let (Ok(r_offset), Ok(info)) = (
                    r.word(o, wide),
                    r.word(o.wrapping_add(if wide { 8 } else { 4 }), wide),
                ) else {
                    break;
                };
                let sym = if wide { info >> 32 } else { info >> 8 };
                if let Some(&idx) = dyn_import.get(&sym) {
                    // Prefer the JUMP_SLOT (PLT) entry if there are several.
                    b.imports[idx].slot.get_or_insert(r_offset);
                }
            }
        }
    }

    if !saw_symtab && !shs.is_empty() {
        b.notes
            .push("stripped: no .symtab, so internal functions have no names".into());
    }
    if b.sections
        .iter()
        .any(|s| s.name == ".gopclntab" || s.name == ".go.buildinfo")
    {
        b.notes
            .push("Go binary: function names are recoverable from .gopclntab".into());
    }
    if b.sections.iter().any(|s| s.name.starts_with(".debug_")) {
        b.notes.push(
            "has DWARF debug info: source file names, types and line numbers are available".into(),
        );
    }
    b.symbols.sort_by_key(|s| s.addr);
    Ok(b)
}

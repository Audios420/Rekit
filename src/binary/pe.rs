//! Windows PE / PE32+ (.exe, .dll) parser.
//!
//! Reference: Microsoft "PE Format" specification. Only the parts needed for
//! inspection are read: COFF header, optional header, section table, import
//! and export directories, and the CLR header (to spot .NET assemblies).

use super::{Arch, Binary, Format, FuncHint, Import, ParseError, Section, Symbol, MAX_IMPORTS};
use crate::reader::{Endian, Reader};

const MAX_SECTIONS: u16 = 96; // the loader's own limit
const MAX_IMPORT_DLLS: usize = 4096;
const MAX_THUNKS_PER_DLL: usize = 65_536;
const MAX_EXPORTS: u32 = 65_536;
const MAX_NAME: usize = 512;

const DIR_EXPORT: usize = 0;
const DIR_IMPORT: usize = 1;
const DIR_RESOURCE: usize = 2;
const RT_VERSION: u32 = 16;
const DIR_EXCEPTION: usize = 3;
const MAX_PDATA: u64 = 1_000_000;
const DIR_CLR: usize = 14;

struct Ctx<'a> {
    r: Reader<'a>,
    sections: Vec<RawSection>,
    size_of_headers: u64,
}

#[derive(Clone)]
struct RawSection {
    va: u64,
    vsize: u64,
    raw_ptr: u64,
    raw_size: u64,
}

impl Ctx<'_> {
    /// Relative virtual address -> file offset.
    fn rva_to_offset(&self, rva: u64) -> Option<u64> {
        if rva < self.size_of_headers {
            return Some(rva);
        }
        self.sections.iter().find_map(|s| {
            let span = s.vsize.max(s.raw_size);
            if rva >= s.va && rva < s.va.saturating_add(span) {
                let delta = rva - s.va;
                (delta < s.raw_size).then(|| s.raw_ptr + delta)
            } else {
                None
            }
        })
    }

    fn cstr_at_rva(&self, rva: u64) -> Option<String> {
        let off = self.rva_to_offset(rva)?;
        self.r.cstr(off, MAX_NAME).ok()
    }
}

pub fn parse(data: &[u8]) -> Result<Binary, ParseError> {
    let r = Reader::new(data, Endian::Little);
    let mut b = Binary::empty(Format::Pe, data.len() as u64);

    if r.u16(0)? != 0x5a4d {
        return Err(ParseError::Unrecognized);
    }
    let pe_off = u64::from(r.u32(0x3c)?);
    if r.u32(pe_off).map_err(|_| {
        ParseError::Malformed("e_lfanew points outside the file (DOS-only program?)".into())
    })? != 0x0000_4550
    {
        return Err(ParseError::Malformed(
            "missing PE signature (possibly a 16-bit DOS/NE program)".into(),
        ));
    }

    // COFF file header
    let coff = pe_off + 4;
    let machine = r.u16(coff)?;
    let n_sections = r.u16(coff + 2)?;
    let opt_size = u64::from(r.u16(coff + 16)?);
    let characteristics = r.u16(coff + 18)?;

    b.arch = match machine {
        0x014c => Arch::X86,
        0x8664 => Arch::X86_64,
        0x01c0 | 0x01c4 => Arch::Arm,
        0xaa64 => Arch::Arm64,
        m => Arch::Other(u32::from(m)),
    };
    b.kind = if characteristics & 0x2000 != 0 {
        "DLL".into()
    } else {
        "executable".into()
    };

    // Optional header
    let opt = coff + 20;
    let magic = r.u16(opt)?;
    let wide = match magic {
        0x10b => false,
        0x20b => true,
        m => {
            return Err(ParseError::Malformed(format!(
                "unknown optional header magic {m:#x}"
            )))
        }
    };
    b.bits = if wide { 64 } else { 32 };

    let entry_rva = u64::from(r.u32(opt + 16)?);
    b.image_base = if wide {
        r.u64(opt + 24)?
    } else {
        u64::from(r.u32(opt + 28)?)
    };
    let size_of_headers = u64::from(r.u32(opt + 60)?);
    let subsystem = r.u16(opt + 68)?;
    let (n_dirs_off, dirs_off) = if wide {
        (opt + 108, opt + 112)
    } else {
        (opt + 92, opt + 96)
    };
    let n_dirs = r.u32(n_dirs_off)?.min(16) as usize;

    if entry_rva != 0 {
        match b.image_base.checked_add(entry_rva) {
            Some(e) => b.entry = Some(e),
            None => b
                .warnings
                .push("entry point overflows the address space; ignored".into()),
        }
    }
    match subsystem {
        2 => b.notes.push("GUI subsystem (windowed app)".into()),
        3 => b.notes.push("console subsystem".into()),
        _ => {}
    }

    let mut dirs = [(0u64, 0u64); 16];
    for (i, d) in dirs.iter_mut().enumerate().take(n_dirs) {
        let o = dirs_off + (i as u64) * 8;
        *d = (u64::from(r.u32(o)?), u64::from(r.u32(o + 4)?));
    }

    // Section table
    if n_sections > MAX_SECTIONS {
        b.warnings.push(format!(
            "{n_sections} sections claimed; reading the first {MAX_SECTIONS}"
        ));
    }
    let sec_table = opt + opt_size;
    let mut raw = Vec::new();
    for i in 0..n_sections.min(MAX_SECTIONS) {
        let o = sec_table + u64::from(i) * 40;
        let name_bytes = match r.bytes(o, 8) {
            Ok(n) => n,
            Err(e) => {
                b.warnings.push(format!("section table truncated: {e}"));
                break;
            }
        };
        let end = name_bytes.iter().position(|&c| c == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&name_bytes[..end]).into_owned();
        let vsize = u64::from(r.u32(o + 8)?);
        let va = u64::from(r.u32(o + 12)?);
        let raw_size = u64::from(r.u32(o + 16)?);
        let raw_ptr = u64::from(r.u32(o + 20)?);
        let ch = r.u32(o + 36)?;
        if raw_ptr.saturating_add(raw_size) > b.file_size {
            b.warnings
                .push(format!("section {name} extends past end of file"));
        }
        b.sections.push(Section {
            name,
            addr: b.image_base.wrapping_add(va),
            vsize,
            offset: raw_ptr,
            size: raw_size.min(b.file_size.saturating_sub(raw_ptr)),
            readable: ch & 0x4000_0000 != 0,
            writable: ch & 0x8000_0000 != 0,
            executable: ch & 0x2000_0000 != 0,
        });
        raw.push(RawSection {
            va,
            vsize,
            raw_ptr,
            raw_size,
        });
    }

    let ctx = Ctx {
        r,
        sections: raw,
        size_of_headers,
    };

    if dirs[DIR_IMPORT].0 != 0 {
        if let Err(e) = parse_imports(&ctx, dirs[DIR_IMPORT].0, wide, &mut b) {
            b.warnings.push(format!("import table: {e}"));
        }
    }
    if dirs[DIR_EXPORT].0 != 0 {
        if let Err(e) = parse_exports(&ctx, dirs[DIR_EXPORT].0, &mut b) {
            b.warnings.push(format!("export table: {e}"));
        }
    }
    if dirs[DIR_EXCEPTION].0 != 0 && b.arch == Arch::X86_64 {
        parse_pdata(&ctx, dirs[DIR_EXCEPTION], &mut b);
    }
    if dirs[DIR_RESOURCE].0 != 0 {
        if let Some(info) = parse_version_resource(&ctx, dirs[DIR_RESOURCE].0) {
            b.version_info = info;
        }
    }
    if dirs[DIR_CLR].0 != 0 {
        b.is_dotnet = true;
        b.notes.push(
            ".NET assembly (CLR header present): decompiles to near-original C#/VB with ILSpy"
                .into(),
        );
    }

    add_hints(&mut b);
    Ok(b)
}

fn parse_imports(ctx: &Ctx, dir_rva: u64, wide: bool, b: &mut Binary) -> Result<(), String> {
    let mut desc = ctx
        .rva_to_offset(dir_rva)
        .ok_or("import directory RVA not mapped")?;
    let thunk_size = if wide { 8 } else { 4 };
    let ordinal_flag = if wide { 1u64 << 63 } else { 1u64 << 31 };

    // Descriptors can all point at the same thunk table, which would turn a
    // small file into hundreds of millions of imports: read each table once,
    // and stop at MAX_IMPORTS in total.
    let mut tables_seen = std::collections::HashSet::new();
    for _ in 0..MAX_IMPORT_DLLS {
        let r = &ctx.r;
        let original_first_thunk = u64::from(r.u32(desc).map_err(|e| e.to_string())?);
        let name_rva = u64::from(r.u32(desc + 12).map_err(|e| e.to_string())?);
        let first_thunk = u64::from(r.u32(desc + 16).map_err(|e| e.to_string())?);
        if original_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            return Ok(()); // null terminator descriptor
        }
        let library = ctx
            .cstr_at_rva(name_rva)
            .unwrap_or_else(|| "<bad name>".into());
        // Prefer the lookup table; some linkers only fill the IAT.
        let table = if original_first_thunk != 0 {
            original_first_thunk
        } else {
            first_thunk
        };
        let first_read = tables_seen.insert(table);
        if let Some(mut t) = ctx.rva_to_offset(table).filter(|_| first_read) {
            for idx in 0..MAX_THUNKS_PER_DLL as u64 {
                if b.imports.len() >= MAX_IMPORTS {
                    return Err(format!(
                        "more than {MAX_IMPORTS} imports; the rest were skipped"
                    ));
                }
                let Ok(v) = r.word(t, wide) else { break };
                if v == 0 {
                    break;
                }
                let name = if v & ordinal_flag != 0 {
                    format!("#{}", v & 0xffff)
                } else {
                    // Hint/Name entry: u16 hint, then the name
                    ctx.cstr_at_rva((v & 0x7fff_ffff) + 2)
                        .unwrap_or_else(|| "<bad name>".into())
                };
                // The IAT slot the loader patches; code does `call [slot]`.
                let slot = (first_thunk != 0).then(|| {
                    b.image_base
                        .wrapping_add(first_thunk)
                        .wrapping_add(idx * thunk_size)
                });
                b.imports.push(Import {
                    library: library.clone(),
                    name,
                    slot,
                });
                t += thunk_size;
            }
        }
        desc += 20;
    }
    Err(format!(
        "more than {MAX_IMPORT_DLLS} import descriptors; stopped"
    ))
}

/// x64 exception table: one RUNTIME_FUNCTION (begin, end, unwind RVAs) per
/// non-leaf function. A free, exact list of function starts and ends.
fn parse_pdata(ctx: &Ctx, (rva, size): (u64, u64), b: &mut Binary) {
    let Some(off) = ctx.rva_to_offset(rva) else {
        b.warnings.push("exception directory RVA not mapped".into());
        return;
    };
    for i in 0..(size / 12).min(MAX_PDATA) {
        let (Ok(begin), Ok(end)) = (ctx.r.u32(off + i * 12), ctx.r.u32(off + i * 12 + 4)) else {
            break;
        };
        if begin == 0 || end <= begin {
            continue;
        }
        b.func_hints.push(FuncHint {
            addr: b.image_base.wrapping_add(u64::from(begin)),
            end: Some(b.image_base.wrapping_add(u64::from(end))),
            source: "pdata",
        });
    }
}

/// Walk the resource tree (type -> name -> language) to the first RT_VERSION
/// entry and read its strings.
fn parse_version_resource(ctx: &Ctx, rsrc_rva: u64) -> Option<Vec<(String, String)>> {
    let base = ctx.rva_to_offset(rsrc_rva)?;
    let r = &ctx.r;
    // Returns the OffsetToData of the first matching entry (or first entry if id is None).
    let find = |dir: u64, id: Option<u32>| -> Option<u32> {
        let named = u64::from(r.u16(dir + 12).ok()?);
        let ids = u64::from(r.u16(dir + 14).ok()?);
        (0..(named + ids).min(4096)).find_map(|i| {
            let e = dir + 16 + i * 8;
            let name = r.u32(e).ok()?;
            let off = r.u32(e + 4).ok()?;
            (id.is_none() || (name & 0x8000_0000 == 0 && Some(name) == id)).then_some(off)
        })
    };
    let sub = |off: u32| (off & 0x8000_0000 != 0).then(|| base + u64::from(off & 0x7fff_ffff));
    let types = find(base, Some(RT_VERSION)).and_then(sub)?;
    let names = find(types, None).and_then(sub)?;
    let leaf = find(names, None).filter(|o| o & 0x8000_0000 == 0)?;
    let entry = base + u64::from(leaf);
    let data_rva = u64::from(r.u32(entry).ok()?);
    let size = u64::from(r.u32(entry + 4).ok()?).min(1 << 20);
    let off = ctx.rva_to_offset(data_rva)?;
    let blob = r.bytes(off, size).ok()?;
    Some(version_strings(blob))
}

/// Parse a VS_VERSIONINFO blob: the fixed file version plus every string in
/// StringFileInfo (ProductName, CompanyName, FileDescription, ...).
pub fn version_strings(blob: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(root) = VsNode::parse(blob, 0) {
        if root.value.len() >= 52 && root.value[..4] == 0xfeef_04bdu32.to_le_bytes() {
            let w = |o: usize| u32::from_le_bytes(root.value[o..o + 4].try_into().unwrap());
            let (ms, ls) = (w(8), w(12));
            out.push((
                "FixedFileVersion".into(),
                format!("{}.{}.{}.{}", ms >> 16, ms & 0xffff, ls >> 16, ls & 0xffff),
            ));
        }
        for sfi in root.children(blob).filter(|n| n.key == "StringFileInfo") {
            for table in sfi.children(blob) {
                for s in table.children(blob) {
                    let text = utf16z(s.value);
                    if !s.key.is_empty() && !text.is_empty() && out.len() < 64 {
                        out.push((s.key.clone(), text));
                    }
                }
            }
        }
    }
    out
}

/// One node of a VS_VERSIONINFO tree.
struct VsNode<'a> {
    key: String,
    value: &'a [u8],
    children_at: usize,
    end: usize,
}

fn align4(x: usize) -> usize {
    (x + 3) & !3
}

fn utf16z(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
        .chars()
        .filter(|c| !c.is_control())
        .take(512)
        .collect()
}

impl<'a> VsNode<'a> {
    fn parse(blob: &'a [u8], at: usize) -> Option<VsNode<'a>> {
        let rd = |o: usize| {
            blob.get(o..o + 2)
                .map(|s| u16::from_le_bytes([s[0], s[1]]) as usize)
        };
        let len = rd(at)?;
        let value_len = rd(at + 2)?;
        let text = rd(at + 4)? == 1;
        let end = at
            .checked_add(len)
            .filter(|&e| e <= blob.len() && len >= 6)?;
        let mut k = at + 6;
        let mut units = Vec::new();
        while k + 1 < end {
            let u = rd(k)?;
            k += 2;
            if u == 0 {
                break;
            }
            units.push(u as u16);
        }
        let key = String::from_utf16_lossy(&units);
        let vstart = align4(k).min(end);
        let vbytes = if text { value_len * 2 } else { value_len };
        let vend = (vstart + vbytes).min(end);
        Some(VsNode {
            key,
            value: &blob[vstart..vend],
            children_at: align4(vend),
            end,
        })
    }

    fn children(&self, blob: &'a [u8]) -> impl Iterator<Item = VsNode<'a>> + 'a {
        let mut at = self.children_at;
        let end = self.end;
        std::iter::from_fn(move || {
            if at + 6 > end {
                return None;
            }
            let n = VsNode::parse(blob, at)?;
            at = align4(n.end).max(at + 6);
            Some(n)
        })
        .take(256)
    }
}

fn parse_exports(ctx: &Ctx, dir_rva: u64, b: &mut Binary) -> Result<(), String> {
    let r = &ctx.r;
    let d = ctx
        .rva_to_offset(dir_rva)
        .ok_or("export directory RVA not mapped")?;
    let e = |x: crate::reader::ReadError| x.to_string();
    let n_funcs = r.u32(d + 20).map_err(e)?;
    let n_names = r.u32(d + 24).map_err(e)?.min(MAX_EXPORTS);
    let funcs = ctx
        .rva_to_offset(u64::from(r.u32(d + 28).map_err(e)?))
        .ok_or("bad AddressOfFunctions")?;
    let names = ctx
        .rva_to_offset(u64::from(r.u32(d + 32).map_err(e)?))
        .ok_or("bad AddressOfNames")?;
    let ords = ctx
        .rva_to_offset(u64::from(r.u32(d + 36).map_err(e)?))
        .ok_or("bad AddressOfNameOrdinals")?;

    for i in 0..u64::from(n_names) {
        let name_rva = u64::from(r.u32(names + i * 4).map_err(e)?);
        let ord = u64::from(r.u16(ords + i * 2).map_err(e)?);
        if ord >= u64::from(n_funcs) {
            continue;
        }
        let func_rva = u64::from(r.u32(funcs + ord * 4).map_err(e)?);
        let name = ctx
            .cstr_at_rva(name_rva)
            .unwrap_or_else(|| format!("ordinal_{ord}"));
        b.symbols.push(Symbol {
            name,
            addr: b.image_base.wrapping_add(func_rva),
            size: 0,
            is_function: true,
        });
    }
    Ok(())
}

/// Cheap, useful observations about how the program was built.
fn add_hints(b: &mut Binary) {
    let has_section = |n: &str| b.sections.iter().any(|s| s.name.eq_ignore_ascii_case(n));
    let imports_lib = |n: &str| b.imports.iter().any(|i| i.library.eq_ignore_ascii_case(n));

    let mut hints = Vec::new();
    if has_section("UPX0") || has_section("UPX1") {
        hints.push("packed with UPX: unpack with `upx -d` before analysis".to_string());
    }
    if imports_lib("UnityPlayer.dll") {
        hints.push("Unity game launcher: the game code lives in <Game>_Data/Managed/Assembly-CSharp.dll (or IL2CPP's GameAssembly.dll)".into());
    }
    if b.imports
        .iter()
        .any(|i| i.library.to_ascii_lowercase().starts_with("python"))
    {
        hints.push(
            "links a Python runtime: possibly PyInstaller/py2exe; the .pyc files can be extracted"
                .into(),
        );
    }
    if imports_lib("d3dx9_43.dll") || imports_lib("d3d9.dll") {
        hints.push("uses Direct3D 9".into());
    }
    if imports_lib("SDL2.dll") || imports_lib("SDL.dll") {
        hints.push("uses SDL".into());
    }
    if imports_lib("MSVBVM60.DLL") {
        hints.push("Visual Basic 6 program".into());
    }
    if let Some(e) = b.entry {
        if let Some(s) = b.section_for_addr(e) {
            if !s.executable {
                hints.push(format!(
                    "entry point is in non-executable section {} (packed or obfuscated?)",
                    s.name
                ));
            }
        }
    }
    b.notes.extend(hints);
}

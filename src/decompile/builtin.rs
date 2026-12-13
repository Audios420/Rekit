//! rekit's built-in decompiler: Ghidra's C++ decompiler engine, compiled into
//! the small `rekit-decomp` program that ships next to `rekit` (see engine/).
//! No Java and no Ghidra install. rekit passes it what it already knows about
//! the file (sections, functions and your names, imports, globals, strings)
//! and gets C back.
//!
//! Compared with full Ghidra, there is no whole-program Java analysis first
//! (Windows API types, library signatures), so the C can carry more
//! `undefined4` / `param_1` placeholders. Ghidra is still used when installed,
//! or with `--with ghidra`.

use super::{prototypes, structs, Decompiled, Global, Response};
use crate::binary::{Arch, Binary, Format};
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub struct Engine {
    pub exe: PathBuf,
    /// Folder holding Ghidra/Processors/x86/data/languages (x86.ldefs, *.sla ...).
    pub specs: PathBuf,
}

fn exe_name(stem: &str) -> String {
    if cfg!(windows) {
        format!("{stem}.exe")
    } else {
        stem.to_string()
    }
}

fn specs_ok(dir: &Path) -> bool {
    dir.join("Ghidra/Processors/x86/data/languages/x86.ldefs")
        .is_file()
}

/// The engine: $REKIT_DECOMP (+ $REKIT_SPECS), next to rekit (installed), or the
/// repo's engine/ build (development).
pub fn find_engine() -> Option<Engine> {
    if let Ok(exe) = std::env::var("REKIT_DECOMP") {
        let exe = PathBuf::from(exe);
        let specs = std::env::var("REKIT_SPECS")
            .map(PathBuf::from)
            .unwrap_or_else(|_| exe.parent().unwrap_or(Path::new(".")).join("specs"));
        return (exe.is_file() && specs_ok(&specs)).then_some(Engine { exe, specs });
    }
    let me = std::env::current_exe().ok()?;
    let dir = me.parent()?;
    let name = exe_name("rekit-decomp");
    let candidates = [
        (dir.join(&name), dir.join("specs")),
        // target/release/rekit -> engine/target/release/rekit-decomp, engine/specs
        (
            dir.join("../../engine/target/release").join(&name),
            dir.join("../../engine/specs"),
        ),
        // target/debug/deps/<test> (cargo test)
        (
            dir.join("../../../engine/target/release").join(&name),
            dir.join("../../../engine/specs"),
        ),
    ];
    candidates
        .into_iter()
        .find(|(e, s)| e.is_file() && specs_ok(s))
        .map(|(exe, specs)| Engine { exe, specs })
}

/// Ghidra's language and compiler id for this file.
pub fn target_for(bin: &Binary) -> Result<String, String> {
    let lang = match bin.arch {
        Arch::X86_64 => "x86:LE:64:default",
        Arch::X86 => "x86:LE:32:default",
        // Ghidra's 16-bit protected mode addresses code as segment << 16 | offset,
        // which is how rekit lays out DOS and NE programs.
        Arch::X86_16 => "x86:LE:16:Protected Mode",
        _ => return Err(
            "the built-in decompiler handles x86 and x86-64 programs; for this one, install Ghidra"
                .into(),
        ),
    };
    let compiler = match bin.format {
        Format::Pe => "windows",
        _ if bin.arch == Arch::X86_16 => "default",
        _ => "gcc",
    };
    Ok(format!("{lang}:{compiler}"))
}

/// 16-bit code: does the function at `addr` return with `retf` (so it's
/// called far, and its arguments start 4 bytes up the stack, not 2)?
fn returns_far(bin: &Binary, data: &[u8], addr: u64) -> bool {
    let Some(dec) = crate::default_decoder() else {
        return false;
    };
    let Some(off) = bin.addr_to_offset(addr) else {
        return false;
    };
    let mut at = off as usize;
    let mut ip = addr;
    for _ in 0..4096 {
        let Some(bytes) = data.get(at..data.len().min(at + 16)) else {
            return false;
        };
        let Some(i) = dec.decode(bytes, ip, 16) else {
            return false;
        };
        if i.flow == crate::decode::Flow::Return {
            // Skip prefixes: retf is CB / CA iw.
            let op = bytes[..i.len]
                .iter()
                .find(|&&b| !matches!(b, 0x26 | 0x2e | 0x36 | 0x3e | 0x66 | 0xf2 | 0xf3));
            return matches!(op, Some(0xca | 0xcb));
        }
        at += i.len;
        ip += i.len as u64;
    }
    false
}

/// A name the engine prints as a C identifier.
pub fn c_name(s: &str) -> String {
    let mut o: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if o.is_empty() || o.starts_with(|c: char| c.is_ascii_digit()) {
        o.insert(0, '_');
    }
    o
}

/// Ghidra-style label for a string: s_HIGH_SCORE__d_00102004.
fn string_label(text: &str, addr: u64) -> String {
    let mut body: String = text
        .chars()
        .take(24)
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    if body.is_empty() {
        body.push('_');
    }
    format!("s_{body}_{addr:08x}")
}

/// Length of a short printable NUL-terminated string at `addr` (1..=64 bytes).
fn c_string_len(data: &[u8], bin: &Binary, addr: u64) -> Option<usize> {
    let off = bin.addr_to_offset(addr)? as usize;
    let bytes = data.get(off..data.len().min(off + 65))?;
    let n = bytes.iter().position(|&b| b == 0)?;
    (n > 0 && bytes[..n].iter().all(|&b| (0x20..0x7f).contains(&b))).then_some(n)
}

pub struct Input<'a> {
    pub bin: &'a Binary,
    pub data: &'a [u8],
    pub file: &'a Path,
    /// Every known function start and its name (rekit's analysis + your renames).
    pub functions: &'a BTreeMap<u64, String>,
    /// Function starts that are import thunks, with the import's name.
    pub thunks: &'a BTreeMap<u64, String>,
    /// Functions to decompile.
    pub todo: &'a [u64],
    /// Data addresses the code refers to (sorted), and whether it takes the
    /// address (lea) rather than reading it: tables and strings.
    pub data_refs: &'a [(u64, bool)],
    /// Structures to define (from [`structs::recover`]).
    pub structs: &'a [structs::Struct],
    /// Prototypes to lock, by function address (overrides the prototype list).
    pub protos: &'a BTreeMap<u64, String>,
}

/// The request file the engine reads (see engine/rekit_decomp.cc).
pub fn request(input: &Input) -> Result<String, String> {
    let bin = input.bin;
    let mut r = String::new();
    let _ = writeln!(r, "file {}", input.file.display());
    let _ = writeln!(r, "target {}", target_for(bin)?);
    let mut any = false;
    for s in &bin.sections {
        let vsize = s.vsize.max(s.size);
        if s.addr == 0 || vsize == 0 || !(s.readable || s.executable || s.writable) {
            continue;
        }
        // ELF .bss: no bytes in the file.
        let filesize = if s.name == ".bss" || s.name == ".tbss" {
            0
        } else {
            s.size.min(vsize)
        };
        let ro = !s.writable;
        let _ = writeln!(
            r,
            "seg {:#x} {:x} {:#x} {:x} {}",
            s.addr, vsize, s.offset, filesize, ro as u8
        );
        any = true;
    }
    if !any {
        return Err("no loadable sections to decompile from".into());
    }
    // 16-bit programs: what the loader patches in, the code segment of each
    // code section, and the data segment C code keeps in DS.
    for &(a, v) in &bin.patches {
        let _ = writeln!(r, "patch {a:#x} {v:x}");
    }
    if bin.arch == Arch::X86_16 {
        for s in bin.sections.iter().filter(|s| s.executable && s.size > 0) {
            let end = s.addr + s.vsize.max(s.size) - 1;
            let _ = writeln!(r, "track {:#x} {end:#x} CS {:x}", s.addr, s.addr >> 16);
            if let Some(ds) = bin.data_seg {
                let _ = writeln!(r, "track {:#x} {end:#x} DS {:x}", s.addr, ds >> 16);
            }
        }
    }
    let mut used: HashSet<String> = HashSet::new();
    let mut unique = |n: String, addr: u64| {
        if used.insert(n.clone()) {
            n
        } else {
            format!("{n}_{addr:x}")
        }
    };
    // Imports get their own names: the engine gives each one a function at a
    // made-up address (and calls `PTR_<name>` the slot), so an import thunk
    // in the program can carry the same plain name.
    let mut import_used: HashSet<String> = HashSet::new();
    for i in &bin.imports {
        if let Some(slot) = i.slot {
            let mut n = c_name(&i.name);
            if !import_used.insert(n.clone()) {
                n = format!("{n}_{slot:x}");
            }
            let _ = writeln!(r, "import {slot:#x} {n}");
        }
    }
    for (&a, n) in input.functions {
        let name = input.thunks.get(&a).unwrap_or(n);
        let n = unique(c_name(name), a);
        let _ = writeln!(r, "func {a:#x} {n}");
    }
    for (a, n) in &bin.stubs {
        // KERNEL.InitTask -> InitTask; USER.#32 -> USER_32
        let short = match n.rsplit_once('.') {
            Some((m, f)) if f.starts_with('#') => format!("{m}_{}", &f[1..]),
            Some((_, f)) => f.to_string(),
            None => n.clone(),
        };
        let n = unique(c_name(&short), *a);
        let _ = writeln!(r, "func {a:#x} {n}");
        // 16-bit Windows and OS/2 APIs are far pascal functions.
        let _ = writeln!(r, "model {a:#x} __stdcall16far");
    }
    if bin.arch == Arch::X86_16 {
        for &a in input.functions.keys() {
            if returns_far(bin, input.data, a) {
                let _ = writeln!(r, "model {a:#x} __stdcall16far");
            }
        }
    }
    // Named data: scalars and (up to 64 KB) arrays and tables.
    let mut named_data: BTreeMap<u64, u64> = BTreeMap::new();
    for s in bin
        .symbols
        .iter()
        .filter(|s| !s.is_function && (1..=0x10000).contains(&s.size) && s.addr != 0)
    {
        if input.functions.contains_key(&s.addr) || named_data.contains_key(&s.addr) {
            continue;
        }
        let n = unique(c_name(&s.name), s.addr);
        let _ = writeln!(r, "data {:#x} {} {n}", s.addr, s.size);
        named_data.insert(s.addr, s.size);
    }
    // Unnamed data the code takes the address of: short strings in read-only
    // data (the string scan below starts at 4 characters), and tables, sized
    // up to the next thing the code refers to.
    let mut short_strings: Vec<(u64, usize)> = Vec::new();
    let refs = input.data_refs;
    for (k, &(a, taken)) in refs.iter().enumerate() {
        if !taken {
            continue;
        }
        let Some(sec) = bin.section_for_addr(a) else {
            continue;
        };
        if sec.executable || named_data.contains_key(&a) {
            continue;
        }
        let covered = named_data
            .range(..=a)
            .next_back()
            .is_some_and(|(&s, &n)| a < s.saturating_add(n));
        if covered {
            continue;
        }
        if !sec.writable {
            if let Some(n) = c_string_len(input.data, bin, a) {
                if n < 4 {
                    short_strings.push((a, n));
                }
                continue;
            }
        }
        let sec_end = sec.addr.saturating_add(sec.vsize.max(sec.size));
        let next = refs.get(k + 1).map_or(u64::MAX, |r| r.0);
        let next_sym = named_data
            .range(a.saturating_add(1)..)
            .next()
            .map_or(u64::MAX, |(&s, _)| s);
        let size = next.min(next_sym).min(sec_end).min(a + 0x1000) - a;
        if size <= 8 {
            continue; // a scalar: the engine types it from how it's used
        }
        let n = unique(format!("DAT_{a:08x}"), a);
        let _ = writeln!(r, "data {a:#x} {size} {n}");
        named_data.insert(a, size);
    }
    for (a, n) in short_strings {
        let text: String = (0..n)
            .filter_map(|i| {
                bin.addr_to_offset(a + i as u64)
                    .and_then(|o| input.data.get(o as usize))
            })
            .map(|&b| b as char)
            .collect();
        let label = unique(string_label(&text, a), a);
        let _ = writeln!(r, "string {a:#x} {} {label}", n + 1);
    }
    // Strings in read-only data, so the C shows "text" instead of an address.
    let found = crate::strings::find(
        input.data,
        0,
        crate::strings::Options {
            min_len: 4,
            utf16: false,
            ..Default::default()
        },
    );
    for f in found
        .iter()
        .filter(|f| f.encoding.as_str() == "ascii")
        .take(50_000)
    {
        let Some(addr) = bin.offset_to_addr(f.offset) else {
            continue;
        };
        let in_ro = bin.sections.iter().any(|s| {
            (!s.writable || bin.bits == 16)
                && !s.executable
                && addr >= s.addr
                && addr < s.addr.saturating_add(s.vsize.max(s.size))
        });
        if !in_ro {
            continue;
        }
        let n = unique(string_label(&f.text, addr), addr);
        let _ = writeln!(r, "string {addr:#x} {} {n}", f.text.len() + 1);
    }
    // Types and prototypes: the target's sizes, the prototype list's types,
    // then recovered structures.
    let windows = bin.format == Format::Pe;
    for t in prototypes::target_typedefs(bin.bits, windows) {
        let _ = writeln!(r, "type {t}");
    }
    for t in prototypes::typedefs() {
        let _ = writeln!(r, "type {t}");
    }
    for s in input.structs {
        let _ = writeln!(r, "struct {}", s.request_line());
    }
    // Import calls through a slot (PE IAT, ELF GOT) and import thunks / PLT stubs.
    for i in &bin.imports {
        if let (Some(slot), Some(d)) = (i.slot, prototypes::lookup(&i.name)) {
            let _ = writeln!(r, "importproto {slot:#x} {d}");
        }
        if let (Some(slot), true) = (i.slot, crate::analysis::is_no_return(&i.name)) {
            let _ = writeln!(r, "noreturnimport {slot:#x}");
        }
    }
    for (&a, n) in input.functions {
        if crate::analysis::is_no_return(input.thunks.get(&a).unwrap_or(n)) {
            let _ = writeln!(r, "noreturn {a:#x}");
        }
        if let Some(p) = input.protos.get(&a) {
            let _ = writeln!(r, "proto {a:#x} {p}");
        } else if let Some(d) = prototypes::lookup(input.thunks.get(&a).unwrap_or(n)) {
            let _ = writeln!(r, "proto {a:#x} {d}");
        }
    }
    for a in input.todo {
        let _ = writeln!(r, "decompile {a:#x}");
    }
    Ok(r)
}

/// Run the engine on `input.todo`.
pub fn decompile(engine: &Engine, input: &Input, timeout: Duration) -> Result<Response, String> {
    let req = request(input)?;
    let work = crate::proc::private_temp_dir("rekit-decomp").map_err(|e| e.to_string())?;
    let req_path = work.join("request.txt");
    std::fs::write(&req_path, &req).map_err(|e| e.to_string())?;

    let mut child = Command::new(&engine.exe)
        .arg(&engine.specs)
        .arg(&req_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not start {}: {e}", engine.exe.display()))?;
    let mut so = child.stdout.take().unwrap();
    let mut se = child.stderr.take().unwrap();
    let report = super::progress();
    let total = input.todo.len();
    let t_out = std::thread::spawn(move || {
        if !report {
            let mut s = String::new();
            let _ = so.read_to_string(&mut s);
            return s;
        }
        // Count functions as the engine finishes them, for the window's live log.
        let mut s = String::new();
        let mut done = 0usize;
        let mut last = Instant::now();
        let mut r = std::io::BufReader::new(so);
        let mut line = Vec::new();
        while std::io::BufRead::read_until(&mut r, b'\n', &mut line).unwrap_or(0) > 0 {
            if line.starts_with(b"@@END") || line.starts_with(b"@@ERROR ") {
                done += 1;
                if done == total || last.elapsed() >= Duration::from_millis(250) {
                    eprintln!("decompiled {done} of {total} functions");
                    last = Instant::now();
                }
            }
            s.push_str(&String::from_utf8_lossy(&line));
            line.clear();
        }
        s
    });
    let t_err = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = se.read_to_string(&mut s);
        s
    });
    let start = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait().map_err(|e| e.to_string())? {
            break st;
        }
        if start.elapsed() > timeout {
            crate::proc::kill_tree(&mut child);
            let _ = std::fs::remove_dir_all(&work);
            return Err(format!(
                "the built-in decompiler timed out after {}s (raise it with --timeout)",
                timeout.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let out = t_out.join().unwrap_or_default();
    let err = t_err.join().unwrap_or_default();
    let _ = std::fs::remove_dir_all(&work);
    // REKIT_DECOMP_LOG=<file>: keep the request and the engine's warnings, for debugging.
    if let Some(log) = std::env::var_os("REKIT_DECOMP_LOG") {
        let _ = std::fs::write(log, format!("{req}\n---- engine stderr ----\n{err}"));
    }
    if !status.success() {
        let msg = err.trim();
        return Err(if msg.is_empty() {
            format!("the built-in decompiler stopped ({status})")
        } else {
            format!("the built-in decompiler: {msg}")
        });
    }
    let mut functions = parse_output(&out, input.functions, input.thunks);
    // Anything requested but not answered (a crash mid-way) is reported, not dropped.
    let answered: HashSet<u64> = functions.iter().map(|f| f.addr).collect();
    for &a in input.todo {
        if !answered.contains(&a) {
            functions.push(Decompiled {
                addr: a,
                name: input.functions.get(&a).cloned(),
                code: None,
                error: Some("no result from the built-in decompiler".into()),
            });
        }
    }
    Ok(Response {
        delta: 0,
        functions,
        globals: parse_globals(&out),
        structs: input.structs.to_vec(),
    })
}

/// `@@GLOBAL <addr> <size> <name>|<type>|<suffix>` lines.
pub fn parse_globals(out: &str) -> Vec<Global> {
    out.lines()
        .filter_map(|l| {
            let rest = l.strip_prefix("@@GLOBAL ")?;
            let mut it = rest.splitn(3, ' ');
            let addr = parse_addr(it.next()?)?;
            let size = it.next()?.parse().ok()?;
            let mut parts = it.next()?.splitn(3, '|');
            Some(Global {
                addr,
                size,
                name: parts.next()?.to_string(),
                ty: parts.next()?.to_string(),
                suffix: parts.next().unwrap_or("").to_string(),
            })
        })
        .collect()
}

fn parse_addr(s: &str) -> Option<u64> {
    u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok()
}

pub fn parse_output(
    out: &str,
    names: &BTreeMap<u64, String>,
    thunks: &BTreeMap<u64, String>,
) -> Vec<Decompiled> {
    let mut v = Vec::new();
    let mut cur: Option<(u64, String)> = None;
    let name_of = |a: u64| thunks.get(&a).or_else(|| names.get(&a)).cloned();
    for line in out.lines() {
        if let Some(rest) = line.strip_prefix("@@BEGIN ") {
            cur = parse_addr(rest).map(|a| (a, String::new()));
        } else if line == "@@END" {
            if let Some((a, code)) = cur.take() {
                v.push(Decompiled {
                    addr: a,
                    name: name_of(a),
                    code: Some(code.trim().to_string() + "\n"),
                    error: None,
                });
            }
        } else if cur.is_none() && line.starts_with("@@GLOBAL ") {
            continue;
        } else if let Some(rest) = line.strip_prefix("@@ERROR ") {
            let (a, msg) = rest.split_once(' ').unwrap_or((rest, "failed"));
            if let Some(a) = parse_addr(a) {
                v.push(Decompiled {
                    addr: a,
                    name: name_of(a),
                    code: None,
                    error: Some(msg.to_string()),
                });
            }
        } else if let Some((_, code)) = cur.as_mut() {
            code.push_str(line);
            code.push('\n');
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_output() {
        assert_eq!(c_name("KERNEL32!ExitProcess"), "KERNEL32_ExitProcess");
        assert_eq!(c_name("1up"), "_1up");
        assert_eq!(
            string_label("HIGH SCORE: %d", 0x2004),
            "s_HIGH_SCORE___d_00002004"
        );
        let names: BTreeMap<u64, String> = [(0x1149, "add_points".to_string())].into();
        let out = "@@BEGIN 0x1149\n\nvoid add_points(int param_1)\n{\n  return;\n}\n\n@@END\n@@ERROR 0x2000 no bytes at 0x2000\n";
        let v = parse_output(out, &names, &BTreeMap::new());
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].name.as_deref(), Some("add_points"));
        assert!(v[0].code.as_deref().unwrap().starts_with("void add_points"));
        assert_eq!(v[1].error.as_deref(), Some("no bytes at 0x2000"));
    }
}

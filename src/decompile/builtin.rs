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

use super::{Decompiled, Response};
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
        _ => return Err(
            "the built-in decompiler handles x86 and x86-64 programs; for this one, install Ghidra"
                .into(),
        ),
    };
    let compiler = match bin.format {
        Format::Pe => "windows",
        _ => "gcc",
    };
    Ok(format!("{lang}:{compiler}"))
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
    let mut used: HashSet<String> = HashSet::new();
    let mut unique = |n: String, addr: u64| {
        if used.insert(n.clone()) {
            n
        } else {
            format!("{n}_{addr:x}")
        }
    };
    for i in &bin.imports {
        if let Some(slot) = i.slot {
            let n = unique(c_name(&i.name), slot);
            let _ = writeln!(r, "import {slot:#x} {n}");
        }
    }
    for (&a, n) in input.functions {
        let name = input.thunks.get(&a).unwrap_or(n);
        let n = unique(c_name(name), a);
        let _ = writeln!(r, "func {a:#x} {n}");
    }
    for s in bin
        .symbols
        .iter()
        .filter(|s| !s.is_function && (1..=8).contains(&s.size))
    {
        if input.functions.contains_key(&s.addr) {
            continue;
        }
        let n = unique(c_name(&s.name), s.addr);
        let _ = writeln!(r, "data {:#x} {} {n}", s.addr, s.size);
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
            !s.writable && !s.executable && addr >= s.addr && addr < s.addr + s.vsize.max(s.size)
        });
        if !in_ro {
            continue;
        }
        let n = unique(string_label(&f.text, addr), addr);
        let _ = writeln!(r, "string {addr:#x} {} {n}", f.text.len() + 1);
    }
    for a in input.todo {
        let _ = writeln!(r, "decompile {a:#x}");
    }
    Ok(r)
}

/// Run the engine on `input.todo`.
pub fn decompile(engine: &Engine, input: &Input, timeout: Duration) -> Result<Response, String> {
    let req = request(input)?;
    let work = std::env::temp_dir().join(format!("rekit-decomp-{}", std::process::id()));
    std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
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
            let _ = child.kill();
            let _ = child.wait();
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
    })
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

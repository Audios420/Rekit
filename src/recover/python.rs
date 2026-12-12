//! Python: PyInstaller bundles, py2exe-style zips and single .pyc files.
//!
//! 1. Pull every module's bytecode out of the bundle and turn it back into a
//!    proper .pyc (PyInstaller stores bare code objects without the header).
//! 2. Decide which modules are yours: everything that isn't the standard
//!    library, a well-known package, or PyInstaller's own bootstrap code.
//! 3. Run a .pyc decompiler on yours: uncompyle6 / decompyle3 (best up to
//!    Python 3.8) or pycdc (Decompyle++, any version, less complete on 3.9+).

use super::stdlib::{STDLIB, THIRD_PARTY};
use super::{
    pyc_version, pyinstaller_version, rfind, safe_rel, Item, Outcome, Status, Writer, MAX_ONE,
};
use crate::inflate::zlib_decompress;
use crate::marshal::{self, Value};
use crate::zip::Zip;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Module {
    /// Dotted module name (`game.player`), or a script name (`main`).
    pub name: String,
    pub is_pkg: bool,
    /// An entry-point script (runs at start-up) rather than an imported module.
    pub script: bool,
    /// A complete .pyc: header + marshalled code.
    pub pyc: Vec<u8>,
}

impl Module {
    /// Whether this looks like code the program's author wrote.
    pub fn yours(&self) -> bool {
        let top = self.name.split('.').next().unwrap_or("");
        if self.script {
            return !(top.starts_with("pyi_rth")
                || top.starts_with("_pyi_rth")
                || top.starts_with("pyiboot"));
        }
        !(STDLIB.contains(&top)
            || THIRD_PARTY.contains(&top)
            || top.starts_with("pyimod")
            || top.starts_with("pyi_"))
    }

    fn rel(&self, ext: &str) -> Option<PathBuf> {
        let mut p = self.name.replace('.', "/");
        if self.script {
            p = self.name.clone();
            if let Some(s) = p.strip_suffix(".py") {
                p = s.to_string();
            }
        }
        if self.is_pkg {
            p.push_str("/__init__");
        }
        p.push_str(ext);
        safe_rel(&p)
    }
}

/// What came out of a bundle.
#[derive(Debug, Default)]
pub struct Bundle {
    pub modules: Vec<Module>,
    /// Data files (images, sounds, levels) by their name in the bundle.
    pub files: Vec<(String, Vec<u8>)>,
    pub version: Option<(u32, u32)>,
    pub notes: Vec<String>,
}

/// The magic number CPython writes for a version, for scripts that have none.
pub fn magic_for(v: (u32, u32)) -> Option<[u8; 4]> {
    let n: u16 = match v {
        (2, 7) => 62211,
        (3, 2) => 3180,
        (3, 3) => 3230,
        (3, 4) => 3310,
        (3, 5) => 3351,
        (3, 6) => 3379,
        (3, 7) => 3394,
        (3, 8) => 3413,
        (3, 9) => 3425,
        (3, 10) => 3439,
        (3, 11) => 3495,
        (3, 12) => 3531,
        (3, 13) => 3571,
        (3, 14) => 3627,
        _ => return None,
    };
    let b = n.to_le_bytes();
    Some([b[0], b[1], b'\r', b'\n'])
}

/// A .pyc header for `magic`: 8 bytes before 3.3, 12 for 3.3-3.6, 16 after.
pub fn pyc_header(magic: [u8; 4]) -> Vec<u8> {
    let (a, b) = pyc_version(u16::from_le_bytes([magic[0], magic[1]])).unwrap_or((3, 8));
    let len = if (a, b) < (3, 3) {
        8
    } else if (a, b) < (3, 7) {
        12
    } else {
        16
    };
    let mut h = magic.to_vec();
    h.resize(len, 0);
    h
}

fn be32(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o.checked_add(4)?)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// Read a PyInstaller CArchive from a whole executable.
pub fn read_pyinstaller(data: &[u8]) -> Result<Bundle, String> {
    let at =
        rfind(data, b"MEI\x0c\x0b\x0a\x0b\x0e").ok_or("no PyInstaller archive in this file")?;
    let bad = || "malformed PyInstaller archive".to_string();
    let pkg_len = be32(data, at + 8).ok_or_else(bad)? as usize;
    let toc_off = be32(data, at + 12).ok_or_else(bad)? as usize;
    let toc_len = be32(data, at + 16).ok_or_else(bad)? as usize;
    let pyver = be32(data, at + 20).ok_or_else(bad)?;
    // PyInstaller 2.1+ cookies carry the Python library name (64 bytes); 2.0's don't.
    let libname = data.get(at + 24..at + 88).unwrap_or(&[]);
    let cookie_len = if libname
        .windows(6)
        .any(|w| w.eq_ignore_ascii_case(b"python"))
    {
        88
    } else {
        24
    };
    let start = (at + cookie_len).checked_sub(pkg_len).ok_or_else(bad)?;
    let toc = data
        .get(start + toc_off..start + toc_off + toc_len)
        .ok_or_else(bad)?;

    let mut b = Bundle::default();
    let ver = if (20..=399).contains(&pyver) {
        let s = pyinstaller_version(pyver);
        let mut it = s.split('.').map(|x| x.parse::<u32>().unwrap_or(0));
        Some((it.next().unwrap_or(0), it.next().unwrap_or(0)))
    } else {
        None
    };
    b.version = ver;
    let mut pyz_magic: Option<[u8; 4]> = None;
    let mut raw_code: Vec<(String, bool, bool, Vec<u8>)> = Vec::new(); // name, pkg, script, code
    let mut binaries = 0usize;
    let mut has_key = false;
    let mut p = 0usize;
    let mut guard = 0;
    while p + 18 <= toc.len() && guard < 1_000_000 {
        guard += 1;
        let esize = be32(toc, p).ok_or_else(bad)? as usize;
        if esize < 18 || p + esize > toc.len() {
            return Err(bad());
        }
        let pos = be32(toc, p + 4).ok_or_else(bad)? as usize;
        let clen = be32(toc, p + 8).ok_or_else(bad)? as usize;
        let ulen = be32(toc, p + 12).ok_or_else(bad)? as usize;
        let cflag = toc[p + 16];
        let tc = toc[p + 17];
        let name_raw = &toc[p + 18..p + esize];
        let name =
            String::from_utf8_lossy(name_raw.split(|&c| c == 0).next().unwrap_or(&[])).into_owned();
        p += esize;
        let get = || -> Result<Vec<u8>, String> {
            let raw = data
                .get(start + pos..start + pos + clen)
                .ok_or_else(|| format!("{name}: data outside the file"))?;
            if cflag == 1 {
                zlib_decompress(raw, ulen.min(MAX_ONE)).map_err(|e| format!("{name}: {e}"))
            } else {
                Ok(raw.to_vec())
            }
        };
        match tc {
            b's' | b'm' | b'M' => match get() {
                Ok(code) => raw_code.push((name, tc == b'M', tc == b's', code)),
                Err(e) => b.notes.push(e),
            },
            b'z' | b'Z' => match get().and_then(|pyz| read_pyz(&pyz)) {
                Ok((magic, mods, notes)) => {
                    pyz_magic = Some(magic);
                    has_key |= mods.iter().any(|m| m.name == "pyimod00_crypto_key");
                    b.modules.extend(mods);
                    b.notes.extend(notes);
                }
                Err(e) => b.notes.push(format!("{name}: {e}")),
            },
            b'x' => match get() {
                Ok(d) => b.files.push((name, d)),
                Err(e) => b.notes.push(e),
            },
            b'b' => binaries += 1,
            _ => {}
        }
    }
    let magic = pyz_magic.or_else(|| ver.and_then(magic_for));
    if let Some(m) = magic {
        if b.version.is_none() {
            b.version = pyc_version(u16::from_le_bytes([m[0], m[1]]));
        }
    }
    for (name, is_pkg, script, code) in raw_code {
        let pyc = if code.len() >= 4
            && pyc_version(u16::from_le_bytes([code[0], code[1]])).is_some()
            && code[2..4] == *b"\r\n"
        {
            code
        } else if let Some(m) = magic {
            let mut v = pyc_header(m);
            v.extend_from_slice(&code);
            v
        } else {
            b.notes.push(format!(
                "{name}: unknown Python version, can't rebuild its .pyc"
            ));
            continue;
        };
        b.modules.insert(
            0,
            Module {
                name,
                is_pkg,
                script,
                pyc,
            },
        );
    }
    if has_key {
        b.notes.push(
            "the bundle was built with PyInstaller's --key option: library modules are encrypted \
             (your entry script is not)."
                .into(),
        );
    }
    if binaries > 0 {
        b.notes.push(format!(
            "{binaries} DLLs / shared libraries in the bundle were left out (Python itself and extension modules)."
        ));
    }
    Ok(b)
}

/// Read a PYZ archive (PyInstaller's zlib'd module store).
/// What [`read_pyz`] returns: the .pyc magic, the modules, and notes.
pub type Pyz = ([u8; 4], Vec<Module>, Vec<String>);

pub fn read_pyz(pyz: &[u8]) -> Result<Pyz, String> {
    if !pyz.starts_with(b"PYZ\0") || pyz.len() < 12 {
        return Err("not a PYZ archive".into());
    }
    let magic = [pyz[4], pyz[5], pyz[6], pyz[7]];
    let toc_off = be32(pyz, 8).ok_or("PYZ header cut short")? as usize;
    let toc = marshal::load(pyz.get(toc_off..).ok_or("PYZ table outside the archive")?)?;
    let pairs: Vec<(String, Vec<Value>)> = match &toc {
        Value::List(items) => items
            .iter()
            .filter_map(|e| {
                let t = e.as_list()?;
                Some((
                    t.first()?.as_str()?.to_string(),
                    t.get(1)?.as_list()?.to_vec(),
                ))
            })
            .collect(),
        Value::Dict(items) => items
            .iter()
            .filter_map(|(k, v)| Some((k.as_str()?.to_string(), v.as_list()?.to_vec())))
            .collect(),
        _ => return Err("PYZ table has an unexpected shape".into()),
    };
    let header = pyc_header(magic);
    let mut mods = Vec::new();
    let mut notes = Vec::new();
    let mut failed = 0;
    for (name, v) in pairs {
        let (Some(tc), Some(pos), Some(len)) = (
            v.first().and_then(Value::as_int),
            v.get(1).and_then(Value::as_int),
            v.get(2).and_then(Value::as_int),
        ) else {
            continue;
        };
        if len <= 0 || pos < 0 {
            continue; // namespace package: no code
        }
        let (pos, len) = (pos as usize, len as usize);
        let Some(raw) = pyz.get(pos..pos.saturating_add(len)) else {
            failed += 1;
            continue;
        };
        match zlib_decompress(raw, MAX_ONE) {
            Ok(code) => {
                let mut pyc = header.clone();
                pyc.extend_from_slice(&code);
                mods.push(Module {
                    name,
                    is_pkg: tc == 1,
                    script: false,
                    pyc,
                });
            }
            Err(_) => failed += 1,
        }
    }
    if failed > 0 {
        notes.push(format!(
            "{failed} module(s) in the PYZ couldn't be read (encrypted with --key, or damaged)."
        ));
    }
    Ok((magic, mods, notes))
}

/// Read a zip of .pyc files (py2exe's library.zip, or a zip glued onto an .exe).
pub fn read_zip(zip: &Zip) -> Bundle {
    let mut b = Bundle::default();
    for e in &zip.entries {
        if e.is_dir() {
            continue;
        }
        let lower = e.name.to_lowercase();
        let body = match zip.read(e, MAX_ONE) {
            Ok(d) => d,
            Err(err) => {
                b.notes.push(err);
                continue;
            }
        };
        if lower.ends_with(".pyc") || lower.ends_with(".pyo") {
            let stem = &e.name[..e.name.len() - 4];
            let (name, is_pkg) = match stem.strip_suffix("/__init__") {
                Some(p) => (p.replace(['/', '\\'], "."), true),
                None => (stem.replace(['/', '\\'], "."), false),
            };
            if b.version.is_none() && body.len() >= 4 {
                b.version = pyc_version(u16::from_le_bytes([body[0], body[1]]));
            }
            b.modules.push(Module {
                name,
                is_pkg,
                script: false,
                pyc: body,
            });
        } else {
            b.files.push((e.name.clone(), body));
        }
    }
    b.notes.push(
        "py2exe keeps the main script in the .exe's PYTHONSCRIPT resource, which rekit doesn't \
         extract yet; the modules it imports are all here."
            .into(),
    );
    b
}

// ------------------------------------------------------------------ decompiling

#[derive(Debug, Default, Clone)]
pub struct Tools {
    pub pycdc: Option<PathBuf>,
    pub pycdas: Option<PathBuf>,
    pub uncompyle6: Option<PathBuf>,
    pub decompyle3: Option<PathBuf>,
}

impl Tools {
    pub fn find(explicit_pycdc: Option<&str>) -> Tools {
        let pycdc = super::find_tool(explicit_pycdc, "REKIT_PYCDC", &["pycdc"], &[]);
        let pycdas = pycdc
            .as_ref()
            .and_then(|p| p.parent())
            .map(|d| {
                d.join(if cfg!(windows) {
                    "pycdas.exe"
                } else {
                    "pycdas"
                })
            })
            .filter(|p| p.is_file())
            .or_else(|| super::find_tool(None, "REKIT_PYCDAS", &["pycdas"], &[]));
        Tools {
            pycdc,
            pycdas,
            uncompyle6: super::find_tool(None, "REKIT_UNCOMPYLE6", &["uncompyle6"], &[]),
            decompyle3: super::find_tool(None, "REKIT_DECOMPYLE3", &["decompyle3"], &[]),
        }
    }

    fn any(&self) -> bool {
        self.pycdc.is_some() || self.uncompyle6.is_some() || self.decompyle3.is_some()
    }

    /// Decompilers to try for a version, best first.
    fn order(&self, v: Option<(u32, u32)>) -> Vec<(&'static str, &PathBuf)> {
        let mut out = Vec::new();
        let v = v.unwrap_or((3, 99));
        if v <= (3, 8) {
            if let Some(p) = &self.uncompyle6 {
                out.push(("uncompyle6", p));
            }
        }
        if ((3, 7)..=(3, 8)).contains(&v) {
            if let Some(p) = &self.decompyle3 {
                out.push(("decompyle3", p));
            }
        }
        if let Some(p) = &self.pycdc {
            out.push(("pycdc", p));
        }
        out
    }
}

/// Whether a decompiler's output admits it skipped something.
fn looks_partial(tool: &str, src: &str, err: &str) -> bool {
    match tool {
        "pycdc" => {
            src.contains("WARNING: Decompyle incomplete")
                || err.contains("Unsupported opcode")
                || err.contains("Unsupported Node")
                || err.contains("Something TERRIBLE")
        }
        _ => {
            src.contains("This code section failed")
                || src.contains("Parse error")
                || err.contains("Parse error")
        }
    }
}

fn first_line(s: &str) -> String {
    s.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .chars()
        .take(200)
        .collect()
}

pub struct Opts {
    /// Decompile library modules too, not just yours.
    pub all: bool,
    pub timeout: Duration,
}

/// Write the bundle out and decompile your modules.
pub fn recover(b: &Bundle, w: &mut Writer, tools: &Tools, opts: &Opts) -> Outcome {
    let mut o = Outcome::default();
    o.notes.extend(b.notes.iter().cloned());
    if let Some((x, y)) = b.version {
        o.notes.push(format!("Python {x}.{y} bytecode."));
    }
    let verifier = if tools.any() {
        b.version.and_then(Verifier::find)
    } else {
        None
    };
    match (&verifier, b.version) {
        (Some(v), _) => o.notes.push(format!(
            "Each decompiled module was recompiled with {} and its bytecode compared with the original.",
            v.label
        )),
        (None, Some((x, y))) if tools.any() => o.notes.push(format!(
            "Install Python {x}.{y} to have rekit check each decompiled module by recompiling it \
             (results then say \"verified\" when the bytecode matches the original exactly)."
        )),
        _ => {}
    }
    let mut used_tools: Vec<&str> = Vec::new();
    let mut libs = 0usize;
    for m in &b.modules {
        let yours = m.yours();
        let Some(pyc_rel) = m.rel(".pyc") else {
            o.notes
                .push(format!("skipped module with unsafe name {:?}", m.name));
            continue;
        };
        let pyc_path = match w.write(
            &Path::new(if yours { "pyc" } else { "pyc/lib" }).join(&pyc_rel),
            &m.pyc,
        ) {
            Ok(rel) => w.root.join(rel),
            Err(e) => {
                o.notes.push(format!("stopped writing: {e}"));
                break;
            }
        };
        if !yours && !opts.all {
            libs += 1;
            continue;
        }
        let src_rel = Path::new("src").join(m.rel(".py").unwrap_or_default());
        let label = if m.script {
            format!("{} (entry script)", m.name)
        } else {
            m.name.clone()
        };
        if !tools.any() {
            o.items.push(Item {
                name: label,
                file: pyc_path
                    .strip_prefix(&w.root)
                    .unwrap_or(&pyc_path)
                    .to_string_lossy()
                    .replace('\\', "/"),
                status: Status::Extracted,
                note: "no Python decompiler installed".into(),
            });
            continue;
        }
        let mut best: Option<(Status, &str, Vec<u8>, String)> = None;
        for (tool, exe) in tools.order(b.version) {
            let (status, text, note) = match decompile_one(tool, exe, &pyc_path, opts.timeout) {
                Ok(r) => r,
                Err(e) => {
                    best.get_or_insert((Status::Failed, tool, Vec::new(), e));
                    continue;
                }
            };
            // Recompile and compare when a matching Python is installed.
            let (status, note) = match (&verifier, status) {
                (Some(v), Status::Ok | Status::Partial) => {
                    match v.check(&pyc_path, &text, opts.timeout) {
                        Some(Ok(())) => (Status::Verified, String::new()),
                        Some(Err(why)) => (
                            Status::Partial,
                            match (note.is_empty(), why.strip_prefix("syntax error")) {
                                (true, Some(rest)) => {
                                    format!("the result doesn't compile (syntax error{rest})")
                                }
                                (true, None) => {
                                    format!("recompiled bytecode differs from the original ({why})")
                                }
                                (false, _) => note,
                            },
                        ),
                        None => (status, note),
                    }
                }
                _ => (status, note),
            };
            let better = match &best {
                None => true,
                Some((s, ..)) => rank(status) > rank(*s),
            };
            if better {
                best = Some((status, tool, text, note));
            }
            if status == Status::Verified || (status == Status::Ok && verifier.is_none()) {
                break;
            }
        }
        let (status, tool, src, note) = best.unwrap();
        if status == Status::Failed {
            // Keep at least a disassembly to read.
            let mut file = String::new();
            if let Some(das) = &tools.pycdas {
                if let Ok(r) = super::run(Command::new(das).arg(&pyc_path), opts.timeout, 64 << 20)
                {
                    if !r.stdout.is_empty() {
                        file = w
                            .write(&src_rel.with_extension("dis.txt"), &r.stdout)
                            .unwrap_or_default();
                    }
                }
            }
            o.items.push(Item {
                name: label,
                file,
                status,
                note: if note.is_empty() {
                    format!("{tool} produced no code")
                } else {
                    format!("{tool}: {note}")
                },
            });
            continue;
        }
        if !used_tools.contains(&tool) {
            used_tools.push(tool);
        }
        let file = w.write(&src_rel, &src).unwrap_or_default();
        o.items.push(Item {
            name: label,
            file,
            status,
            note: if note.is_empty() {
                String::new()
            } else {
                format!("{tool}: {note}")
            },
        });
    }
    for (name, body) in &b.files {
        // PyInstaller's copy of the standard library, not the program's data.
        if name == "base_library.zip" {
            continue;
        }
        if let Some(rel) = safe_rel(name) {
            if w.write(&Path::new("files").join(rel), body).is_ok() {
                o.extra_files += 1;
            }
        }
    }
    if libs > 0 {
        o.notes.push(format!(
            "{libs} library modules (Python's standard library and packages like pygame) were saved as .pyc in pyc/lib/ but not decompiled; add --all to decompile them too."
        ));
    }
    if !used_tools.is_empty() {
        o.tool = Some(used_tools.join(", "));
    }
    if !tools.any() {
        o.next_steps.push(
            "Install a Python decompiler and run recover again. pycdc (Decompyle++) handles every \
             Python version: build it from https://github.com/zrax/pycdc and put pycdc.exe next to \
             rekit.exe (or pass --pycdc PATH). For Python 2.7 to 3.8, `pip install uncompyle6` \
             (and `pip install decompyle3` for 3.7/3.8) gives cleaner results."
                .into(),
        );
    }
    let partial = o.count(Status::Partial) + o.count(Status::Failed);
    if partial > 0 {
        let newer = b.version.is_some_and(|v| v >= (3, 9));
        o.next_steps.push(if newer {
            "Some modules came back incomplete. Decompilers for Python 3.9 and newer are still \
             catching up; the .pyc files are in pyc/ so you can try again with a newer pycdc later, \
             and the .dis.txt files show the exact bytecode of anything that failed."
                .into()
        } else {
            "Some modules came back incomplete: try the other decompiler (pycdc vs uncompyle6) on \
             the .pyc files in pyc/, and read the .dis.txt bytecode for anything that failed."
                .into()
        });
    }
    if o.extra_files > 0 {
        o.notes.push(format!(
            "{} data files (images, sounds, levels...) are in files/.",
            o.extra_files
        ));
    }
    o
}

/// Run one decompiler on one .pyc: (status, source, note).
fn decompile_one(
    tool: &str,
    exe: &Path,
    pyc: &Path,
    timeout: Duration,
) -> Result<(Status, Vec<u8>, String), String> {
    let mut cmd = Command::new(exe);
    let mut outdir = None;
    if tool == "decompyle3" || tool == "uncompyle6" {
        // Written to a folder: some releases print their parser trace on stdout.
        let d = std::env::temp_dir().join(format!(
            "rekit-pyc-{}-{}",
            std::process::id(),
            pyc.file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).map_err(|e| e.to_string())?;
        cmd.arg("-o").arg(&d);
        outdir = Some(d);
    }
    cmd.arg(pyc);
    let ran = super::run(&mut cmd, timeout, 64 << 20);
    let mut ran = ran?;
    if let Some(d) = &outdir {
        let file = std::fs::read_dir(d)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|e| e == "py" || e == "py_failed"));
        ran.stdout = file.and_then(|f| std::fs::read(f).ok()).unwrap_or_default();
        let _ = std::fs::remove_dir_all(d);
    }
    let text = String::from_utf8_lossy(&ran.stdout).into_owned();
    let has_code = text
        .lines()
        .any(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'));
    let status = if !has_code {
        Status::Failed
    } else if !ran.ok || looks_partial(tool, &text, &ran.stderr) {
        Status::Partial
    } else {
        Status::Ok
    };
    let note = if status == Status::Ok {
        String::new()
    } else {
        first_line(&ran.stderr)
    };
    Ok((status, ran.stdout, note))
}

/// The Python helper that compares a .pyc with recompiled source. Runs under the
/// same Python version that made the .pyc (2.7 or 3.x), with -I -S.
const VERIFY_PY: &str = r#"
import sys, marshal, types
def load(p):
    d = open(p, 'rb').read()
    v = sys.version_info[:2]
    n = 16 if v >= (3, 7) else (12 if v >= (3, 3) else 8)
    return marshal.loads(d[n:])
def key(c):
    out = []
    for k in ('co_argcount', 'co_kwonlyargcount', 'co_posonlyargcount', 'co_flags', 'co_names', 'co_varnames', 'co_freevars', 'co_cellvars'):
        out.append(getattr(c, k, None))
    out.append(getattr(c, 'co_code', None))
    consts = []
    for x in c.co_consts:
        consts.append(key(x) if isinstance(x, types.CodeType) else (type(x).__name__, repr(x)))
    out.append(tuple(consts))
    return (c.co_name, tuple(out))
def first_diff(a, b, path):
    name = path + a[0]
    if a[0] != b[0] or a[1][:-1] != b[1][:-1]:
        return name
    for x, y in zip(a[1][-1], b[1][-1]):
        if x != y:
            if isinstance(x[1], tuple) and isinstance(y[1], tuple):
                return first_diff(x, y, name + '.')
            return name
    return name
orig = load(sys.argv[1])
src = open(sys.argv[2], 'rb').read()
try:
    new = compile(src, orig.co_filename, 'exec', dont_inherit=True)
except SyntaxError as e:
    sys.stdout.write('syntax error on line %s\n' % e.lineno)
    sys.exit(0)
a, b = key(orig), key(new)
if a == b:
    sys.stdout.write('same\n')
else:
    sys.stdout.write('differs in %s\n' % first_diff(a, b, ''))
"#;

pub struct Verifier {
    cmd: Vec<std::ffi::OsString>,
    pub label: String,
}

impl Verifier {
    /// A Python interpreter of exactly version `v`, if one is installed.
    pub fn find(v: (u32, u32)) -> Option<Verifier> {
        let (a, b) = v;
        let mut cands: Vec<Vec<std::ffi::OsString>> = Vec::new();
        if let Ok(p) = std::env::var(format!("REKIT_PYTHON{a}{b}")) {
            cands.push(vec![p.into()]);
        }
        if let Some(p) = crate::decompile::which(&format!("python{a}.{b}")) {
            cands.push(vec![p.into_os_string()]);
        }
        if cfg!(windows) {
            if let Some(p) = crate::decompile::which("py") {
                cands.push(vec![p.into_os_string(), format!("-{a}.{b}").into()]);
            }
        }
        for n in [format!("python{a}"), "python".to_string()] {
            if let Some(p) = crate::decompile::which(&n) {
                cands.push(vec![p.into_os_string()]);
            }
        }
        for c in cands {
            let mut cmd = Command::new(&c[0]);
            cmd.args(&c[1..]).args([
                "-c",
                "import sys; sys.stdout.write('%d.%d' % sys.version_info[:2])",
            ]);
            if let Ok(r) = super::run(&mut cmd, Duration::from_secs(20), 1000) {
                if r.ok && String::from_utf8_lossy(&r.stdout).trim() == format!("{a}.{b}") {
                    return Some(Verifier {
                        cmd: c,
                        label: format!("Python {a}.{b}"),
                    });
                }
            }
        }
        None
    }

    /// Some(Ok) when `src` compiles to the same bytecode as `pyc`; Some(Err(why))
    /// when it doesn't; None when the check couldn't run.
    pub fn check(&self, pyc: &Path, src: &[u8], timeout: Duration) -> Option<Result<(), String>> {
        let tmp = std::env::temp_dir().join(format!("rekit-verify-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).ok()?;
        let (script, srcf) = (tmp.join("verify.py"), tmp.join("source.py"));
        std::fs::write(&script, VERIFY_PY).ok()?;
        std::fs::write(&srcf, src).ok()?;
        let mut cmd = Command::new(&self.cmd[0]);
        cmd.args(&self.cmd[1..])
            .arg("-I")
            .arg("-S")
            .arg(&script)
            .arg(pyc)
            .arg(&srcf)
            .current_dir(&tmp);
        let r = super::run(&mut cmd, timeout, 10_000).ok()?;
        let out = String::from_utf8_lossy(&r.stdout).trim().to_string();
        let _ = std::fs::remove_dir_all(&tmp);
        if !r.ok || out.is_empty() {
            return None;
        }
        if out == "same" {
            Some(Ok(()))
        } else {
            Some(Err(out))
        }
    }
}

fn rank(s: Status) -> u8 {
    match s {
        Status::Original | Status::Verified => 4,
        Status::Ok => 3,
        Status::Partial => 2,
        Status::Extracted => 1,
        Status::Failed => 0,
    }
}

/// One .pyc file as a bundle.
pub fn single(path: &Path, data: &[u8]) -> Bundle {
    let name = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "module".into());
    // name.cpython-38.pyc -> name
    let name = name.split('.').next().unwrap_or("module").to_string();
    Bundle {
        version: pyc_version(u16::from_le_bytes([data[0], data[1]])),
        modules: vec![Module {
            name,
            is_pkg: false,
            script: true,
            pyc: data.to_vec(),
        }],
        ..Default::default()
    }
}

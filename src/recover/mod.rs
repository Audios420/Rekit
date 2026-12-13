//! `rekit recover`: drop in a program, get back the closest thing to its source.
//!
//! [`detect`] works out what a file is (a .NET assembly, a Unity game, a
//! PyInstaller bundle, a Java jar, an .exe with a zip of scripts glued on, or
//! plain native code), and the matching recoverer writes a source folder with
//! a `RECOVERY.md` that says how close to the original the result is.
//!
//! .NET, Unity and native code go through `rekit export` (in main.rs); this
//! module handles Python, Java and embedded script archives itself.

pub mod android;
pub mod axml;
pub mod java;
pub mod python;
pub mod stdlib;

use crate::binary::{self, Binary};
use crate::json::Json;
use crate::zip::Zip;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How close a recovery gets to the code that was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fidelity {
    /// The source files themselves were inside the program.
    Original,
    /// Decompiled from bytecode that keeps names and structure (.NET, Java, Python).
    NearOriginal,
    /// Decompiled from machine code: same behavior, new names, no comments.
    Reconstruction,
    /// Nothing usable came out.
    None,
}

impl Fidelity {
    pub fn key(self) -> &'static str {
        match self {
            Fidelity::Original => "original",
            Fidelity::NearOriginal => "near-original",
            Fidelity::Reconstruction => "reconstruction",
            Fidelity::None => "none",
        }
    }
    pub fn explain(self) -> &'static str {
        match self {
            Fidelity::Original => {
                "These are the original source files: the program carried them inside it."
            }
            Fidelity::NearOriginal => {
                "Decompiled from bytecode, which keeps the names of classes, functions and \
                 variables, so this reads very close to what was written. Comments and \
                 formatting are gone, and a few constructs may come out differently."
            }
            Fidelity::Reconstruction => {
                "Decompiled from machine code. It does what the program does, but it is a \
                 reconstruction, not the original: names, comments, types and struct layouts \
                 were lost when it was compiled, so functions are called FUN_xxxx and variables \
                 param_1, local_10. Rename things as you work them out and export again."
            }
            Fidelity::None => "No source could be recovered from this file.",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    /// A .NET assembly (C#, VB.NET, F#, XNA/MonoGame).
    DotNet,
    /// A Unity (Mono) game: the code is in these managed DLLs.
    Unity {
        assemblies: Vec<PathBuf>,
    },
    /// A Unity game built with IL2CPP: the C# was compiled to native code.
    Il2Cpp {
        game_assembly: PathBuf,
    },
    /// A PyInstaller bundle (.exe or Linux binary).
    PyInstaller,
    /// One compiled Python file.
    Pyc,
    /// A zip of .pyc files (py2exe's library.zip), standalone or glued onto an .exe.
    PythonZip {
        embedded: bool,
    },
    /// A .jar (or zip of .class files).
    Jar,
    /// One Java .class file.
    Class,
    /// An .exe with a jar glued on (Launch4j, JSmooth...).
    JavaExe,
    /// A zip of scripts (LÖVE .love, a game's data.zip), standalone or glued onto an .exe.
    ScriptZip {
        language: String,
        embedded: bool,
    },
    /// An Android app (.apk, .aab, .xapk/.apks, .dex).
    Android(Box<android::Scan>),
    /// An installer or archive (Inno Setup, NSIS, .7z, .cab, .msi, self-extractors):
    /// the program is inside it.
    Installer(Box<crate::installer::Found>),
    /// Machine code (C, C++, VB6 native, Delphi, Go...).
    Native,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct Detected {
    pub kind: Kind,
    /// One line for people: "PyInstaller bundle (Python 3.8)".
    pub what: String,
    /// The language the recovered source will be in.
    pub language: &'static str,
    pub fidelity: Fidelity,
    /// Things worth knowing about this file (packers, engines...).
    pub notes: Vec<String>,
}

impl Detected {
    /// What the fidelity means for this file.
    pub fn explain(&self) -> &'static str {
        if matches!(self.kind, Kind::Installer(_)) && self.language == "files inside" {
            return "An installer: the program is packed inside it. Recover unpacks it and then recovers \
                    the main program, so how close the source gets depends on what that program was made with.";
        }
        if let Kind::Android(s) = &self.kind {
            if self.fidelity == Fidelity::Reconstruction {
                if let Some(e) = s.explain() {
                    return e;
                }
            }
        }
        self.fidelity.explain()
    }
}

const MEI_MAGIC: &[u8] = b"MEI\x0c\x0b\x0a\x0b\x0e";

/// Last match of `needle` in `hay`.
pub fn rfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    (0..=hay.len() - needle.len())
        .rev()
        .find(|&i| hay[i] == needle[0] && &hay[i..i + needle.len()] == needle)
}

pub fn is_class_file(data: &[u8]) -> bool {
    // Mach-O fat binaries share CAFEBABE; there the next word is a small arch count.
    data.len() >= 10
        && data.starts_with(&[0xca, 0xfe, 0xba, 0xbe])
        && u16::from_be_bytes([data[6], data[7]]) >= 45
}

/// What kind of code a zip holds.
fn zip_contents(z: &Zip) -> Option<(Kind, String)> {
    let names: Vec<String> = z.entries.iter().map(|e| e.name.to_lowercase()).collect();
    let count = |ext: &str| names.iter().filter(|n| n.ends_with(ext)).count();
    if count(".class") > 0 {
        return Some((Kind::Jar, "Java".into()));
    }
    if count(".pyc") + count(".pyo") > 0 {
        return Some((Kind::PythonZip { embedded: false }, "Python".into()));
    }
    let scripts = [
        (".lua", "Lua"),
        (".py", "Python"),
        (".js", "JavaScript"),
        (".rb", "Ruby"),
        (".gd", "GDScript"),
        (".hx", "Haxe"),
        (".bas", "BASIC"),
    ];
    let best = scripts
        .iter()
        .map(|(ext, lang)| (count(ext), *lang))
        .max_by_key(|(n, _)| *n)?;
    if best.0 > 0 {
        let lang = if best.1 == "Lua" && names.iter().any(|n| n == "main.lua" || n == "conf.lua") {
            "Lua (LÖVE)".to_string()
        } else {
            best.1.to_string()
        };
        return Some((
            Kind::ScriptZip {
                language: lang,
                embedded: false,
            },
            best.1.into(),
        ));
    }
    None
}

/// Does this zip hold code rekit recovers from directly (a jar, Python, scripts)?
pub fn zip_has_code(z: &Zip) -> bool {
    zip_contents(z).is_some()
}

/// What to tell people about a zip that isn't a jar or scripts: usually a
/// zipped-up program (phones and downloads zip everything).
fn zip_without_code(data: &[u8]) -> String {
    let Ok(z) = Zip::open(data) else {
        return "zip archive rekit can't read".into();
    };
    // By name, or for files with no extension (Linux and macOS programs) by
    // looking inside the first few, within a small budget.
    let mut budget: u64 = 256 << 20;
    let progs: Vec<&str> = z
        .entries
        .iter()
        .filter(|e| {
            let n = e.name.to_lowercase();
            let base = n.rsplit(['/', '\\']).next().unwrap_or(&n);
            if [".exe", ".dll", ".so", ".dylib", ".elf"]
                .iter()
                .any(|x| n.ends_with(x))
            {
                return true;
            }
            if e.is_dir() || base.contains('.') || e.size < 64 || e.size > budget {
                return false;
            }
            budget -= e.size;
            z.read(e, e.size as usize)
                .is_ok_and(|b| binary::parse(&b).is_ok())
        })
        .map(|e| e.name.rsplit(['/', '\\']).next().unwrap_or(&e.name))
        .collect();
    if progs.is_empty() {
        return "zip archive with no code rekit recognizes".into();
    }
    let shown = progs.iter().take(5).copied().collect::<Vec<_>>().join(", ");
    let more = progs.len().saturating_sub(5);
    format!(
        "zip archive with {} program{} inside ({shown}{}). Recover works on one program: \
         unzip it and open the one you want, or drop the zip into Automatic, which unpacks it",
        progs.len(),
        if progs.len() == 1 { "" } else { "s" },
        if more > 0 {
            format!(" and {more} more")
        } else {
            String::new()
        }
    )
}

/// Python version from a .pyc magic number, as (major, minor).
pub fn pyc_version(magic: u16) -> Option<(u32, u32)> {
    const TABLE: &[(u16, u16, u32, u32)] = &[
        (62000, 62129, 2, 5),
        (62130, 62199, 2, 6),
        (62200, 62219, 2, 7),
        (3000, 3149, 3, 1),
        (3150, 3189, 3, 2),
        (3190, 3249, 3, 3),
        (3250, 3319, 3, 4),
        (3320, 3359, 3, 5),
        (3360, 3389, 3, 6),
        (3390, 3399, 3, 7),
        (3400, 3419, 3, 8),
        (3420, 3429, 3, 9),
        (3430, 3449, 3, 10),
        (3450, 3499, 3, 11),
        (3500, 3549, 3, 12),
        (3550, 3599, 3, 13),
        (3600, 3649, 3, 14),
        (3650, 3699, 3, 15),
    ];
    TABLE
        .iter()
        .find(|(lo, hi, _, _)| (*lo..=*hi).contains(&magic))
        .map(|&(_, _, a, b)| (a, b))
}

/// PyInstaller's version field: 27 is 2.7, 38 is 3.8, 313 is 3.13.
pub fn pyinstaller_version(v: u32) -> String {
    if v >= 100 {
        format!("{}.{}", v / 100, v % 100)
    } else {
        format!("{}.{}", v / 10, v % 10)
    }
}

pub fn is_pyc(data: &[u8]) -> bool {
    data.len() >= 8
        && data[2..4] == *b"\r\n"
        && pyc_version(u16::from_le_bytes([data[0], data[1]])).is_some()
}

fn unity_assemblies(path: &Path) -> (Vec<PathBuf>, Option<PathBuf>) {
    let dir = path.parent().unwrap_or(Path::new("."));
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let data_dir = dir.join(format!("{stem}_Data"));
    let mut found = Vec::new();
    for name in [
        "Assembly-CSharp.dll",
        "Assembly-CSharp-firstpass.dll",
        "Assembly-UnityScript.dll",
        "Assembly-UnityScript-firstpass.dll",
        "Assembly-Boo.dll",
    ] {
        let p = data_dir.join("Managed").join(name);
        if p.is_file() {
            found.push(p);
        }
    }
    let il2cpp = [dir.join("GameAssembly.dll"), dir.join("GameAssembly.so")]
        .into_iter()
        .find(|p| p.is_file())
        .filter(|_| found.is_empty());
    (found, il2cpp)
}

/// Work out what `data` (read from `path`) is and how its source can come back.
pub fn detect(path: &Path, data: &[u8]) -> Detected {
    let d = |kind, what: String, language, fidelity| Detected {
        kind,
        what,
        language,
        fidelity,
        notes: Vec::new(),
    };
    if let Some(scan) = android::scan(data) {
        let (language, fidelity) = scan.primary();
        return Detected {
            what: scan.describe(),
            notes: scan.notes(),
            language,
            fidelity,
            kind: Kind::Android(Box::new(scan)),
        };
    }
    if is_class_file(data) {
        return d(
            Kind::Class,
            "Java class file".into(),
            "Java",
            Fidelity::NearOriginal,
        );
    }
    if is_pyc(data) {
        let (a, b) = pyc_version(u16::from_le_bytes([data[0], data[1]])).unwrap();
        return d(
            Kind::Pyc,
            format!("compiled Python file (Python {a}.{b})"),
            "Python",
            Fidelity::NearOriginal,
        );
    }
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        return match Zip::open(data).ok().as_ref().and_then(zip_contents) {
            Some((Kind::Jar, _)) => d(
                Kind::Jar,
                "Java archive (.jar)".into(),
                "Java",
                Fidelity::NearOriginal,
            ),
            Some((Kind::PythonZip { .. }, _)) => d(
                Kind::PythonZip { embedded: false },
                "zip of compiled Python files".into(),
                "Python",
                Fidelity::NearOriginal,
            ),
            Some((Kind::ScriptZip { language, .. }, _)) => d(
                Kind::ScriptZip {
                    language: language.clone(),
                    embedded: false,
                },
                format!("zip of {language} scripts"),
                "scripts",
                Fidelity::Original,
            ),
            _ => d(Kind::Unknown, zip_without_code(data), "", Fidelity::None),
        };
    }
    if !data.starts_with(b"MZ") && !data.starts_with(b"ZM") {
        if let Some(found) = crate::installer::identify(data) {
            return installer_detected(found);
        }
    }
    let bin: Binary = match binary::parse(data) {
        Ok(b) => b,
        Err(_) => return d(
            Kind::Unknown,
            "not a program rekit recognizes (expected .exe, .dll, .com, ELF, .apk, .jar, .class, .pyc, .zip, \
             an installer or an archive)"
                .into(),
            "",
            Fidelity::None,
        ),
    };
    let mut det = detect_program(path, data, &bin);
    let has_section = |n: &str| bin.sections.iter().any(|s| s.name.eq_ignore_ascii_case(n));
    if has_section("UPX0") || has_section("UPX1") {
        det.notes.push(
            "packed with UPX: rekit unpacks a copy with `upx -d` first when upx is installed"
                .into(),
        );
    }
    if bin.imports.iter().any(|i| {
        i.library.eq_ignore_ascii_case("MSVBVM60.DLL")
            || i.library.eq_ignore_ascii_case("MSVBVM50.DLL")
    }) && det.kind == Kind::Native
    {
        det.what = "Visual Basic 5/6 program".into();
        det.notes.push(
            "Visual Basic 6: forms, controls and event names are stored in the file but rekit doesn't read them yet; \
             if it was compiled to P-code (the VB default was native code), the C below covers only the runtime \
             calls. A VB-specific tool such as VB Decompiler recovers forms and P-code."
                .into(),
        );
    }
    det
}

fn detect_program(path: &Path, data: &[u8], bin: &Binary) -> Detected {
    let fmt = format!("{} {}-bit", bin.format, bin.bits);
    if let Some(at) = rfind(data, MEI_MAGIC) {
        let ver = data
            .get(at + 20..at + 24)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
            .filter(|&v| (20..=399).contains(&v))
            .map(|v| format!(" (Python {})", pyinstaller_version(v)))
            .unwrap_or_default();
        return Detected {
            kind: Kind::PyInstaller,
            what: format!("PyInstaller bundle{ver}, {fmt}"),
            language: "Python",
            fidelity: Fidelity::NearOriginal,
            notes: Vec::new(),
        };
    }
    if bin.is_dotnet {
        return Detected {
            kind: Kind::DotNet,
            what: format!(".NET assembly ({fmt})"),
            language: "C#",
            fidelity: Fidelity::NearOriginal,
            notes: Vec::new(),
        };
    }
    let (assemblies, il2cpp) = unity_assemblies(path);
    if !assemblies.is_empty() {
        return Detected {
            kind: Kind::Unity { assemblies },
            what: "Unity game (Mono): the code is in the _Data/Managed DLLs".into(),
            language: "C#",
            fidelity: Fidelity::NearOriginal,
            notes: Vec::new(),
        };
    }
    if let Some(game_assembly) = il2cpp {
        return Detected {
            kind: Kind::Il2Cpp { game_assembly },
            what: "Unity game built with IL2CPP".into(),
            language: "C",
            fidelity: Fidelity::Reconstruction,
            notes: vec![
                "IL2CPP turned the C# into C++ and then machine code, so no C# comes back. \
                 Il2CppDumper (with global-metadata.dat) recovers class, method and field names, \
                 which you can then apply with `rekit rename`."
                    .into(),
            ],
        };
    }
    if matches!(bin.format, binary::Format::Pe | binary::Format::Mz) {
        if let Some(found) = crate::installer::identify(data) {
            return installer_detected(found);
        }
    }
    if let Ok(z) = Zip::open(data) {
        if z.start > 0 {
            match zip_contents(&z) {
                Some((Kind::Jar, _)) => {
                    return Detected {
                        kind: Kind::JavaExe,
                        what: format!("Java program wrapped in an .exe ({fmt}, jar inside)"),
                        language: "Java",
                        fidelity: Fidelity::NearOriginal,
                        notes: Vec::new(),
                    }
                }
                Some((Kind::PythonZip { .. }, _)) => {
                    return Detected {
                        kind: Kind::PythonZip { embedded: true },
                        what: format!("Python program (py2exe-style, {fmt})"),
                        language: "Python",
                        fidelity: Fidelity::NearOriginal,
                        notes: Vec::new(),
                    }
                }
                Some((Kind::ScriptZip { language, .. }, _)) => {
                    return Detected {
                        what: format!("{language} game packed into an .exe ({fmt})"),
                        kind: Kind::ScriptZip {
                            language,
                            embedded: true,
                        },
                        language: "scripts",
                        fidelity: Fidelity::Original,
                        notes: Vec::new(),
                    }
                }
                _ => {}
            }
        }
    }
    let mut notes = Vec::new();
    let what = match bin.format {
        binary::Format::Mz => {
            notes.extend(bin.notes.iter().skip(2).cloned());
            notes.push(old_installer_hint(path));
            notes.retain(|n| !n.is_empty());
            "MS-DOS program (16-bit real mode)".to_string()
        }
        binary::Format::Ne | binary::Format::Le => {
            notes.push(old_installer_hint(path));
            notes.retain(|n| !n.is_empty());
            let first = bin.notes.first().cloned().unwrap_or_else(|| fmt.clone());
            if bin.format == binary::Format::Le {
                notes.extend(bin.notes.iter().skip(1).cloned());
                notes.push(
                    "LE/LX fixups aren't applied yet, so addresses of globals can read as 0 in the C".into(),
                );
            }
            first
        }
        _ => format!("native program ({fmt}, {})", bin.arch),
    };
    if bin.arch == binary::Arch::X86_16 {
        notes.push(
            "16-bit code: functions decompile to C with segment:offset addresses (1000:0234 is 0x10000234); \
             far pointers and segment registers show up as extra values in the C."
                .into(),
        );
    }
    Detected {
        kind: Kind::Native,
        what,
        language: "C",
        fidelity: Fidelity::Reconstruction,
        notes,
    }
}

/// INSTALL.EXE / SETUP.EXE from an old disk is the installer, not the game.
fn old_installer_hint(path: &Path) -> String {
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if ["install", "setup", "instal", "installer"].contains(&stem.as_str()) {
        "This looks like the installer from an old floppy or CD: it copies (and often unpacks) the \
         program's files, which sit next to it on the disk. To get at the program itself, zip the whole \
         disk (or the installed folder) and drop the zip into Automatic, or open the program's own .exe."
            .into()
    } else {
        String::new()
    }
}

fn installer_detected(found: crate::installer::Found) -> Detected {
    let mut notes = Vec::new();
    if let Some(n) = &found.note {
        notes.push(n.clone());
    }
    notes.push(
        "Recover unpacks it, then recovers the main program inside; Automatic runs on every program inside."
            .into(),
    );
    Detected {
        what: format!("{} with the program packed inside", found.what),
        language: "files inside",
        fidelity: Fidelity::Reconstruction,
        notes,
        kind: Kind::Installer(Box::new(found)),
    }
}

// ------------------------------------------------------------------ results

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// The original source file, as it was packed into the program.
    Original,
    /// Decompiled, and recompiling the result gives the original bytecode back.
    Verified,
    Ok,
    Partial,
    Failed,
    /// Extracted but not decompiled (a library, or no decompiler installed).
    Extracted,
}

impl Status {
    pub fn key(self) -> &'static str {
        match self {
            Status::Original => "original",
            Status::Verified => "verified",
            Status::Ok => "ok",
            Status::Partial => "partial",
            Status::Failed => "failed",
            Status::Extracted => "extracted",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Item {
    pub name: String,
    /// Path of the result, relative to the output folder.
    pub file: String,
    pub status: Status,
    pub note: String,
}

#[derive(Debug, Default)]
pub struct Outcome {
    pub items: Vec<Item>,
    /// Other files written (data, libraries), as a count.
    pub extra_files: usize,
    pub notes: Vec<String>,
    pub next_steps: Vec<String>,
    /// The tool that did the decompiling, if one ran.
    pub tool: Option<String>,
}

impl Outcome {
    pub fn count(&self, s: Status) -> usize {
        self.items.iter().filter(|i| i.status == s).count()
    }
    /// "3 Python modules: 2 verified, 1 partly decompiled".
    pub fn summary(&self, noun: &str) -> String {
        let parts: Vec<String> = [
            (Status::Original, "original"),
            (Status::Verified, "verified"),
            (Status::Ok, "decompiled (not checked)"),
            (Status::Partial, "partly decompiled"),
            (Status::Failed, "failed"),
            (Status::Extracted, "extracted only"),
        ]
        .iter()
        .filter_map(|(st, label)| match self.count(*st) {
            0 => None,
            n => Some(format!("{n} {label}")),
        })
        .collect();
        format!(
            "{} {noun}: {}",
            self.items.len(),
            if parts.is_empty() {
                "none".to_string()
            } else {
                parts.join(", ")
            }
        )
    }

    pub fn to_json(&self) -> Json {
        Json::obj()
            .field("original", self.count(Status::Original))
            .field("verified", self.count(Status::Verified))
            .field("ok", self.count(Status::Ok))
            .field("partial", self.count(Status::Partial))
            .field("failed", self.count(Status::Failed))
            .field("extracted", self.count(Status::Extracted))
            .field("other_files", self.extra_files)
            .field("tool", self.tool.clone())
            .field(
                "items",
                Json::Arr(
                    self.items
                        .iter()
                        .map(|i| {
                            Json::obj()
                                .field("name", i.name.clone())
                                .field("file", i.file.clone())
                                .field("status", i.status.key())
                                .field("note", i.note.clone())
                                .build()
                        })
                        .collect(),
                ),
            )
            .build()
    }
}

/// RECOVERY.md: what the file was, how close the result is, and what's where.
pub fn report(
    file: &str,
    det: &Detected,
    out: Option<&Outcome>,
    layout: &str,
    extra: &[String],
) -> String {
    let mut md = format!(
        "# Recovered source: {}\n\n- **What it is:** {}\n- **Source language:** {}\n- **How close to the original:** {}\n\n{}\n",
        Path::new(file)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| file.to_string()),
        det.what,
        if det.language.is_empty() { "unknown" } else { det.language },
        det.fidelity.key(),
        det.explain()
    );
    let notes: Vec<&String> = det
        .notes
        .iter()
        .chain(out.map(|o| o.notes.iter()).into_iter().flatten())
        .collect();
    if !notes.is_empty() {
        md.push_str("\n## Notes\n\n");
        for n in notes {
            md.push_str(&format!("- {n}\n"));
        }
    }
    md.push_str("\n## What's in this folder\n\n");
    md.push_str(layout);
    md.push('\n');
    for e in extra {
        md.push_str(e);
        md.push('\n');
    }
    if let Some(o) = out {
        if !o.items.is_empty()
            && o.items
                .iter()
                .all(|i| matches!(i.status, Status::Original | Status::Failed))
        {
            md.push_str(&format!(
                "\n## Results\n\n{} source files extracted as they were{}.\n\n| file | result | note |\n|---|---|---|\n",
                o.count(Status::Original),
                match o.count(Status::Failed) {
                    0 => String::new(),
                    n => format!(", {n} couldn't be read"),
                }
            ));
            for i in o.items.iter().take(5000) {
                md.push_str(&format!(
                    "| {} | {} | {} |\n",
                    i.file.replace('|', "\\|"),
                    i.status.key(),
                    i.note.replace('|', "\\|")
                ));
            }
        } else if !o.items.is_empty() {
            md.push_str(&format!(
                "\n## Results\n\n{} verified, {} decompiled cleanly, {} partly, {} failed, {} extracted only{}.\n\n\
                 - **verified**: recompiling the recovered source gives exactly the original bytecode.\n\
                 - **ok**: the decompiler reported no problems, but nothing checked the result; read it with care.\n\
                 - **partial**: the decompiler skipped or garbled something (see the note), or the recompiled bytecode differs.\n\
                 - **failed**: no source came out; a bytecode listing (.dis.txt) is there instead when possible.\n\n\
                 | item | result | file | note |\n|---|---|---|---|\n",
                o.count(Status::Verified),
                o.count(Status::Ok),
                o.count(Status::Partial),
                o.count(Status::Failed),
                o.count(Status::Extracted),
                o.tool
                    .as_ref()
                    .map(|t| format!(" (decompiler: {t})"))
                    .unwrap_or_default()
            ));
            for i in o.items.iter().take(5000) {
                md.push_str(&format!(
                    "| {} | {} | {} | {} |\n",
                    i.name.replace('|', "\\|"),
                    i.status.key(),
                    i.file.replace('|', "\\|"),
                    i.note.replace('|', "\\|").replace('\n', " ")
                ));
            }
        }
        if !o.next_steps.is_empty() {
            md.push_str("\n## Next steps\n\n");
            for s in &o.next_steps {
                md.push_str(&format!("- {s}\n"));
            }
        }
    }
    md.push_str("\nOnly analyze software you wrote, own, or are authorized to examine.\n");
    md
}

// ------------------------------------------------------------------ safe output

/// Turn an archive member name into a safe relative path, or None if it can't
/// be one (absolute, `..`, drive letters, control characters).
pub fn safe_rel(name: &str) -> Option<PathBuf> {
    let mut p = PathBuf::new();
    let mut depth = 0;
    for part in name.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".."
            || part.contains(':')
            || part
                .chars()
                .any(|c| c.is_control() || "<>\"|?*".contains(c))
            || part.len() > 200
        {
            return None;
        }
        let trimmed = part.trim_end_matches(['.', ' ']);
        if trimmed.is_empty() {
            return None;
        }
        let stem = trimmed.split('.').next().unwrap_or("").to_ascii_uppercase();
        let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (stem.len() == 4
                && (stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem.as_bytes()[3].is_ascii_digit());
        if reserved {
            p.push(format!("_{trimmed}"));
        } else {
            p.push(trimmed);
        }
        depth += 1;
        if depth > 40 {
            return None;
        }
    }
    if depth == 0 {
        None
    } else {
        Some(p)
    }
}

/// Writes files under one folder, with caps on count and total size.
pub struct Writer {
    pub root: PathBuf,
    pub bytes: u64,
    pub files: usize,
}

pub const MAX_TOTAL: u64 = 8 << 30;
pub const MAX_FILES: usize = 200_000;
pub const MAX_ONE: usize = 1 << 30;

impl Writer {
    pub fn new(root: &Path) -> Writer {
        Writer {
            root: std::path::absolute(root).unwrap_or_else(|_| root.to_path_buf()),
            bytes: 0,
            files: 0,
        }
    }
    /// Write `body` at `rel` (already made safe). Returns the relative path written.
    pub fn write(&mut self, rel: &Path, body: &[u8]) -> Result<String, String> {
        if self.files >= MAX_FILES {
            return Err(format!("more than {MAX_FILES} files"));
        }
        if self.bytes + body.len() as u64 > MAX_TOTAL {
            return Err(format!("more than {} GiB of output", MAX_TOTAL >> 30));
        }
        let mut path = self.root.join(rel);
        // Never overwrite: two members can map to one name (case, sanitizing).
        if path.exists() {
            let stem = path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let ext = path
                .extension()
                .map(|s| format!(".{}", s.to_string_lossy()))
                .unwrap_or_default();
            let mut n = 2;
            while path.exists() {
                path.set_file_name(format!("{stem}~{n}{ext}"));
                n += 1;
            }
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        fs::write(&path, body).map_err(|e| format!("{}: {e}", path.display()))?;
        self.files += 1;
        self.bytes += body.len() as u64;
        Ok(path
            .strip_prefix(&self.root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/"))
    }
}

// ------------------------------------------------------------------ tools

/// Look for a helper tool: an explicit path, an environment variable, PATH,
/// the folder rekit itself is in (and its tools/ subfolder), then common places.
pub fn find_tool(
    explicit: Option<&str>,
    env: &str,
    names: &[&str],
    jar_prefixes: &[&str],
) -> Option<PathBuf> {
    if let Some(e) = explicit {
        let p = PathBuf::from(e);
        return p.is_file().then_some(p);
    }
    if let Some(v) = std::env::var_os(env) {
        let p = PathBuf::from(v);
        if p.is_file() {
            return Some(p);
        }
    }
    for n in names {
        if let Some(p) = crate::decompile::which(n) {
            return Some(p);
        }
    }
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(me) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
    {
        dirs.push(me.join("tools"));
        dirs.push(me);
    }
    if let Some(h) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let h = PathBuf::from(h);
        dirs.push(h.join("tools"));
        dirs.push(h.join("Documents").join("rekit").join("tools"));
        dirs.push(h.join("Downloads"));
        dirs.push(h);
    }
    let exts: &[&str] = if cfg!(windows) { &[".exe", ""] } else { &[""] };
    for d in &dirs {
        for n in names {
            for e in exts {
                let p = d.join(format!("{n}{e}"));
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        if !jar_prefixes.is_empty() {
            let mut jars: Vec<PathBuf> = fs::read_dir(d)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    let n = p
                        .file_name()
                        .map(|s| s.to_string_lossy().to_lowercase())
                        .unwrap_or_default();
                    n.ends_with(".jar")
                        && jar_prefixes.iter().any(|j| n.starts_with(j))
                        && !n.contains("slim")
                })
                .collect();
            jars.sort();
            if let Some(j) = jars.pop() {
                return Some(j);
            }
        }
    }
    None
}

/// A private temp folder (random name, 0700 on Unix) removed when dropped,
/// whichever way the function using it returns.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(prefix: &str) -> Result<TempDir, String> {
        crate::proc::private_temp_dir(prefix)
            .map(TempDir)
            .map_err(|e| format!("temp folder: {e}"))
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub struct Ran {
    pub ok: bool,
    pub stdout: Vec<u8>,
    pub stderr: String,
}

/// Run a helper with a deadline; stdout and stderr go to temp files (no pipe deadlocks).
pub fn run(cmd: &mut Command, timeout: Duration, max_out: usize) -> Result<Ran, String> {
    // A private folder for the output files, removed on every return path.
    let tmp = TempDir::new("rekit-recover")?;
    let (op, ep) = (tmp.path().join("out"), tmp.path().join("err"));
    let of = fs::File::create(&op).map_err(|e| e.to_string())?;
    let ef = fs::File::create(&ep).map_err(|e| e.to_string())?;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::from(of))
        .stderr(Stdio::from(ef))
        .spawn()
        .map_err(|e| format!("could not start {:?}: {e}", cmd.get_program()))?;
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().map_err(|e| e.to_string())? {
            break Some(s);
        }
        if start.elapsed() > timeout {
            crate::proc::kill_tree(&mut child);
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let read_capped = |p: &Path| -> Vec<u8> {
        use std::io::Read;
        let mut v = Vec::new();
        if let Ok(f) = fs::File::open(p) {
            let _ = f.take(max_out as u64).read_to_end(&mut v);
        }
        v
    };
    let stdout = read_capped(&op);
    let mut stderr = String::from_utf8_lossy(&read_capped(&ep)).into_owned();
    drop(tmp);
    if status.is_none() {
        stderr.push_str(&format!("\ntimed out after {}s", timeout.as_secs()));
    }
    Ok(Ran {
        ok: status.is_some_and(|s| s.success()),
        stdout,
        stderr,
    })
}

/// A new folder next to the file: `game-source`, or `game-source-2` if taken.
pub fn default_out_dir(file: &Path) -> PathBuf {
    let dir = file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let stem = file
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "recovered".into());
    let mut p = dir.join(format!("{stem}-source"));
    let mut n = 2;
    while p.exists()
        && fs::read_dir(&p)
            .map(|mut d| d.next().is_some())
            .unwrap_or(true)
    {
        p = dir.join(format!("{stem}-source-{n}"));
        n += 1;
    }
    p
}

/// Extract a zip of scripts/data as-is: the files are the source.
pub fn extract_zip(zip: &Zip, w: &mut Writer, under: &str) -> Outcome {
    let mut o = Outcome::default();
    let code_exts = [
        ".lua", ".py", ".js", ".rb", ".gd", ".hx", ".bas", ".json", ".txt", ".cfg", ".ini", ".xml",
        ".html", ".css", ".glsl", ".frag", ".vert",
    ];
    for e in &zip.entries {
        if e.is_dir() {
            continue;
        }
        let Some(rel) = safe_rel(&e.name) else {
            o.notes.push(format!("skipped unsafe name {:?}", e.name));
            continue;
        };
        let is_code = code_exts.iter().any(|x| e.name.to_lowercase().ends_with(x));
        match zip
            .read(e, MAX_ONE)
            .and_then(|b| w.write(&Path::new(under).join(&rel), &b))
        {
            Ok(file) if is_code => o.items.push(Item {
                name: e.name.clone(),
                file,
                status: Status::Original,
                note: String::new(),
            }),
            Ok(_) => o.extra_files += 1,
            Err(err) => o.items.push(Item {
                name: e.name.clone(),
                file: String::new(),
                status: Status::Failed,
                note: err,
            }),
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_paths() {
        assert_eq!(safe_rel("a/b/c.py"), Some(PathBuf::from("a/b/c.py")));
        assert_eq!(safe_rel("a\\b.lua"), Some(PathBuf::from("a/b.lua")));
        assert_eq!(safe_rel("/etc/passwd"), Some(PathBuf::from("etc/passwd")));
        assert_eq!(safe_rel("../x"), None);
        assert_eq!(safe_rel("a/../../x"), None);
        assert_eq!(safe_rel("C:/Windows/x"), None);
        assert_eq!(safe_rel("con.txt"), Some(PathBuf::from("_con.txt")));
        assert_eq!(safe_rel("a/b. "), Some(PathBuf::from("a/b")));
        assert_eq!(safe_rel(""), None);
        assert_eq!(safe_rel("x\u{0}y"), None);
    }

    #[test]
    fn helper_runs_leave_no_temp_files() {
        let mine = || -> Vec<String> {
            fs::read_dir(std::env::temp_dir())
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with("rekit-recover-"))
                .collect()
        };
        let before = mine();
        // A program that can't start (an early return), and one that runs.
        assert!(run(
            &mut Command::new("/nonexistent/tool"),
            Duration::from_secs(5),
            100
        )
        .is_err());
        #[cfg(unix)]
        {
            let r = run(
                Command::new("sh").args(["-c", "echo hi; echo err >&2"]),
                Duration::from_secs(5),
                100,
            )
            .unwrap();
            assert!(r.ok && r.stdout == b"hi\n" && r.stderr.contains("err"));
        }
        let leaked: Vec<String> = mine().into_iter().filter(|n| !before.contains(n)).collect();
        assert!(leaked.is_empty(), "{leaked:?}");
    }

    #[test]
    fn pyc_versions() {
        assert_eq!(pyc_version(62211), Some((2, 7)));
        assert_eq!(pyc_version(3413), Some((3, 8)));
        assert_eq!(pyc_version(3571), Some((3, 13)));
        assert_eq!(pyc_version(1234), None);
    }

    #[test]
    fn class_vs_fat_macho() {
        assert!(is_class_file(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52, 0, 0]));
        assert!(!is_class_file(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2, 0, 0]));
    }
}

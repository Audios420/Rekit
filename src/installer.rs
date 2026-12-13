//! Installers and archives: Inno Setup, NSIS, self-extracting archives,
//! .7z / .rar / .cab / .msi, and the old DOS self-extractors (PKSFX, LHA, ARJ).
//!
//! An installer is a small program with the real program packed inside it.
//! [`identify`] says which kind a file is; [`extract`] unpacks it with the
//! right tool (innoextract for Inno Setup, 7-Zip for the rest, rekit's own zip
//! reader for self-extracting zips) and lists the programs that came out, so
//! Recover and Automatic can run on what's inside.
//!
//! The file is untrusted, so: the listed size is checked before unpacking,
//! links that come out are deleted (never followed), and names that 7-Zip or
//! innoextract would write outside the folder are refused by the tools
//! themselves and checked again here.

use crate::binary;
use crate::recover::{find_tool, run, safe_rel, Writer};
use crate::zip::Zip;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// The most bytes an installer may unpack to.
pub const MAX_UNPACKED: u64 = 4 << 30;
/// The most programs listed from one installer.
pub const MAX_PROGRAMS: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    /// innoextract (Inno Setup).
    Inno,
    /// 7-Zip (NSIS, .7z, .rar, .cab, .msi, ARJ, LHA, SFX archives).
    SevenZip,
    /// rekit's own zip reader (self-extracting zips).
    Zip,
    /// Nothing can unpack it here; say what it is.
    None,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Found {
    /// Short key: "inno", "nsis", "7z-sfx", "rar", "cab", "msi"...
    pub key: &'static str,
    /// One line for people: "Inno Setup installer (6.2.0)".
    pub what: String,
    pub tool: Tool,
    /// Something worth knowing (what can't be done, or how to do it by hand).
    pub note: Option<String>,
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Where the program part of a PE / DOS file ends: anything after it was glued on.
fn overlay_start(data: &[u8]) -> usize {
    match binary::parse(data) {
        Ok(b) => b
            .sections
            .iter()
            .map(|s| s.offset.saturating_add(s.size))
            .max()
            .unwrap_or(0)
            .min(data.len() as u64) as usize,
        Err(_) => 0,
    }
}

const SEVEN_Z: &[u8] = b"7z\xbc\xaf\x27\x1c";
const RAR: &[u8] = b"Rar!\x1a\x07";
const CAB: &[u8] = b"MSCF\0\0\0\0";
const OLE: &[u8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";
const NSIS: &[u8] = b"\xef\xbe\xad\xdeNullsoftInst";

/// What kind of installer or archive `data` is, if it is one. Zips that hold
/// code (jars, Python, scripts) and plain .zip files are left to the callers
/// that already handle them.
pub fn identify(data: &[u8]) -> Option<Found> {
    let f = |key, what: &str, tool| {
        Some(Found {
            key,
            what: what.to_string(),
            tool,
            note: None,
        })
    };
    if data.starts_with(SEVEN_Z) {
        return f("7z", "7-Zip archive (.7z)", Tool::SevenZip);
    }
    if data.starts_with(RAR) {
        return f("rar", "RAR archive", Tool::SevenZip);
    }
    if data.starts_with(CAB) {
        return f("cab", "Microsoft cabinet (.cab)", Tool::SevenZip);
    }
    if data.starts_with(OLE) {
        if find(&data[..data.len().min(1 << 20)], b"Installer").is_some()
            || find(data, b"I\0n\0s\0t\0a\0l\0l\0e\0r").is_some()
        {
            return f("msi", "Windows Installer package (.msi)", Tool::SevenZip);
        }
        return None;
    }
    if data.len() > 2 && data[2..].starts_with(b"-lh") && data.get(6) == Some(&b'-') {
        return f("lha", "LHA archive (.lzh)", Tool::SevenZip);
    }
    if data.starts_with(b"\x60\xea") {
        return f("arj", "ARJ archive", Tool::SevenZip);
    }
    if !(data.starts_with(b"MZ") || data.starts_with(b"ZM")) {
        return None;
    }

    // A program. Installers are recognized by their own marks.
    if let Some(at) = find(data, b"Inno Setup Setup Data (") {
        let ver: String = data[at + 23..]
            .iter()
            .take(16)
            .take_while(|&&c| c != b')')
            .map(|&c| c as char)
            .collect();
        return Some(Found {
            key: "inno",
            what: format!("Inno Setup installer ({ver})"),
            tool: Tool::Inno,
            note: None,
        });
    }
    if find(data, b"Inno Setup").is_some() && find(data, b"rDlPtS").is_some() {
        return f("inno", "Inno Setup installer", Tool::Inno);
    }
    if find(data, NSIS).is_some() {
        return f("nsis", "NSIS installer (Nullsoft)", Tool::SevenZip);
    }
    let ov = overlay_start(data);
    let tail = &data[ov..];
    if find(tail, SEVEN_Z).is_some() {
        return f("7z-sfx", "self-extracting 7-Zip archive", Tool::SevenZip);
    }
    if find(tail, RAR).is_some() {
        return f(
            "rar-sfx",
            "self-extracting RAR archive (WinRAR)",
            Tool::SevenZip,
        );
    }
    if let Ok(z) = Zip::open(data) {
        // A zip of scripts or bytecode glued onto an .exe is the program itself
        // (LÖVE, py2exe, Launch4j); one that carries programs is an installer.
        let programs = z.entries.iter().any(|e| {
            let n = e.name.to_ascii_lowercase();
            [".exe", ".dll", ".com"].iter().any(|x| n.ends_with(x))
        });
        let bytecode = z.entries.iter().any(|e| {
            let n = e.name.to_ascii_lowercase();
            n.ends_with(".class") || n.ends_with(".pyc") || n.ends_with(".pyo")
        });
        // (Its offsets may count from the start of the .exe, so `start` can be 0.)
        if !z.entries.is_empty() && !bytecode && (programs || !crate::recover::zip_has_code(&z)) {
            let dos = binary::parse(data).is_ok_and(|b| b.format == binary::Format::Mz);
            let what = if find(data, b"PKSFX").is_some() || dos {
                "self-extracting zip (PKZIP for DOS)"
            } else if find(data, b"WinZip").is_some() {
                "self-extracting zip (WinZip)"
            } else {
                "self-extracting zip"
            };
            return f("zip-sfx", what, Tool::Zip);
        }
    }
    // DOS self-extractors: the archive starts right where the program ends
    // (give or take padding).
    let near = &tail[..tail.len().min(0x400)];
    if let Some(at) = find(near, b"-lh5-").or_else(|| find(near, b"-lh1-")) {
        if at >= 2 {
            return f("lha-sfx", "self-extracting LHA archive", Tool::SevenZip);
        }
    }
    if let Some(at) = find(near, b"\x60\xea") {
        // An ARJ header: its size (<= 2600), then the header's own fields.
        let size = near
            .get(at + 2..at + 4)
            .map(|b| u16::from_le_bytes([b[0], b[1]]));
        if size.is_some_and(|s| (30..=2600).contains(&s)) && find(data, b"ARJ").is_some() {
            return f("arj-sfx", "self-extracting ARJ archive", Tool::SevenZip);
        }
    }
    if find(data, CAB).is_some()
        && (find(data, b"IExpress").is_some()
            || find(data, b"W\0e\0x\0t\0r\0a\0c\0t").is_some()
            || find(data, b"CABINET").is_some())
    {
        return f(
            "cab-sfx",
            "self-extracting cabinet (IExpress)",
            Tool::SevenZip,
        );
    }
    if find(data, b"InstallShield").is_some() {
        return Some(Found {
            key: "installshield",
            what: "InstallShield installer".into(),
            tool: Tool::SevenZip,
            note: Some(
                "InstallShield often keeps the program in data1.cab / data1.hdr next to setup.exe; \
                 put those files in a zip with setup.exe (or open data1.cab with `unshield x`)."
                    .into(),
            ),
        });
    }
    if find(data, b"WiseMain").is_some() || find(data, b"Wise Installation").is_some() {
        return Some(Found {
            key: "wise",
            what: "Wise installer".into(),
            tool: Tool::SevenZip,
            note: Some(
                "Wise installers have no open-source unpacker that handles every version; \
                 if nothing comes out, install the program and recover the installed .exe."
                    .into(),
            ),
        });
    }
    None
}

/// What an installer was unpacked to.
#[derive(Debug, Default)]
pub struct Extracted {
    /// Every file that came out.
    pub files: usize,
    pub bytes: u64,
    /// The programs among them (absolute paths), the likely main one first.
    pub programs: Vec<PathBuf>,
    /// Links and unsafe names removed, files skipped.
    pub warnings: Vec<String>,
}

pub fn find_7z() -> Option<PathBuf> {
    find_tool(None, "REKIT_7Z", &["7z", "7zz", "7za"], &[]).or_else(|| {
        [
            r"C:\Program Files\7-Zip\7z.exe",
            r"C:\Program Files (x86)\7-Zip\7z.exe",
        ]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
    })
}

pub fn find_innoextract() -> Option<PathBuf> {
    find_tool(None, "REKIT_INNOEXTRACT", &["innoextract"], &[])
}

/// The tool `found` needs, and whether it's installed.
pub fn tool_status(found: &Found) -> Option<(&'static str, bool)> {
    match found.tool {
        Tool::Inno => Some(("innoextract", find_innoextract().is_some())),
        Tool::SevenZip => Some(("7-Zip (7z)", find_7z().is_some())),
        Tool::Zip | Tool::None => None,
    }
}

/// "12.5 MiB" / "300 KiB" / "17 B" in innoextract's listing.
fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num, unit) = s.split_once(' ')?;
    let n: f64 = num.parse().ok()?;
    let mul = match unit {
        "B" | "bytes" => 1.0,
        "KiB" => 1024.0,
        "MiB" => 1024.0 * 1024.0,
        "GiB" => 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some((n * mul) as u64)
}

/// The total size the archive says it unpacks to.
fn listed_size(path: &Path, found: &Found, timeout: Duration) -> Result<u64, String> {
    match found.tool {
        Tool::SevenZip => {
            let exe = find_7z().ok_or("7-Zip is not installed")?;
            let r = run(
                Command::new(exe)
                    .arg("l")
                    .arg("-slt")
                    .arg("-ba")
                    .arg("--")
                    .arg(path),
                timeout,
                64 << 20,
            )?;
            let out = String::from_utf8_lossy(&r.stdout);
            Ok(out
                .lines()
                .filter_map(|l| l.strip_prefix("Size = "))
                .filter_map(|v| v.trim().parse::<u64>().ok())
                .sum())
        }
        Tool::Inno => {
            let exe = find_innoextract().ok_or("innoextract is not installed")?;
            let r = run(
                Command::new(exe).arg("--list").arg("--").arg(path),
                timeout,
                64 << 20,
            )?;
            if !r.ok {
                return Err(inno_error(&r.stderr, &String::from_utf8_lossy(&r.stdout)));
            }
            let out = String::from_utf8_lossy(&r.stdout);
            Ok(out
                .lines()
                .filter_map(|l| {
                    let open = l.rfind('(')?;
                    parse_size(l[open + 1..].trim_end_matches(')'))
                })
                .sum())
        }
        _ => Ok(0),
    }
}

fn inno_error(stderr: &str, stdout: &str) -> String {
    let all = format!("{stderr}\n{stdout}");
    if all.contains("Could not determine")
        || all.contains("Unexpected setup")
        || all.contains("Not a supported")
    {
        "this Inno Setup version is newer than the installed innoextract understands. \
         Install the program and recover the installed .exe instead, or update innoextract"
            .into()
    } else {
        let line = all
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with("Warning"))
            .unwrap_or("innoextract failed");
        format!("innoextract: {line}")
    }
}

/// Unpack `path` (whose bytes are `data`) into `out`.
pub fn extract(
    path: &Path,
    data: &[u8],
    found: &Found,
    out: &Path,
    timeout: Duration,
) -> Result<Extracted, String> {
    std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let out = std::path::absolute(out).unwrap_or_else(|_| out.to_path_buf());
    let mut x = Extracted::default();
    match found.tool {
        Tool::None => return Err(format!("rekit can't unpack a {} yet", found.what)),
        Tool::Zip => {
            let z = Zip::open(data)?;
            let mut w = Writer::new(&out);
            let mut read = 0u64;
            for e in &z.entries {
                if e.is_dir() {
                    continue;
                }
                if e.encrypted {
                    x.warnings.push(format!("{}: password-protected", e.name));
                    continue;
                }
                if read + e.size > MAX_UNPACKED
                    || (e.size > 1 << 20 && e.size / e.compressed_size.max(1) > 1100)
                {
                    x.warnings.push(format!("{}: too large to unpack", e.name));
                    continue;
                }
                let Some(rel) = safe_rel(&e.name) else {
                    x.warnings.push(format!("{}: unsafe name", e.name));
                    continue;
                };
                match z.read(e, 1 << 30) {
                    Ok(body) => {
                        read += body.len() as u64;
                        if let Err(err) = w.write(&rel, &body) {
                            x.warnings.push(format!("{}: {err}", e.name));
                        }
                    }
                    Err(err) => x.warnings.push(format!("{}: {err}", e.name)),
                }
            }
        }
        Tool::SevenZip | Tool::Inno => {
            let size = listed_size(path, found, timeout)?;
            if size > MAX_UNPACKED {
                return Err(format!(
                    "it unpacks to {} MiB, more than the {} GiB rekit allows",
                    size >> 20,
                    MAX_UNPACKED >> 30
                ));
            }
            let r = if found.tool == Tool::Inno {
                let exe = find_innoextract().ok_or("innoextract is not installed")?;
                run(
                    Command::new(exe)
                        .arg("--extract")
                        .arg("--silent")
                        .arg("--output-dir")
                        .arg(&out)
                        .arg("--")
                        .arg(path),
                    timeout,
                    1 << 20,
                )?
            } else {
                let exe = find_7z().ok_or("7-Zip is not installed")?;
                run(
                    Command::new(exe)
                        .arg("x")
                        .arg("-y")
                        .arg("-bd")
                        .arg("-snl-") // never create links
                        .arg(format!("-o{}", out.display()))
                        .arg("--")
                        .arg(path),
                    timeout,
                    1 << 20,
                )?
            };
            if !r.ok {
                let msg = if found.tool == Tool::Inno {
                    inno_error(&r.stderr, &String::from_utf8_lossy(&r.stdout))
                } else {
                    let all = format!("{}\n{}", r.stderr, String::from_utf8_lossy(&r.stdout));
                    let line = all
                        .lines()
                        .map(str::trim)
                        .find(|l| {
                            l.starts_with("ERROR")
                                || l.contains("Can not open")
                                || l.contains("timed out")
                        })
                        .unwrap_or("7-Zip could not unpack it")
                        .to_string();
                    format!("7-Zip: {line}")
                };
                // Partial output is still worth looking at.
                walk(&out, &mut x);
                if x.files == 0 {
                    return Err(msg);
                }
                x.warnings.push(msg);
                finish(&mut x);
                return Ok(x);
            }
        }
    }
    walk(&out, &mut x);
    finish(&mut x);
    Ok(x)
}

/// Count what came out, delete links, and find the programs.
fn walk(dir: &Path, x: &mut Extracted) {
    let mut stack = vec![dir.to_path_buf()];
    let mut budget: u64 = 512 << 20; // bytes read to tell programs apart
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() {
                let _ = std::fs::remove_file(&p);
                x.warnings.push(format!("removed a link: {}", p.display()));
                continue;
            }
            if ft.is_dir() {
                stack.push(p);
                continue;
            }
            let len = e.metadata().map(|m| m.len()).unwrap_or(0);
            x.files += 1;
            x.bytes += len;
            if x.programs.len() >= MAX_PROGRAMS || !(64..=1 << 30).contains(&len) {
                continue;
            }
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            let named = [".exe", ".dll", ".com", ".ovl", ".so", ".dylib"]
                .iter()
                .any(|s| name.ends_with(s))
                || !name.contains('.');
            if !named || len > budget {
                continue;
            }
            budget -= len;
            if let Ok(b) = std::fs::read(&p) {
                if binary::parse(&b).is_ok() {
                    x.programs.push(p);
                }
            }
        }
    }
}

fn finish(x: &mut Extracted) {
    x.programs.sort_by_key(|p| std::cmp::Reverse(score(p)));
}

/// How likely `p` is the program people want (higher is better).
fn score(p: &Path) -> (i32, u64) {
    let name = p
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let len = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    let helper = [
        "unins",
        "uninst",
        "setup",
        "install",
        "vcredist",
        "vc_redist",
        "dxsetup",
        "dxwebsetup",
        "dotnet",
        "ndp",
        "redist",
        "crashreport",
        "updater",
        "update",
        "launcher",
        "helper",
    ]
    .iter()
    .any(|h| name.contains(h));
    let mut s = 0;
    if name.ends_with(".exe") || name.ends_with(".com") || !name.contains('.') {
        s += 2;
    }
    if helper {
        s -= 3;
    }
    (s, len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_archives_and_installers() {
        assert_eq!(identify(b"7z\xbc\xaf\x27\x1c\0\x04rest").unwrap().key, "7z");
        assert_eq!(identify(b"Rar!\x1a\x07\0rest").unwrap().key, "rar");
        assert_eq!(identify(b"MSCF\0\0\0\0rest of a cab").unwrap().key, "cab");
        let mut nsis = vec![0u8; 0x200];
        nsis[..2].copy_from_slice(b"MZ");
        nsis.extend_from_slice(b"\0\0\0\0\xef\xbe\xad\xdeNullsoftInst");
        assert_eq!(identify(&nsis).unwrap().key, "nsis");
        let mut inno = vec![0u8; 0x200];
        inno[..2].copy_from_slice(b"MZ");
        inno.extend_from_slice(b"Inno Setup Setup Data (5.5.9) more");
        let f = identify(&inno).unwrap();
        assert_eq!(f.key, "inno");
        assert!(f.what.contains("5.5.9"));
        assert!(identify(b"MZ just a program").is_none());
        assert!(identify(b"plain text").is_none());
    }

    #[test]
    fn picks_the_main_program() {
        let d = std::env::temp_dir().join(format!("rekit-inst-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&d);
        let a = d.join("unins000.exe");
        let b = d.join("Game.exe");
        let c = d.join("engine.dll");
        std::fs::write(&a, vec![0u8; 5000]).unwrap();
        std::fs::write(&b, vec![0u8; 3000]).unwrap();
        std::fs::write(&c, vec![0u8; 9000]).unwrap();
        let mut x = Extracted {
            programs: vec![a.clone(), c.clone(), b.clone()],
            ..Default::default()
        };
        finish(&mut x);
        assert_eq!(x.programs[0], b);
        assert_eq!(x.programs.last().unwrap(), &a);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn reads_innoextract_sizes() {
        assert_eq!(parse_size("12 B"), Some(12));
        assert_eq!(parse_size("2 KiB"), Some(2048));
        assert_eq!(parse_size("1.5 MiB"), Some(1572864));
        assert_eq!(parse_size("lots"), None);
    }
}

//! `rekit unzip`: take the programs out of a .zip so they can be analyzed.
//!
//! Phones (and mail, and most download sites) hand programs over zipped, so
//! Automatic accepts a .zip and runs on the executables inside it. Only
//! members that parse as PE, ELF or Mach-O are written out; everything else is
//! listed so people can see what the zip held.
//!
//! The zip is untrusted, so: names go through [`recover::safe_rel`] (no `..`,
//! no absolute or drive paths), nothing is overwritten, and the amount read and
//! written is capped (per member, in total, and by compression ratio) so a zip
//! bomb stops early instead of filling the disk.

use crate::binary;
use crate::recover::{safe_rel, Writer};
use crate::zip::{Entry, Zip};
use std::path::{Path, PathBuf};

/// The largest single member taken out.
pub const MAX_ONE: u64 = 1 << 30;
/// The most bytes decompressed across the whole zip (programs or not).
pub const MAX_READ: u64 = 4 << 30;
/// The most programs written out; a zip of a whole game folder can hold hundreds of DLLs.
pub const MAX_PROGRAMS: usize = 100;
/// Deflate can't do better than about 1032:1, so anything above this claims
/// more than its compressed bytes can hold.
pub const MAX_RATIO: u64 = 1100;

#[derive(Debug, Clone)]
pub struct Program {
    /// The member's name inside the zip.
    pub name: String,
    /// Where it was written.
    pub path: PathBuf,
}

#[derive(Debug, Default)]
pub struct Unpacked {
    pub programs: Vec<Program>,
    /// How many files the zip holds (folders not counted).
    pub entries: usize,
    /// Names of the members that aren't programs (all of them; callers trim).
    pub others: Vec<String>,
    /// Members that were left out, with why.
    pub skipped: Vec<(String, String)>,
}

impl Unpacked {
    /// One line for people: "3 programs (game.exe, a.dll, b.dll)" or why there are none.
    pub fn summary(&self) -> String {
        if self.programs.is_empty() {
            let mut s = format!(
                "no programs inside ({} file{}",
                self.entries,
                if self.entries == 1 { "" } else { "s" }
            );
            if !self.others.is_empty() {
                s += &format!(": {}", list(&self.others, 6));
            }
            s += ")";
            if let Some((n, why)) = self.skipped.first() {
                s += &format!("; skipped {n}: {why}");
            }
            return s;
        }
        let names: Vec<String> = self.programs.iter().map(|p| p.name.clone()).collect();
        format!(
            "{} program{} ({})",
            self.programs.len(),
            if self.programs.len() == 1 { "" } else { "s" },
            list(&names, 6)
        )
    }
}

fn list(names: &[String], max: usize) -> String {
    let short: Vec<&str> = names
        .iter()
        .take(max)
        .map(|n| n.rsplit(['/', '\\']).next().unwrap_or(n))
        .collect();
    let more = names.len().saturating_sub(max);
    if more > 0 {
        format!("{} and {more} more", short.join(", "))
    } else {
        short.join(", ")
    }
}

/// True for names that are usually zip housekeeping, not content (macOS adds these).
fn is_junk(name: &str) -> bool {
    name.starts_with("__MACOSX/")
        || name.contains("/__MACOSX/")
        || name
            .rsplit('/')
            .next()
            .is_some_and(|b| b == ".DS_Store" || b.starts_with("._"))
}

fn check(e: &Entry, read_so_far: u64) -> Result<(), String> {
    if e.encrypted {
        return Err("password-protected".into());
    }
    if e.size > MAX_ONE {
        return Err(format!("larger than {} MiB", MAX_ONE >> 20));
    }
    if e.size > 1 << 20 && e.size / e.compressed_size.max(1) > MAX_RATIO {
        return Err("compression ratio is impossible for real data (zip bomb?)".into());
    }
    if read_so_far + e.size > MAX_READ {
        return Err(format!(
            "the zip unpacks to more than {} GiB",
            MAX_READ >> 30
        ));
    }
    Ok(())
}

/// Write every program in the zip `data` under `out` (created if needed).
pub fn unzip_programs(data: &[u8], out: &Path) -> Result<Unpacked, String> {
    if !(data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06")) {
        return Err("not a zip file".into());
    }
    let zip = Zip::open(data)?;
    std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let mut w = Writer::new(out);
    let mut u = Unpacked::default();
    let mut read: u64 = 0;
    for e in &zip.entries {
        if e.is_dir() || is_junk(&e.name) {
            continue;
        }
        u.entries += 1;
        if let Err(why) = check(e, read) {
            u.skipped.push((e.name.clone(), why));
            continue;
        }
        // Programs are at least a header long; skip empty files and tiny text.
        if e.size < 64 {
            u.others.push(e.name.clone());
            continue;
        }
        if u.programs.len() >= MAX_PROGRAMS {
            u.skipped.push((
                e.name.clone(),
                format!("only the first {MAX_PROGRAMS} programs are taken out"),
            ));
            continue;
        }
        let body = match zip.read(e, MAX_ONE as usize) {
            Ok(b) => b,
            Err(err) => {
                u.skipped.push((e.name.clone(), err));
                continue;
            }
        };
        read += body.len() as u64;
        if binary::parse(&body).is_err() {
            u.others.push(e.name.clone());
            continue;
        }
        let Some(rel) = safe_rel(&e.name) else {
            u.skipped.push((e.name.clone(), "unsafe name".into()));
            continue;
        };
        match w.write(&rel, &body) {
            Ok(file) => u.programs.push(Program {
                name: e.name.clone(),
                path: w.root.join(file),
            }),
            Err(err) => u.skipped.push((e.name.clone(), err)),
        }
    }
    // Program files first, then libraries, so a run starts with what people care about.
    u.programs.sort_by_key(|p| {
        let n = p.name.to_lowercase();
        if n.ends_with(".dll") || n.ends_with(".so") || n.contains(".so.") || n.ends_with(".dylib")
        {
            1
        } else {
            0
        }
    });
    Ok(u)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zip::write_stored;

    fn tiny_elf() -> Vec<u8> {
        // A minimal 64-bit little-endian ELF header with no sections.
        let mut h = vec![0u8; 128];
        h[..4].copy_from_slice(b"\x7fELF");
        h[4] = 2; // 64-bit
        h[5] = 1; // little-endian
        h[6] = 1;
        h[16] = 2; // ET_EXEC
        h[18] = 0x3e; // x86-64
        h[20] = 1;
        h[52] = 64; // e_ehsize
        h
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rekit-unpack-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn takes_programs_out_and_lists_the_rest() {
        let elf = tiny_elf();
        assert!(binary::parse(&elf).is_ok(), "test ELF must parse");
        let z = write_stored(&[
            (
                "app/readme.txt",
                b"hello there, this is a readme with enough text to pass sixty-four bytes",
            ),
            ("app/bin/tool", &elf),
            ("__MACOSX/app/._tool", b"junk"),
        ]);
        let out = tmp("ok");
        let u = unzip_programs(&z, &out).unwrap();
        assert_eq!(u.entries, 2);
        assert_eq!(u.programs.len(), 1);
        assert_eq!(u.programs[0].name, "app/bin/tool");
        assert!(u.programs[0]
            .path
            .starts_with(std::path::absolute(&out).unwrap()));
        assert_eq!(std::fs::read(&u.programs[0].path).unwrap(), elf);
        assert_eq!(u.others, vec!["app/readme.txt".to_string()]);
        assert!(u.summary().starts_with("1 program (tool)"));
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn refuses_traversal_and_reports_no_programs() {
        let elf = tiny_elf();
        let z = write_stored(&[("../../evil", &elf), ("notes.txt", b"hi")]);
        let out = tmp("trav");
        let u = unzip_programs(&z, &out).unwrap();
        assert!(u.programs.is_empty());
        assert_eq!(u.skipped[0].1, "unsafe name");
        assert!(!out.parent().unwrap().join("evil").exists());
        assert!(u
            .summary()
            .starts_with("no programs inside (2 files: notes.txt"));
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn stops_zip_bombs_before_inflating() {
        let e = Entry::for_test("bomb.bin", 8, 1000, 900 << 20);
        assert!(check(&e, 0).unwrap_err().contains("zip bomb"));
        let e = Entry::for_test("big.bin", 8, 900 << 20, 900 << 20);
        assert!(check(&e, MAX_READ - (100 << 20))
            .unwrap_err()
            .contains("GiB"));
        assert!(unzip_programs(b"MZ not a zip", &tmp("nz")).is_err());
    }
}

//! Minimal zip reader for `rekit recover`: jars, py2exe `library.zip`, and zips
//! glued onto the end of an .exe (LÖVE games, Launch4j Java wrappers, py2exe).
//!
//! Stored and deflated entries only; no Zip64, no encryption. The archive may
//! start anywhere in the file: offsets are worked out from the end-of-central-
//! directory record, so `data` can be a whole .exe with a zip appended.

use crate::inflate;

#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub method: u16,
    pub encrypted: bool,
    pub compressed_size: u64,
    pub size: u64,
    local_offset: u64,
}

impl Entry {
    pub fn is_dir(&self) -> bool {
        self.name.ends_with('/') || self.name.ends_with('\\')
    }

    #[cfg(test)]
    pub fn for_test(name: &str, method: u16, compressed_size: u64, size: u64) -> Entry {
        Entry {
            name: name.into(),
            method,
            encrypted: false,
            compressed_size,
            size,
            local_offset: 0,
        }
    }
}

#[derive(Debug)]
pub struct Zip<'a> {
    data: &'a [u8],
    /// Where the archive starts inside `data` (0 for a plain zip file).
    pub start: usize,
    /// One past the end of the end-of-central-directory record.
    pub end: usize,
    pub entries: Vec<Entry>,
}

const MAX_ENTRIES: usize = 200_000;
/// How far back from the end to look for the end record (a code signature or
/// other trailer may follow an appended zip).
const SCAN_BACK: usize = 4 << 20;

fn u16le(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}
fn u32le(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

impl<'a> Zip<'a> {
    /// Find and read the last zip archive in `data`.
    pub fn open(data: &'a [u8]) -> Result<Zip<'a>, String> {
        let lo = data.len().saturating_sub(SCAN_BACK);
        let mut pos = data.len().saturating_sub(22);
        loop {
            if pos < lo {
                return Err("no zip archive found".into());
            }
            if data[pos..].starts_with(b"PK\x05\x06") {
                if let Ok(z) = Self::at(data, pos) {
                    return Ok(z);
                }
            }
            if pos == 0 {
                return Err("no zip archive found".into());
            }
            pos -= 1;
        }
    }

    fn at(data: &'a [u8], eocd: usize) -> Result<Zip<'a>, String> {
        let bad = || "malformed zip end record".to_string();
        let count = u16le(data, eocd + 10).ok_or_else(bad)? as usize;
        let cd_size = u32le(data, eocd + 12).ok_or_else(bad)? as usize;
        let cd_off = u32le(data, eocd + 16).ok_or_else(bad)? as usize;
        let comment = u16le(data, eocd + 20).ok_or_else(bad)? as usize;
        if cd_off == 0xffff_ffff || count == 0xffff {
            return Err("Zip64 archives aren't supported".into());
        }
        let cd_start = eocd.checked_sub(cd_size).ok_or_else(bad)?;
        let start = cd_start.checked_sub(cd_off).ok_or_else(bad)?;
        let end = (eocd + 22 + comment).min(data.len());
        let mut entries = Vec::new();
        let mut p = cd_start;
        for _ in 0..count.min(MAX_ENTRIES) {
            if !data.get(p..).is_some_and(|d| d.starts_with(b"PK\x01\x02")) {
                return Err("malformed zip central directory".into());
            }
            let flags = u16le(data, p + 8).ok_or_else(bad)?;
            let method = u16le(data, p + 10).ok_or_else(bad)?;
            let csize = u32le(data, p + 20).ok_or_else(bad)? as u64;
            let size = u32le(data, p + 24).ok_or_else(bad)? as u64;
            let nlen = u16le(data, p + 28).ok_or_else(bad)? as usize;
            let xlen = u16le(data, p + 30).ok_or_else(bad)? as usize;
            let clen = u16le(data, p + 32).ok_or_else(bad)? as usize;
            let local = u32le(data, p + 42).ok_or_else(bad)? as u64;
            let raw = data.get(p + 46..p + 46 + nlen).ok_or_else(bad)?;
            let name = if flags & 0x800 != 0 {
                String::from_utf8_lossy(raw).into_owned()
            } else {
                // CP437 in theory; Latin-1 is close enough for file names.
                raw.iter().map(|&b| b as char).collect()
            };
            entries.push(Entry {
                name,
                method,
                encrypted: flags & 1 != 0,
                compressed_size: csize,
                size,
                local_offset: local,
            });
            p += 46 + nlen + xlen + clen;
        }
        Ok(Zip {
            data,
            start,
            end,
            entries,
        })
    }

    /// The archive's own bytes (for carving an appended jar out of an .exe).
    pub fn bytes(&self) -> &'a [u8] {
        &self.data[self.start..self.end]
    }

    pub fn read(&self, e: &Entry, max: usize) -> Result<Vec<u8>, String> {
        if e.encrypted {
            return Err(format!("{}: encrypted", e.name));
        }
        if e.size as usize > max {
            return Err(format!("{}: larger than {max} bytes", e.name));
        }
        let lh = self
            .start
            .checked_add(e.local_offset as usize)
            .ok_or("bad offset")?;
        if !self
            .data
            .get(lh..)
            .is_some_and(|d| d.starts_with(b"PK\x03\x04"))
        {
            return Err(format!("{}: missing local header", e.name));
        }
        let nlen = u16le(self.data, lh + 26).ok_or("truncated")? as usize;
        let xlen = u16le(self.data, lh + 28).ok_or("truncated")? as usize;
        let body = lh + 30 + nlen + xlen;
        let raw = self
            .data
            .get(body..body.saturating_add(e.compressed_size as usize))
            .ok_or_else(|| format!("{}: data cut short", e.name))?;
        match e.method {
            0 => Ok(raw.to_vec()),
            8 => inflate::inflate(raw, max.min(e.size as usize))
                .map(|(d, _)| d)
                .map_err(|err| format!("{}: {err}", e.name)),
            m => Err(format!(
                "{}: compression method {m} isn't supported",
                e.name
            )),
        }
    }
}

/// Write a zip with stored entries (tests and fixtures).
pub fn write_stored(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for (name, body) in files {
        let off = out.len() as u32;
        let crc = crc32(body);
        let mut h = Vec::new();
        h.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        h.extend_from_slice(&crc.to_le_bytes());
        h.extend_from_slice(&(body.len() as u32).to_le_bytes());
        h.extend_from_slice(&(body.len() as u32).to_le_bytes());
        h.extend_from_slice(&(name.len() as u16).to_le_bytes());
        h.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&h);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(body);
        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&[20, 0]);
        cd.extend_from_slice(&h);
        cd.extend_from_slice(&[0; 10]);
        cd.extend_from_slice(&off.to_le_bytes());
        cd.extend_from_slice(name.as_bytes());
    }
    let cd_off = out.len() as u32;
    out.extend_from_slice(&cd);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xedb8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_plain_and_appended() {
        let z = write_stored(&[("main.lua", b"print('hi')"), ("img/", b"")]);
        let zip = Zip::open(&z).unwrap();
        assert_eq!(zip.start, 0);
        assert_eq!(zip.entries.len(), 2);
        assert_eq!(zip.read(&zip.entries[0], 100).unwrap(), b"print('hi')");
        assert!(zip.entries[1].is_dir());

        let mut exe = b"MZ fake launcher".repeat(100);
        let at = exe.len();
        exe.extend_from_slice(&z);
        exe.extend_from_slice(b"signature trailer");
        let zip = Zip::open(&exe).unwrap();
        assert_eq!(zip.start, at);
        assert_eq!(zip.bytes(), &z[..]);
        assert_eq!(zip.read(&zip.entries[0], 100).unwrap(), b"print('hi')");
    }

    #[test]
    fn malformed_never_panics() {
        let z = write_stored(&[("a.py", b"x = 1\n"), ("b/c.py", b"y = 2\n")]);
        for cut in 0..z.len() {
            if let Ok(zip) = Zip::open(&z[cut..]) {
                for e in &zip.entries {
                    let _ = zip.read(e, 1000);
                }
            }
            if let Ok(zip) = Zip::open(&z[..cut]) {
                for e in &zip.entries {
                    let _ = zip.read(e, 1000);
                }
            }
        }
        for i in 0..z.len() {
            let mut d = z.clone();
            d[i] ^= 0xff;
            if let Ok(zip) = Zip::open(&d) {
                for e in &zip.entries {
                    let _ = zip.read(e, 1000);
                }
            }
        }
    }

    #[test]
    fn crc() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }
}

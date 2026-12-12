//! `.eh_frame` parsing: the ELF equivalent of PE's `.pdata`.
//!
//! Every function that can unwind during an exception (on x86-64 Linux that is
//! nearly all of them, since `-fasynchronous-unwind-tables` is the default) has
//! a Frame Description Entry (FDE) giving its exact start address and length.
//! Stripped binaries keep `.eh_frame`, so this recovers function boundaries
//! even with no symbols.
//!
//! Format: a sequence of length-prefixed records. CIEs (id 0) hold shared
//! settings, including how FDE addresses are encoded. FDEs point back to their
//! CIE and carry `pc_begin` / `pc_range`.

use crate::reader::Reader;
use std::collections::HashMap;

const MAX_RECORDS: usize = 2_000_000;

/// (start, end) of every function described by an FDE.
pub fn function_ranges(
    r: &Reader,
    sec_off: u64,
    sec_size: u64,
    sec_addr: u64,
    wide: bool,
) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut cies: HashMap<u64, Option<u8>> = HashMap::new();
    let end = sec_off.saturating_add(sec_size);
    let mut pos = sec_off;
    for _ in 0..MAX_RECORDS {
        if pos + 4 > end {
            break;
        }
        let Ok(len32) = r.u32(pos) else { break };
        if len32 == 0 {
            break; // terminator
        }
        let (len, hdr) = if len32 == 0xffff_ffff {
            match r.u64(pos + 4) {
                Ok(l) => (l, 12),
                Err(_) => break,
            }
        } else {
            (u64::from(len32), 4)
        };
        let body = pos + hdr;
        let Some(next) = body.checked_add(len).filter(|&n| n <= end) else {
            break;
        };
        let id_size = if hdr == 12 { 8 } else { 4 };
        let id = if id_size == 8 {
            r.u64(body).ok()
        } else {
            r.u32(body).ok().map(u64::from)
        };
        match id {
            Some(0) => {
                cies.entry(pos).or_insert_with(|| parse_cie(r, pos, wide));
            }
            Some(ptr) => {
                // CIE pointer is relative to the field itself.
                if let Some(cie_pos) = body.checked_sub(ptr) {
                    let enc = *cies
                        .entry(cie_pos)
                        .or_insert_with(|| parse_cie(r, cie_pos, wide));
                    if let Some(enc) = enc {
                        let field = body + id_size;
                        let field_addr = sec_addr + (field - sec_off);
                        if let Some((begin, n)) = read_encoded(r, field, enc, field_addr, wide) {
                            if let Some((range, _)) =
                                read_encoded(r, field + n as u64, enc & 0x0f, 0, wide)
                            {
                                if begin != 0 && range != 0 && range < (1 << 32) {
                                    out.push((begin, begin.wrapping_add(range)));
                                }
                            }
                        }
                    }
                }
            }
            None => break,
        }
        pos = next;
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Returns the FDE pointer encoding from a CIE, or None if it can't be parsed.
fn parse_cie(r: &Reader, pos: u64, wide: bool) -> Option<u8> {
    let len32 = r.u32(pos).ok()?;
    let (hdr, id_size) = if len32 == 0xffff_ffff {
        (12, 8)
    } else {
        (4, 4)
    };
    let mut p = pos + hdr + id_size;
    let version = r.u8(p).ok()?;
    p += 1;
    let aug = r.cstr(p, 32).ok()?;
    p += aug.len() as u64 + 1;
    if aug.contains("eh") {
        p += if wide { 8 } else { 4 };
    }
    p += uleb(r, p)?.1 as u64; // code alignment
    p += sleb(r, p)?.1 as u64; // data alignment
    p += if version == 1 {
        1
    } else {
        uleb(r, p)?.1 as u64
    }; // return register
    let mut enc = 0u8; // DW_EH_PE_absptr
    if let Some(rest) = aug.strip_prefix('z') {
        p += uleb(r, p)?.1 as u64; // augmentation data length
        for c in rest.chars() {
            match c {
                'R' => {
                    enc = r.u8(p).ok()?;
                    p += 1;
                }
                'L' => p += 1,
                'P' => {
                    let penc = r.u8(p).ok()?;
                    let (_, n) = read_encoded(r, p + 1, penc & 0x0f, 0, wide)?;
                    p += 1 + n as u64;
                }
                'S' | 'B' => {}
                _ => return Some(enc), // unknown augmentation: stop, keep what we have
            }
        }
    }
    Some(enc)
}

/// Read a DW_EH_PE-encoded pointer. Returns (value, bytes consumed).
fn read_encoded(r: &Reader, p: u64, enc: u8, field_addr: u64, wide: bool) -> Option<(u64, usize)> {
    if enc == 0xff {
        return None; // DW_EH_PE_omit
    }
    let (v, n): (u64, usize) = match enc & 0x0f {
        0x00 => (r.word(p, wide).ok()?, if wide { 8 } else { 4 }),
        0x01 => uleb(r, p)?,
        0x02 => (u64::from(r.u16(p).ok()?), 2),
        0x03 => (u64::from(r.u32(p).ok()?), 4),
        0x04 => (r.u64(p).ok()?, 8),
        0x09 => sleb(r, p).map(|(v, n)| (v as u64, n))?,
        0x0a => (r.u16(p).ok()? as i16 as i64 as u64, 2),
        0x0b => (r.u32(p).ok()? as i32 as i64 as u64, 4),
        0x0c => (r.u64(p).ok()?, 8),
        _ => return None,
    };
    let v = match enc & 0x70 {
        0x00 => v,
        0x10 => field_addr.wrapping_add(v), // DW_EH_PE_pcrel
        _ => return None, // textrel/datarel/funcrel: not used for FDEs in practice
    };
    Some((v, n))
}

fn uleb(r: &Reader, mut p: u64) -> Option<(u64, usize)> {
    let mut v = 0u64;
    let mut shift = 0;
    for n in 1..=10 {
        let b = r.u8(p).ok()?;
        p += 1;
        if shift < 64 {
            v |= u64::from(b & 0x7f) << shift;
        }
        shift += 7;
        if b & 0x80 == 0 {
            return Some((v, n));
        }
    }
    None
}

fn sleb(r: &Reader, mut p: u64) -> Option<(i64, usize)> {
    let mut v = 0i64;
    let mut shift = 0;
    for n in 1..=10 {
        let b = r.u8(p).ok()?;
        p += 1;
        if shift < 64 {
            v |= i64::from(b & 0x7f) << shift;
        }
        shift += 7;
        if b & 0x80 == 0 {
            if shift < 64 && b & 0x40 != 0 {
                v |= -1i64 << shift;
            }
            return Some((v, n));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reader::Endian;

    #[test]
    fn leb128() {
        let d = [0xe5, 0x8e, 0x26, 0x7f, 0x80, 0x7f];
        let r = Reader::new(&d, Endian::Little);
        assert_eq!(uleb(&r, 0), Some((624_485, 3)));
        assert_eq!(sleb(&r, 3), Some((-1, 1)));
        assert_eq!(sleb(&r, 4), Some((-128, 2)));
    }

    /// One CIE ("zR", pcrel|sdata4) and one FDE for a 0x20-byte function at 0x1000.
    #[test]
    fn cie_and_fde() {
        let sec_addr = 0x2000u64;
        let mut d = Vec::new();
        // CIE
        let cie: Vec<u8> = vec![
            0, 0, 0, 0, // id
            1, // version
            b'z', b'R', 0,    // augmentation
            1,    // code align
            0x78, // data align -8
            16,   // return reg
            1,    // aug data len
            0x1b, // FDE encoding: pcrel | sdata4
        ];
        d.extend((cie.len() as u32).to_le_bytes());
        d.extend(&cie);
        let fde_pos = d.len() as u64;
        let mut fde = Vec::new();
        fde.extend(((fde_pos + 4) as u32).to_le_bytes()); // CIE pointer back to offset 0
        let field_addr = sec_addr + fde_pos + 8;
        fde.extend(((0x1000i64 - field_addr as i64) as i32).to_le_bytes());
        fde.extend(0x20u32.to_le_bytes());
        fde.push(0); // aug data len
        d.extend((fde.len() as u32).to_le_bytes());
        d.extend(&fde);
        d.extend([0, 0, 0, 0]);
        let r = Reader::new(&d, Endian::Little);
        assert_eq!(
            function_ranges(&r, 0, d.len() as u64, sec_addr, true),
            vec![(0x1000, 0x1020)]
        );
        // Truncations must not panic.
        for cut in 0..d.len() {
            let r = Reader::new(&d[..cut], Endian::Little);
            let _ = function_ranges(&r, 0, cut as u64, sec_addr, true);
        }
    }
}

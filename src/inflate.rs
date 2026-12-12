//! DEFLATE / zlib decompression (RFC 1951 / 1950), dependency-free.
//!
//! Used by `rekit recover` to read zip files (jars, py2exe and LÖVE archives)
//! and PyInstaller bundles. Input is untrusted: every read is bounds-checked and
//! the output size is capped, so a "zip bomb" stops with an error instead of
//! filling memory.

#[derive(Debug, PartialEq, Eq)]
pub enum InflateError {
    Truncated,
    Corrupt(&'static str),
    TooLarge(usize),
}

impl std::fmt::Display for InflateError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            InflateError::Truncated => write!(f, "compressed data is cut short"),
            InflateError::Corrupt(w) => write!(f, "compressed data is corrupt ({w})"),
            InflateError::TooLarge(n) => write!(f, "decompresses to more than {n} bytes"),
        }
    }
}

struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    bit: u64,
    nbits: u32,
}

impl<'a> Bits<'a> {
    fn need(&mut self, n: u32) -> Result<(), InflateError> {
        while self.nbits < n {
            let b = *self.data.get(self.pos).ok_or(InflateError::Truncated)?;
            self.pos += 1;
            self.bit |= (b as u64) << self.nbits;
            self.nbits += 8;
        }
        Ok(())
    }
    fn take(&mut self, n: u32) -> Result<u32, InflateError> {
        if n == 0 {
            return Ok(0);
        }
        self.need(n)?;
        let v = (self.bit & ((1u64 << n) - 1)) as u32;
        self.bit >>= n;
        self.nbits -= n;
        Ok(v)
    }
    fn align(&mut self) {
        let r = self.nbits % 8;
        self.bit >>= r;
        self.nbits -= r;
    }
}

/// Canonical Huffman decoder (counts per length + symbols sorted by code).
struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Huffman, InflateError> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            counts[l as usize] += 1;
        }
        counts[0] = 0;
        let mut left: i32 = 1;
        for &c in &counts[1..] {
            left = left * 2 - c as i32;
            if left < 0 {
                return Err(InflateError::Corrupt("over-subscribed code"));
            }
        }
        let mut offs = [0u16; 16];
        for i in 1..15 {
            offs[i + 1] = offs[i] + counts[i];
        }
        let mut symbols = vec![0u16; lengths.len()];
        for (s, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[offs[l as usize] as usize] = s as u16;
                offs[l as usize] += 1;
            }
        }
        Ok(Huffman { counts, symbols })
    }

    fn decode(&self, b: &mut Bits) -> Result<u16, InflateError> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..16 {
            code |= b.take(1)? as i32;
            let count = self.counts[len] as i32;
            if code - count < first {
                return self
                    .symbols
                    .get((index + code - first) as usize)
                    .copied()
                    .ok_or(InflateError::Corrupt("bad code"));
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err(InflateError::Corrupt("bad code"))
    }
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// Raw DEFLATE. Returns the data and how many input bytes were used.
pub fn inflate(data: &[u8], max_out: usize) -> Result<(Vec<u8>, usize), InflateError> {
    let mut out: Vec<u8> = Vec::new();
    let mut b = Bits {
        data,
        pos: 0,
        bit: 0,
        nbits: 0,
    };
    loop {
        let last = b.take(1)?;
        match b.take(2)? {
            0 => {
                b.align();
                let len = b.take(16)?;
                let nlen = b.take(16)?;
                if len != !nlen & 0xffff {
                    return Err(InflateError::Corrupt("stored length check"));
                }
                // Any whole bytes still buffered come first (there are none after align
                // plus two 16-bit reads, but be exact).
                let mut len = len as usize;
                while len > 0 && b.nbits >= 8 {
                    out.push(b.take(8)? as u8);
                    len -= 1;
                }
                let end = b.pos.checked_add(len).ok_or(InflateError::Truncated)?;
                let chunk = data.get(b.pos..end).ok_or(InflateError::Truncated)?;
                if out.len() + chunk.len() > max_out {
                    return Err(InflateError::TooLarge(max_out));
                }
                out.extend_from_slice(chunk);
                b.pos = end;
            }
            1 => {
                let mut l = [0u8; 288];
                l[..144].fill(8);
                l[144..256].fill(9);
                l[256..280].fill(7);
                l[280..].fill(8);
                let lit = Huffman::new(&l)?;
                let dist = Huffman::new(&[5u8; 30])?;
                codes(&mut b, &mut out, &lit, &dist, max_out)?;
            }
            2 => {
                let hlit = b.take(5)? as usize + 257;
                let hdist = b.take(5)? as usize + 1;
                let hclen = b.take(4)? as usize + 4;
                const ORDER: [usize; 19] = [
                    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                ];
                let mut cl = [0u8; 19];
                for &i in ORDER.iter().take(hclen) {
                    cl[i] = b.take(3)? as u8;
                }
                let clh = Huffman::new(&cl)?;
                let mut lens = vec![0u8; hlit + hdist];
                let mut i = 0;
                while i < hlit + hdist {
                    let sym = clh.decode(&mut b)?;
                    let (val, rep) = match sym {
                        0..=15 => (sym as u8, 1),
                        16 => {
                            if i == 0 {
                                return Err(InflateError::Corrupt("repeat with no length"));
                            }
                            (lens[i - 1], 3 + b.take(2)? as usize)
                        }
                        17 => (0, 3 + b.take(3)? as usize),
                        _ => (0, 11 + b.take(7)? as usize),
                    };
                    if i + rep > hlit + hdist {
                        return Err(InflateError::Corrupt("too many lengths"));
                    }
                    lens[i..i + rep].fill(val);
                    i += rep;
                }
                if lens[256] == 0 {
                    return Err(InflateError::Corrupt("no end-of-block code"));
                }
                let lit = Huffman::new(&lens[..hlit])?;
                let dist = Huffman::new(&lens[hlit..])?;
                codes(&mut b, &mut out, &lit, &dist, max_out)?;
            }
            _ => return Err(InflateError::Corrupt("bad block type")),
        }
        if last == 1 {
            break;
        }
    }
    // Unused whole bytes in the bit buffer belong to whatever follows.
    let used = b.pos - (b.nbits / 8) as usize;
    Ok((out, used))
}

fn codes(
    b: &mut Bits,
    out: &mut Vec<u8>,
    lit: &Huffman,
    dist: &Huffman,
    max_out: usize,
) -> Result<(), InflateError> {
    loop {
        let sym = lit.decode(b)? as usize;
        if sym < 256 {
            if out.len() >= max_out {
                return Err(InflateError::TooLarge(max_out));
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Ok(());
        } else {
            let s = sym - 257;
            if s >= 29 {
                return Err(InflateError::Corrupt("bad length symbol"));
            }
            let len = LEN_BASE[s] as usize + b.take(LEN_EXTRA[s] as u32)? as usize;
            let d = dist.decode(b)? as usize;
            if d >= 30 {
                return Err(InflateError::Corrupt("bad distance symbol"));
            }
            let distance = DIST_BASE[d] as usize + b.take(DIST_EXTRA[d] as u32)? as usize;
            if distance > out.len() {
                return Err(InflateError::Corrupt("distance too far back"));
            }
            if out.len() + len > max_out {
                return Err(InflateError::TooLarge(max_out));
            }
            let start = out.len() - distance;
            for k in 0..len {
                let v = out[start + k];
                out.push(v);
            }
        }
    }
}

/// zlib stream (2-byte header, DEFLATE, Adler-32), as Python's `zlib.compress` writes.
pub fn zlib_decompress(data: &[u8], max_out: usize) -> Result<Vec<u8>, InflateError> {
    if data.len() < 2 {
        return Err(InflateError::Truncated);
    }
    let (cmf, flg) = (data[0], data[1]);
    if cmf & 0x0f != 8 || !((cmf as u16) << 8 | flg as u16).is_multiple_of(31) {
        return Err(InflateError::Corrupt("not a zlib stream"));
    }
    if flg & 0x20 != 0 {
        return Err(InflateError::Corrupt("preset dictionary"));
    }
    let (out, used) = inflate(&data[2..], max_out)?;
    if let Some(sum) = data.get(2 + used..2 + used + 4) {
        let want = u32::from_be_bytes([sum[0], sum[1], sum[2], sum[3]]);
        if adler32(&out) != want {
            return Err(InflateError::Corrupt("checksum mismatch"));
        }
    }
    Ok(out)
}

pub fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    (b << 16) | a
}

/// zlib stream made only of stored blocks: no compression, but valid. For tests
/// and for writing fixtures without a compressor.
pub fn zlib_store(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    let mut chunks = data.chunks(65535).peekable();
    if data.is_empty() {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    while let Some(c) = chunks.next() {
        out.push(if chunks.peek().is_none() { 1 } else { 0 });
        let n = c.len() as u16;
        out.extend_from_slice(&n.to_le_bytes());
        out.extend_from_slice(&(!n).to_le_bytes());
        out.extend_from_slice(c);
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // zlib.compress(b"hello hello hello hello world\n" * 20, 9) from CPython (fixed codes).
    const FIXED: &str = "78dacb48cdc9c957c8c020cbf38b7252b83246654765c9920500caaadc29";
    // zlib.compress("".join(f"line {i}: value {i*i%97}\n" for i in range(200)).encode(), 9)
    // (dynamic codes).
    const DYNAMIC: &str = concat!(
        "78da6597398e5c310c44739f628e206ae1e2db38703040c399e7fc63a3c5e247316b11927e8922eba95f9f7f7e",
        "7f8c9f1f5fbf5e7ffffdf8f1fa3f961ccb7b3c73bcdfe395e3788f37e6eb3b703230cf3ba01958778661cbbb87",
        "6740ef4722037e550864ae1b80ce79d74829b51b81569b3702b51980da955f825ccd39d01bf74402c12be540b1",
        "dd3c4e2896bbcf84e473574d488e9b9a09c9fb1e6b4272e48d40f3ce7da0397215349fd403cd7e0390acf7580b",
        "92e7cde08264bfab16249f2c08489ef7a00b92fd5ef08264bd87585515f97548969c53926f7a5669be910dcdfb",
        "2adcd0bcae9e0dcd9273a039b7a92cdf9c6e48f62b7043b265ed43b2e51c48b6dc27387206af3ac23b9fc95f3f",
        "8b159e4d873887cf799473718cf3759c737a82f3ae83ef4685ef4f27dfb12eae03dd5c2b7ab89e54b9e6d4b82e",
        "d5b97635a8bc6d7007987097d8e44eb2c5dd669b3bd20e77ad2977b61977bf393b8405bb880f761a1776239fec",
        "58bec8d47cb3eff9616f7465ff74238b756717f668463dd8cb43d8ee633211623134621356e2107742094c6144",
        "ae709e11b4878c419f91212c4546d32b63f1a1646c3eb98cc3e991a19d649c6719de5836a2c1ac10089a3d2098",
        "91561d521404d00a8320da038420ac72c58ab4b29662e1c1c2e00691a2e106ae855b4d66eb47292006166eee6c",
        "29247a46941d4266b3117940110b830d491e5ccc533fc098b7bf9aff49a1314d528a8d825987ed568a8e8a5033",
        "6e293e2ee80a4680142173ab2264a24476e38d1423134a529434cc3a8c3779701221eb0bbd6f1f4d44b112520b",
        "96799ed3f82e454ba4a6708904163091e622262ee3b48789143371b1054d5c7f51134552d84429697b51c9039c",
        "29f541ce2cde42274afcc1ce8cb487a0143cd152454f345ef113ed590045135b7bc14a211486500c856d144461",
        "2e45515890f5a77771b4dee7d14caf489a938aa4b04fefff181e2ccd23164d5355d114a65e3885f57bfb9b2345",
        "5460a4900ad8145381a4826a6e15fcbf4c1e50cdc8e6ff764555ccd1b68fb56f7917f494fd0ddc3a20dd",
    );

    fn lines() -> Vec<u8> {
        (0..200u32)
            .map(|i| format!("line {i}: value {}\n", i * i % 97))
            .collect::<String>()
            .into_bytes()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn stored_roundtrip() {
        let data: Vec<u8> = (0..200_000u32).map(|i| (i * 7 % 251) as u8).collect();
        assert_eq!(zlib_decompress(&zlib_store(&data), 1 << 20).unwrap(), data);
        assert_eq!(zlib_decompress(&zlib_store(b""), 10).unwrap(), b"");
    }

    #[test]
    fn real_zlib_streams() {
        let want = b"hello hello hello hello world\n".repeat(20);
        assert_eq!(zlib_decompress(&unhex(FIXED), 1 << 16).unwrap(), want);
        assert_eq!(zlib_decompress(&unhex(DYNAMIC), 1 << 16).unwrap(), lines());
    }

    #[test]
    fn output_cap() {
        let want = lines();
        assert_eq!(
            zlib_decompress(&unhex(DYNAMIC), want.len() - 1),
            Err(InflateError::TooLarge(want.len() - 1))
        );
    }

    #[test]
    fn garbage_never_panics() {
        let base = unhex(DYNAMIC);
        for cut in 0..base.len() {
            let _ = zlib_decompress(&base[..cut], 1 << 16);
        }
        let mut seed = 12345u32;
        for _ in 0..2000 {
            let mut d = base.clone();
            seed = seed.wrapping_mul(1103515245).wrapping_add(12345);
            let i = (seed as usize >> 8) % d.len();
            d[i] ^= 1 << (seed % 8);
            let _ = zlib_decompress(&d, 1 << 16);
        }
    }
}

//! Bounds-checked reads over untrusted bytes.
//!
//! Every executable we open may be malformed or hostile, so parsing code never
//! indexes slices directly. All reads go through these helpers and return
//! `Err` instead of panicking.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadError {
    pub offset: u64,
    pub wanted: u64,
    pub len: u64,
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "read of {} bytes at offset {:#x} is past the end of the data ({} bytes)",
            self.wanted, self.offset, self.len
        )
    }
}

impl std::error::Error for ReadError {}

pub type Result<T> = std::result::Result<T, ReadError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endian {
    Little,
    Big,
}

#[derive(Clone, Copy)]
pub struct Reader<'a> {
    data: &'a [u8],
    pub endian: Endian,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8], endian: Endian) -> Self {
        Reader { data, endian }
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    pub fn bytes(&self, offset: u64, n: u64) -> Result<&'a [u8]> {
        let err = ReadError {
            offset,
            wanted: n,
            len: self.data.len() as u64,
        };
        let start = usize::try_from(offset).map_err(|_| err.clone())?;
        let n = usize::try_from(n).map_err(|_| err.clone())?;
        let end = start.checked_add(n).ok_or_else(|| err.clone())?;
        self.data.get(start..end).ok_or(err)
    }

    fn array<const N: usize>(&self, offset: u64) -> Result<[u8; N]> {
        let s = self.bytes(offset, N as u64)?;
        let mut a = [0u8; N];
        a.copy_from_slice(s);
        Ok(a)
    }

    pub fn u8(&self, offset: u64) -> Result<u8> {
        Ok(self.array::<1>(offset)?[0])
    }

    pub fn u16(&self, offset: u64) -> Result<u16> {
        let a = self.array::<2>(offset)?;
        Ok(match self.endian {
            Endian::Little => u16::from_le_bytes(a),
            Endian::Big => u16::from_be_bytes(a),
        })
    }

    pub fn u32(&self, offset: u64) -> Result<u32> {
        let a = self.array::<4>(offset)?;
        Ok(match self.endian {
            Endian::Little => u32::from_le_bytes(a),
            Endian::Big => u32::from_be_bytes(a),
        })
    }

    pub fn u64(&self, offset: u64) -> Result<u64> {
        let a = self.array::<8>(offset)?;
        Ok(match self.endian {
            Endian::Little => u64::from_le_bytes(a),
            Endian::Big => u64::from_be_bytes(a),
        })
    }

    /// Read a 32- or 64-bit word depending on `wide`.
    pub fn word(&self, offset: u64, wide: bool) -> Result<u64> {
        if wide {
            self.u64(offset)
        } else {
            self.u32(offset).map(u64::from)
        }
    }

    /// NUL-terminated string starting at `offset`, at most `max` bytes.
    /// Invalid UTF-8 is replaced, never trusted.
    pub fn cstr(&self, offset: u64, max: usize) -> Result<String> {
        let start = usize::try_from(offset).map_err(|_| ReadError {
            offset,
            wanted: 1,
            len: self.data.len() as u64,
        })?;
        let rest = self
            .data
            .get(start..)
            .filter(|r| !r.is_empty())
            .ok_or(ReadError {
                offset,
                wanted: 1,
                len: self.data.len() as u64,
            })?;
        let limit = rest.len().min(max);
        let end = rest[..limit].iter().position(|&b| b == 0).unwrap_or(limit);
        Ok(String::from_utf8_lossy(&rest[..end]).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_both_endians() {
        let d = [0x01, 0x02, 0x03, 0x04];
        assert_eq!(Reader::new(&d, Endian::Little).u32(0).unwrap(), 0x0403_0201);
        assert_eq!(Reader::new(&d, Endian::Big).u32(0).unwrap(), 0x0102_0304);
    }

    #[test]
    fn out_of_bounds_is_an_error_not_a_panic() {
        let d = [0u8; 4];
        let r = Reader::new(&d, Endian::Little);
        assert!(r.u32(1).is_err());
        assert!(r.u64(0).is_err());
        assert!(r.bytes(u64::MAX, 2).is_err());
        assert!(r.cstr(4, 10).is_err());
    }

    #[test]
    fn cstr_stops_at_nul_or_limit() {
        let d = b"hello\0world";
        let r = Reader::new(d, Endian::Little);
        assert_eq!(r.cstr(0, 64).unwrap(), "hello");
        assert_eq!(r.cstr(6, 64).unwrap(), "world");
        assert_eq!(r.cstr(0, 3).unwrap(), "hel");
    }
}

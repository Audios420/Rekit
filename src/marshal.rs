//! Just enough of Python's `marshal` format to read a PyInstaller PYZ table of
//! contents: lists, tuples, dicts, ints, strings. Code objects are never parsed
//! here (they go to the decompiler as whole .pyc files).
//!
//! Handles the Python 2 (`t`/`R` interned strings) and Python 3 (`r` refs,
//! FLAG_REF) variants. Input is untrusted: depth, counts and lengths are capped.

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    None,
    Bool(bool),
    Int(i64),
    Str(String),
    Bytes(Vec<u8>),
    List(Vec<Value>),
    Dict(Vec<(Value, Value)>),
    /// Something this reader skips over but doesn't model (floats, code...).
    Other,
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            Value::Bool(b) => Some(*b as i64),
            _ => None,
        }
    }
    pub fn as_list(&self) -> Option<&[Value]> {
        match self {
            Value::List(v) => Some(v),
            _ => None,
        }
    }
}

struct Reader<'a> {
    d: &'a [u8],
    p: usize,
    refs: Vec<Value>,
    interned: Vec<String>,
    budget: usize,
}

const MAX_ITEMS: usize = 2_000_000;

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, String> {
        let b = *self.d.get(self.p).ok_or("marshal data cut short")?;
        self.p += 1;
        Ok(b)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.p.checked_add(n).ok_or("bad length")?;
        let s = self.d.get(self.p..end).ok_or("marshal data cut short")?;
        self.p = end;
        Ok(s)
    }
    fn i32(&mut self) -> Result<i32, String> {
        let b = self.take(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn len(&mut self) -> Result<usize, String> {
        let n = self.i32()?;
        if n < 0 || n as usize > self.d.len() {
            return Err("bad marshal length".into());
        }
        Ok(n as usize)
    }
    fn count(&mut self, n: usize) -> Result<(), String> {
        self.budget = self
            .budget
            .checked_sub(n.max(1))
            .ok_or("marshal data too large")?;
        Ok(())
    }

    fn value(&mut self, depth: u32) -> Result<Value, String> {
        if depth > 64 {
            return Err("marshal data nested too deeply".into());
        }
        self.count(1)?;
        let code = self.byte()?;
        let flag = code & 0x80 != 0;
        let t = code & 0x7f;
        // Containers are registered before their items, as CPython does.
        let slot = if flag && matches!(t, b'(' | b')' | b'[' | b'{') {
            self.refs.push(Value::None);
            Some(self.refs.len() - 1)
        } else {
            None
        };
        let v = match t {
            b'0' => return Err("unexpected NULL".into()),
            b'N' => Value::None,
            b'F' => Value::Bool(false),
            b'T' => Value::Bool(true),
            b'S' | b'.' => Value::Other,
            b'i' => Value::Int(self.i32()? as i64),
            b'I' => {
                let b = self.take(8)?;
                Value::Int(i64::from_le_bytes(b.try_into().unwrap()))
            }
            b'l' => {
                let n = self.i32()?;
                let digits = n.unsigned_abs() as usize;
                if digits > 1000 {
                    return Err("long too large".into());
                }
                let mut v: i128 = 0;
                let raw = self.take(digits * 2)?;
                for k in (0..digits).rev() {
                    let dgt = u16::from_le_bytes([raw[2 * k], raw[2 * k + 1]]) as i128;
                    v = v.saturating_mul(1 << 15).saturating_add(dgt);
                }
                if n < 0 {
                    v = -v;
                }
                Value::Int(v.clamp(i64::MIN as i128, i64::MAX as i128) as i64)
            }
            b'g' => {
                self.take(8)?;
                Value::Other
            }
            b'f' => {
                let n = self.byte()? as usize;
                self.take(n)?;
                Value::Other
            }
            b'y' => {
                self.take(16)?;
                Value::Other
            }
            b'x' => {
                for _ in 0..2 {
                    let n = self.byte()? as usize;
                    self.take(n)?;
                }
                Value::Other
            }
            b's' => {
                let n = self.len()?;
                Value::Bytes(self.take(n)?.to_vec())
            }
            b't' => {
                // Python 2: interned str. Python 3: interned unicode.
                let n = self.len()?;
                let s = String::from_utf8_lossy(self.take(n)?).into_owned();
                self.interned.push(s.clone());
                Value::Str(s)
            }
            b'R' => {
                let i = self.len()?;
                Value::Str(self.interned.get(i).cloned().ok_or("bad string ref")?)
            }
            b'u' | b'a' | b'A' => {
                let n = self.len()?;
                Value::Str(String::from_utf8_lossy(self.take(n)?).into_owned())
            }
            b'z' | b'Z' => {
                let n = self.byte()? as usize;
                Value::Str(String::from_utf8_lossy(self.take(n)?).into_owned())
            }
            b'r' => {
                let i = self.len()?;
                return self.refs.get(i).cloned().ok_or_else(|| "bad ref".into());
            }
            b'(' | b'[' | b'<' | b'>' => {
                let n = self.len()?;
                self.count(n)?;
                let mut items = Vec::with_capacity(n.min(4096));
                for _ in 0..n {
                    items.push(self.value(depth + 1)?);
                }
                Value::List(items)
            }
            b')' => {
                let n = self.byte()? as usize;
                let mut items = Vec::with_capacity(n);
                for _ in 0..n {
                    items.push(self.value(depth + 1)?);
                }
                Value::List(items)
            }
            b'{' => {
                let mut items = Vec::new();
                loop {
                    if self.d.get(self.p) == Some(&b'0') {
                        self.p += 1;
                        break;
                    }
                    let k = self.value(depth + 1)?;
                    let v = self.value(depth + 1)?;
                    items.push((k, v));
                }
                Value::Dict(items)
            }
            b'c' => return Err("code objects aren't read by this reader".into()),
            other => return Err(format!("unknown marshal type {:?}", other as char)),
        };
        match slot {
            Some(i) => self.refs[i] = v.clone(),
            None if flag => self.refs.push(v.clone()),
            None => {}
        }
        Ok(v)
    }
}

/// Read one marshalled value from the start of `data`.
pub fn load(data: &[u8]) -> Result<Value, String> {
    let mut r = Reader {
        d: data,
        p: 0,
        refs: Vec::new(),
        interned: Vec::new(),
        budget: MAX_ITEMS,
    };
    r.value(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn py3_pyz_toc() {
        // marshal.dumps([("game", (0, 17, 120)), ("game.util", (0, 137, 64))]) from CPython 3.13.
        let d = b"[\x02\x00\x00\x00\xa9\x02\xda\x04game\xa9\x03\xe9\x00\x00\x00\x00\xe9\x11\x00\x00\x00\xe9\x78\x00\x00\x00\xa9\x02\xfa\x09game.util\xa9\x03r\x03\x00\x00\x00\xe9\x89\x00\x00\x00\xe9\x40\x00\x00\x00";
        let v = load(d).unwrap();
        let l = v.as_list().unwrap();
        assert_eq!(l.len(), 2);
        let e = l[1].as_list().unwrap();
        assert_eq!(e[0].as_str(), Some("game.util"));
        let t = e[1].as_list().unwrap();
        assert_eq!(
            (t[0].as_int(), t[1].as_int(), t[2].as_int()),
            (Some(0), Some(137), Some(64))
        );
    }

    #[test]
    fn py2_dict_with_string_refs() {
        // Python 2: {"a": (0, 1, 2), "b": (0, 3, 4)} with interned 't' strings.
        let mut d = vec![b'{'];
        d.extend_from_slice(b"t\x01\x00\x00\x00a(\x03\x00\x00\x00i\x00\x00\x00\x00i\x01\x00\x00\x00i\x02\x00\x00\x00");
        d.extend_from_slice(b"R\x00\x00\x00\x00(\x03\x00\x00\x00i\x00\x00\x00\x00i\x03\x00\x00\x00i\x04\x00\x00\x00");
        d.push(b'0');
        match load(&d).unwrap() {
            Value::Dict(items) => {
                assert_eq!(items.len(), 2);
                assert_eq!(items[1].0.as_str(), Some("a"));
            }
            v => panic!("{v:?}"),
        }
    }

    #[test]
    fn garbage_never_panics() {
        let d = b"[\x02\x00\x00\x00\xa9\x02\xda\x04game\xa9\x03\xe9\x00\x00\x00\x00\xe9\x11\x00\x00\x00\xe9\x78\x00\x00\x00\xa9\x02\xfa\x09game.util\xa9\x03r\x03\x00\x00\x00\xe9\x89\x00\x00\x00\xe9\x40\x00\x00\x00";
        for cut in 0..d.len() {
            let _ = load(&d[..cut]);
        }
        for i in 0..d.len() {
            for bit in 0..8 {
                let mut x = d.to_vec();
                x[i] ^= 1 << bit;
                let _ = load(&x);
            }
        }
        let _ = load(&[b'['; 10000]);
        let _ = load(b"[\xff\xff\xff\x7f");
    }
}

//! Find human-readable text in a binary: ASCII and UTF-16LE (Windows) strings.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Ascii,
    Utf16Le,
}

impl Encoding {
    pub fn as_str(self) -> &'static str {
        match self {
            Encoding::Ascii => "ascii",
            Encoding::Utf16Le => "utf16le",
        }
    }
}

#[derive(Debug, Clone)]
pub struct FoundString {
    pub offset: u64,
    pub encoding: Encoding,
    pub text: String,
}

#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub min_len: usize,
    pub ascii: bool,
    pub utf16: bool,
    /// Longest string kept; longer runs are truncated (tables of junk, mostly).
    pub max_len: usize,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            min_len: 4,
            ascii: true,
            utf16: true,
            max_len: 4096,
        }
    }
}

fn printable(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || b == b'\t'
}

/// Scan `data` (which starts at file offset `base`).
pub fn find(data: &[u8], base: u64, opts: Options) -> Vec<FoundString> {
    let mut out = Vec::new();
    if opts.ascii {
        scan_ascii(data, base, opts, &mut out);
    }
    if opts.utf16 {
        scan_utf16(data, base, opts, &mut out);
    }
    out.sort_by_key(|s| s.offset);
    out
}

fn scan_ascii(data: &[u8], base: u64, opts: Options, out: &mut Vec<FoundString>) {
    let mut start = None;
    for (i, &b) in data.iter().chain(std::iter::once(&0u8)).enumerate() {
        match (printable(b), start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                if i - s >= opts.min_len {
                    let end = i.min(s + opts.max_len);
                    out.push(FoundString {
                        offset: base + s as u64,
                        encoding: Encoding::Ascii,
                        text: String::from_utf8_lossy(&data[s..end]).into_owned(),
                    });
                }
                start = None;
            }
            _ => {}
        }
    }
}

fn scan_utf16(data: &[u8], base: u64, opts: Options, out: &mut Vec<FoundString>) {
    // Try both alignments; real UTF-16 strings can start on odd offsets in packed data.
    for align in 0..2 {
        let mut i = align;
        let mut start: Option<usize> = None;
        let mut text = String::new();
        loop {
            let unit = if i + 1 < data.len() {
                Some((data[i], data[i + 1]))
            } else {
                None
            };
            let is_char = matches!(unit, Some((lo, 0)) if printable(lo));
            match (is_char, start) {
                (true, None) => {
                    start = Some(i);
                    text.clear();
                    text.push(unit.unwrap().0 as char);
                }
                (true, Some(_)) => {
                    if text.len() < opts.max_len {
                        text.push(unit.unwrap().0 as char);
                    }
                }
                (false, Some(s)) => {
                    if text.len() >= opts.min_len {
                        out.push(FoundString {
                            offset: base + s as u64,
                            encoding: Encoding::Utf16Le,
                            text: text.clone(),
                        });
                    }
                    start = None;
                }
                (false, None) => {}
            }
            if unit.is_none() {
                break;
            }
            i += 2;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_ascii() {
        let d = b"\x00\x01Hello, world\x00ab\x00Score: %d\xff";
        let s = find(
            d,
            100,
            Options {
                utf16: false,
                ..Default::default()
            },
        );
        let texts: Vec<_> = s.iter().map(|x| (x.offset, x.text.as_str())).collect();
        assert_eq!(texts, vec![(102, "Hello, world"), (118, "Score: %d")]);
    }

    #[test]
    fn finds_utf16le_at_either_alignment() {
        let mut d = vec![0xffu8];
        for c in "Game Over".bytes() {
            d.push(c);
            d.push(0);
        }
        d.extend([0, 0]);
        let s = find(
            &d,
            0,
            Options {
                ascii: false,
                ..Default::default()
            },
        );
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].text, "Game Over");
        assert_eq!(s[0].offset, 1);
    }

    #[test]
    fn string_at_end_of_data() {
        let s = find(
            b"\x00tail",
            0,
            Options {
                utf16: false,
                ..Default::default()
            },
        );
        assert_eq!(s[0].text, "tail");
    }
}

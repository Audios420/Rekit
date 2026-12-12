//! x86 / x86-64 disassembly listing.
//!
//! Text formatting needs iced-x86 (`--features disasm`). Naming (labels and
//! `; comments`) comes from an optional [`Analysis`], and works with any decoder.

use crate::analysis::Analysis;
use crate::binary::{Binary, SymbolIndex};
use crate::decode::Insn;

#[derive(Debug, Clone)]
pub struct Line {
    pub addr: u64,
    pub bytes: Vec<u8>,
    pub text: String,
    /// Function name if one starts here.
    pub label: Option<String>,
    /// What a call/jump/memory operand refers to: a name or a quoted string.
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub max_instructions: usize,
    /// Stop after the first `ret` (handy for "show me this function").
    pub stop_at_ret: bool,
}

/// Explain what an instruction refers to, e.g. `KERNEL32!ExitProcess`,
/// `sub_401040`, or `"HIGH SCORE: %d"`.
pub fn describe(bin: &Binary, an: Option<&Analysis>, data: &[u8], insn: &Insn) -> Option<String> {
    describe_with(bin, &bin.symbol_index(), an, data, insn)
}

fn describe_with(
    bin: &Binary,
    index: &SymbolIndex,
    an: Option<&Analysis>,
    data: &[u8],
    insn: &Insn,
) -> Option<String> {
    let name = |a: u64| {
        an.and_then(|an| an.name_of(bin, a))
            .or_else(|| index.at(a, false).map(|i| bin.symbols[i].name.clone()))
    };
    if let Some(t) = insn.target {
        if let Some(n) = name(t) {
            return Some(n);
        }
    }
    let m = insn.mem_ref?;
    if let Some(n) = name(m) {
        return Some(n);
    }
    string_at(bin, data, m).map(|s| format!("\"{s}\""))
}

/// A short readable string (ASCII or UTF-16LE) at a virtual address, if there is one.
pub fn string_at(bin: &Binary, data: &[u8], addr: u64) -> Option<String> {
    let off = bin.addr_to_offset(addr)? as usize;
    let bytes = data.get(off..)?;
    let printable = |b: u8| (0x20..=0x7e).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t');
    let esc = |b: u8| match b {
        b'\n' => "\\n".to_string(),
        b'\r' => "\\r".to_string(),
        b'\t' => "\\t".to_string(),
        b'"' => "\\\"".to_string(),
        b => (b as char).to_string(),
    };
    let ascii: Vec<u8> = bytes
        .iter()
        .copied()
        .take(200)
        .take_while(|&b| b != 0)
        .collect();
    if ascii.len() >= 3 && ascii.iter().all(|&b| printable(b)) && bytes.get(ascii.len()) == Some(&0)
    {
        return Some(ascii.into_iter().map(esc).collect());
    }
    let mut s = String::new();
    for pair in bytes.as_chunks::<2>().0.iter().take(200) {
        match (pair[0], pair[1]) {
            (0, 0) => break,
            (c, 0) if printable(c) => s.push_str(&esc(c)),
            _ => return None,
        }
    }
    (s.len() >= 3).then(|| format!("{s} (utf16)"))
}

/// Disassemble starting at virtual address `addr`.
pub fn disassemble(
    bin: &Binary,
    data: &[u8],
    addr: u64,
    opts: Options,
    an: Option<&Analysis>,
) -> Result<Vec<Line>, String> {
    let bitness = bin.arch.x86_bitness().ok_or_else(|| {
        format!(
            "disassembly supports x86 and x86-64 only (this file is {})",
            bin.arch
        )
    })?;
    let offset = bin
        .addr_to_offset(addr)
        .ok_or_else(|| format!("address {addr:#x} is not backed by bytes in the file"))?;
    let end = bin
        .section_for_addr(addr)
        .map(|s| s.offset + s.size)
        .unwrap_or(data.len() as u64)
        .min(data.len() as u64);
    let start = usize::try_from(offset).map_err(|_| "offset too large".to_string())?;
    let end = usize::try_from(end).map_err(|_| "offset too large".to_string())?;
    let bytes = data.get(start..end).ok_or("address range outside file")?;
    listing(bin, data, bytes, addr, bitness, opts, an)
}

#[cfg(feature = "disasm")]
fn listing(
    bin: &Binary,
    data: &[u8],
    bytes: &[u8],
    addr: u64,
    bitness: u32,
    opts: Options,
    an: Option<&Analysis>,
) -> Result<Vec<Line>, String> {
    use crate::decode::{Flow, IcedDecoder, InsnDecoder};
    use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, NasmFormatter};

    let mut decoder = Decoder::with_ip(bitness, bytes, addr, DecoderOptions::NONE);
    let mut formatter = NasmFormatter::new();
    formatter.options_mut().set_first_operand_char_index(8);
    formatter.options_mut().set_hex_prefix("0x");
    formatter.options_mut().set_hex_suffix("");

    let index = bin.symbol_index();
    let mut lines = Vec::new();
    let mut instr = Instruction::default();
    let mut text = String::new();
    while decoder.can_decode() && lines.len() < opts.max_instructions {
        decoder.decode_out(&mut instr);
        text.clear();
        formatter.format(&instr, &mut text);
        let rel = (instr.ip() - addr) as usize;
        let raw = bytes.get(rel..rel + instr.len()).unwrap_or(&[]);
        let facts = IcedDecoder.decode(raw, instr.ip(), bitness);
        let label = an
            .and_then(|a| a.functions.get(&instr.ip()).map(|f| f.name.clone()))
            .or_else(|| {
                index
                    .at(instr.ip(), true)
                    .map(|i| bin.symbols[i].name.clone())
            });
        lines.push(Line {
            addr: instr.ip(),
            bytes: raw.to_vec(),
            text: if instr.is_invalid() {
                "(bad)".into()
            } else {
                text.clone()
            },
            label,
            comment: facts
                .as_ref()
                .and_then(|i| describe_with(bin, &index, an, data, i)),
        });
        if opts.stop_at_ret && facts.map(|i| i.flow) == Some(Flow::Return) {
            break;
        }
    }
    Ok(lines)
}

#[cfg(not(feature = "disasm"))]
fn listing(
    _: &Binary,
    _: &[u8],
    _: &[u8],
    _: u64,
    _: u32,
    _: Options,
    _: Option<&Analysis>,
) -> Result<Vec<Line>, String> {
    Err(NO_DECODER.into())
}

pub const NO_DECODER: &str =
    "this build has no x86 decoder. Rebuild with: cargo build --release --features disasm";

pub const AVAILABLE: bool = cfg!(feature = "disasm");

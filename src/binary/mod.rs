//! A format-neutral model of an executable, filled in by the PE and ELF parsers.

pub mod eh_frame;
pub mod elf;
pub mod mz;
pub mod pe;

use crate::json::{hex, Json};
use std::collections::HashMap;
use std::fmt;

/// Most symbols any parser keeps from one file, across all its tables.
pub const MAX_SYMBOLS: usize = 1_000_000;
/// Most imports any parser keeps from one file. Real programs import a few
/// thousand at most; the cap stops a small crafted file from expanding into
/// hundreds of millions of entries.
pub const MAX_IMPORTS: usize = 200_000;

/// Lookups by address and by name over `Binary::symbols`, built once so that
/// per-instruction and per-function lookups don't scan every symbol.
#[derive(Debug, Default, Clone)]
pub struct SymbolIndex {
    /// Address -> first symbol there (any kind).
    any_at: HashMap<u64, usize>,
    /// Address -> first function symbol there.
    func_at: HashMap<u64, usize>,
    /// Name -> first symbol with that name.
    named: HashMap<String, usize>,
}

impl SymbolIndex {
    pub fn new(symbols: &[Symbol]) -> Self {
        let mut ix = SymbolIndex::default();
        for (i, s) in symbols.iter().enumerate() {
            ix.any_at.entry(s.addr).or_insert(i);
            if s.is_function {
                ix.func_at.entry(s.addr).or_insert(i);
            }
            ix.named.entry(s.name.clone()).or_insert(i);
        }
        ix
    }

    /// Index of the first symbol at `addr` (functions only if `func_only`).
    pub fn at(&self, addr: u64, func_only: bool) -> Option<usize> {
        if func_only {
            self.func_at.get(&addr).copied()
        } else {
            self.any_at.get(&addr).copied()
        }
    }

    pub fn named(&self, name: &str) -> Option<usize> {
        self.named.get(name).copied()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Pe,
    Elf,
    MachO,
    /// A plain MS-DOS program.
    Mz,
    /// 16-bit Windows / OS/2 (New Executable).
    Ne,
    /// 32-bit DOS extender, VxD or OS/2 (Linear Executable, LE or LX).
    Le,
    Unknown,
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Format::Pe => "PE",
            Format::Elf => "ELF",
            Format::MachO => "Mach-O",
            Format::Mz => "MS-DOS",
            Format::Ne => "NE",
            Format::Le => "LE",
            Format::Unknown => "unknown",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    /// 16-bit x86 (real mode DOS, 16-bit Windows). Addresses are segment << 16 | offset.
    X86_16,
    X86,
    X86_64,
    Arm,
    Arm64,
    Other(u32),
}

impl Arch {
    /// Bitness for the x86 disassembler, if this is an x86 target.
    pub fn x86_bitness(self) -> Option<u32> {
        match self {
            Arch::X86_16 => Some(16),
            Arch::X86 => Some(32),
            Arch::X86_64 => Some(64),
            _ => None,
        }
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Arch::X86_16 => f.write_str("x86 (16-bit)"),
            Arch::X86 => f.write_str("x86"),
            Arch::X86_64 => f.write_str("x86-64"),
            Arch::Arm => f.write_str("ARM"),
            Arch::Arm64 => f.write_str("ARM64"),
            Arch::Other(m) => write!(f, "other ({m:#x})"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    /// Virtual address once loaded (includes image base for PE).
    pub addr: u64,
    pub vsize: u64,
    pub offset: u64,
    pub size: u64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

impl Section {
    pub fn perms(&self) -> String {
        format!(
            "{}{}{}",
            if self.readable { 'r' } else { '-' },
            if self.writable { 'w' } else { '-' },
            if self.executable { 'x' } else { '-' }
        )
    }

    pub fn contains_addr(&self, addr: u64) -> bool {
        let span = self.vsize.max(self.size);
        addr >= self.addr && addr < self.addr.saturating_add(span)
    }
}

#[derive(Debug, Clone)]
pub struct Import {
    pub library: String,
    /// Function name, or `#<ordinal>` for imports by ordinal.
    pub name: String,
    /// Address of the pointer slot the loader fills in (PE IAT entry, ELF GOT entry).
    /// Code calls the import indirectly through this slot.
    pub slot: Option<u64>,
}

impl Import {
    /// "KERNEL32!ExitProcess" for PE, plain "printf" for ELF.
    pub fn display_name(&self) -> String {
        let lib = self
            .library
            .rsplit_once('.')
            .map(|(a, _)| a)
            .unwrap_or(&self.library);
        if lib.is_empty() || lib.starts_with("lib") {
            self.name.clone()
        } else {
            format!("{lib}!{}", self.name)
        }
    }
}

/// A place the file itself says a function starts (e.g. PE x64 .pdata).
#[derive(Debug, Clone)]
pub struct FuncHint {
    pub addr: u64,
    pub end: Option<u64>,
    pub source: &'static str,
}

#[derive(Debug, Clone)]
pub struct Symbol {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    pub is_function: bool,
}

#[derive(Debug, Clone)]
pub struct Binary {
    pub format: Format,
    pub arch: Arch,
    pub bits: u32,
    /// e.g. "executable", "DLL", "shared object"
    pub kind: String,
    pub entry: Option<u64>,
    pub image_base: u64,
    pub sections: Vec<Section>,
    pub imports: Vec<Import>,
    pub symbols: Vec<Symbol>,
    pub func_hints: Vec<FuncHint>,
    /// PE version resource strings: ("ProductName", "My Game"), ("FileVersion", ...).
    pub version_info: Vec<(String, String)>,
    /// A .NET assembly (decompile with ILSpy, not Ghidra).
    pub is_dotnet: bool,
    /// Facts worth calling out: ".NET assembly", "GUI subsystem", "stripped", ...
    pub notes: Vec<String>,
    /// Problems hit while parsing. Parsing keeps going where it safely can.
    pub warnings: Vec<String>,
    pub file_size: u64,
    /// 16-bit code: where the program's data segment (DGROUP) starts, so
    /// `[0x1234]` can be read as DS:1234.
    pub data_seg: Option<u64>,
    /// Places the loader patches (NE relocations): address -> what goes there,
    /// "KERNEL.InitTask" or "0002:0010".
    pub fixups: std::collections::BTreeMap<u64, String>,
    /// 16-bit words the loader writes before the program runs (DOS
    /// relocations, NE fixups): (address, value), in this file's addresses.
    pub patches: Vec<(u64, u16)>,
    /// Made-up addresses standing for imported functions that 16-bit code
    /// calls directly (NE far calls): (address, "KERNEL.InitTask").
    pub stubs: Vec<(u64, String)>,
}

impl Binary {
    pub fn empty(format: Format, file_size: u64) -> Self {
        Binary {
            format,
            arch: Arch::Other(0),
            bits: 0,
            kind: String::new(),
            entry: None,
            image_base: 0,
            sections: Vec::new(),
            imports: Vec::new(),
            symbols: Vec::new(),
            func_hints: Vec::new(),
            version_info: Vec::new(),
            is_dotnet: false,
            notes: Vec::new(),
            warnings: Vec::new(),
            file_size,
            data_seg: None,
            fixups: Default::default(),
            patches: Vec::new(),
            stubs: Vec::new(),
        }
    }

    /// Translate a virtual address into a file offset.
    pub fn addr_to_offset(&self, addr: u64) -> Option<u64> {
        let s = self
            .sections
            .iter()
            .find(|s| s.size > 0 && addr >= s.addr && addr < s.addr.saturating_add(s.size))?;
        s.offset.checked_add(addr - s.addr)
    }

    /// Translate a file offset into a virtual address (inverse of `addr_to_offset`).
    pub fn offset_to_addr(&self, off: u64) -> Option<u64> {
        let s = self.sections.iter().find(|s| {
            s.size > 0 && s.addr != 0 && off >= s.offset && off < s.offset.saturating_add(s.size)
        })?;
        s.addr.checked_add(off - s.offset)
    }

    /// True if `addr` is inside an executable section backed by file bytes.
    pub fn is_code(&self, addr: u64) -> bool {
        self.sections.iter().any(|s| {
            s.executable && s.size > 0 && addr >= s.addr && addr < s.addr.saturating_add(s.size)
        })
    }

    pub fn section_for_addr(&self, addr: u64) -> Option<&Section> {
        self.sections.iter().find(|s| s.contains_addr(addr))
    }

    /// Build lookups over `symbols`. Build it again after changing `symbols`.
    pub fn symbol_index(&self) -> SymbolIndex {
        SymbolIndex::new(&self.symbols)
    }

    pub fn symbol_named(&self, name: &str) -> Option<&Symbol> {
        self.symbols.iter().find(|s| s.name == name)
    }

    /// Function symbol exactly at `addr`, for labelling disassembly. Scans every
    /// symbol: for many lookups, use `symbol_index()` once instead.
    pub fn symbol_at(&self, addr: u64) -> Option<&Symbol> {
        self.symbols
            .iter()
            .find(|s| s.addr == addr && s.is_function)
    }

    pub fn to_json(&self) -> Json {
        Json::obj()
            .field("format", self.format.to_string())
            .field("arch", self.arch.to_string())
            .field("bits", self.bits)
            .field("kind", self.kind.clone())
            .field("entry", self.entry.map(hex).unwrap_or(Json::Null))
            .field("image_base", hex(self.image_base))
            .field("file_size", self.file_size)
            .field("section_count", self.sections.len())
            .field("import_count", self.imports.len())
            .field("symbol_count", self.symbols.len())
            .field(
                "version_info",
                Json::Obj(
                    self.version_info
                        .iter()
                        .map(|(k, v)| (k.clone(), Json::from(v.clone())))
                        .collect(),
                ),
            )
            .field("notes", self.notes.clone())
            .field("warnings", self.warnings.clone())
            .build()
    }
}

#[derive(Debug)]
pub enum ParseError {
    TooSmall,
    Unrecognized,
    Malformed(String),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::TooSmall => f.write_str("file is too small to be an executable"),
            ParseError::Unrecognized => f.write_str(
                "not a recognized executable format (PE, MS-DOS, NE, LE, ELF or Mach-O)",
            ),
            ParseError::Malformed(m) => write!(f, "malformed file: {m}"),
        }
    }
}

impl std::error::Error for ParseError {}

impl From<crate::reader::ReadError> for ParseError {
    fn from(e: crate::reader::ReadError) -> Self {
        ParseError::Malformed(e.to_string())
    }
}

pub fn detect(data: &[u8]) -> Format {
    match data {
        [b'M', b'Z', ..] | [b'Z', b'M', ..] => Format::Pe,
        [0x7f, b'E', b'L', b'F', ..] => Format::Elf,
        [0xfe, 0xed, 0xfa, 0xce | 0xcf, ..]
        | [0xce | 0xcf, 0xfa, 0xed, 0xfe, ..]
        | [0xca, 0xfe, 0xba, 0xbe, ..] => Format::MachO,
        _ => Format::Unknown,
    }
}

/// Parse any supported executable.
pub fn parse(data: &[u8]) -> Result<Binary, ParseError> {
    if data.len() < 4 {
        return Err(ParseError::TooSmall);
    }
    match detect(data) {
        Format::Pe => match mz::new_header(data) {
            (mz::NewHeader::Pe, _) => pe::parse(data),
            (mz::NewHeader::Ne, at) => mz::parse_ne(data, at),
            (mz::NewHeader::Le, at) => mz::parse_le(data, at, false),
            (mz::NewHeader::Lx, at) => mz::parse_le(data, at, true),
            (mz::NewHeader::None, _) => mz::parse_dos(data),
        },
        Format::Elf => elf::parse(data),
        Format::MachO => {
            let mut b = Binary::empty(Format::MachO, data.len() as u64);
            b.warnings
                .push("Mach-O detected; detailed parsing is on the roadmap (v0.2)".into());
            Ok(b)
        }
        Format::Mz | Format::Ne | Format::Le | Format::Unknown => Err(ParseError::Unrecognized),
    }
}

//! rekit: a small reverse engineering toolkit.
//!
//! Layers, bottom up:
//! - [`reader`]: bounds-checked reads over untrusted bytes
//! - [`binary`]: PE and ELF parsers producing one format-neutral [`binary::Binary`]
//! - [`strings`]: ASCII / UTF-16 string extraction
//! - [`decode`]: the instruction-decoder interface analysis is written against
//! - [`analysis`]: function discovery, call graph, cross-references
//! - [`decompile`]: Ghidra (headless) and ILSpy integration
//! - [`batch`]: unattended runs over many files, governed by a rules file
//! - [`serve`]: the web UI on http://localhost
//! - [`disasm`]: x86 disassembly (feature `disasm`)
//! - [`json`]: dependency-free JSON writer and parser
//! - [`project`]: your renames and comments, saved beside the binary
//! - [`recover`]: drop in a program, get its source back (picks the right path per file type)
//! - [`unpack`]: take the programs out of a .zip (Automatic accepts zips)
//! - [`installer`]: installers and archives (Inno Setup, NSIS, .7z, .cab, .msi, DOS self-extractors)
//! - [`zip`], [`inflate`], [`marshal`]: readers for zips, zlib and Python marshal data

pub mod analysis;
pub mod batch;
pub mod binary;
pub mod decode;
pub mod decompile;
pub mod disasm;
pub mod export;
pub mod hash;
pub mod inflate;
pub mod installer;
pub mod json;
pub mod marshal;
pub mod mcp;
pub mod proc;
pub mod project;
pub mod reader;
pub mod recover;
pub mod serve;
pub mod strings;
pub mod unpack;
pub mod zip;

/// Classic hexdump lines: offset, 16 hex bytes, ASCII column.
pub fn hexdump(data: &[u8], base: u64) -> Vec<String> {
    data.chunks(16)
        .enumerate()
        .map(|(i, chunk)| {
            let mut hex = String::with_capacity(49);
            for (j, b) in chunk.iter().enumerate() {
                if j == 8 {
                    hex.push(' ');
                }
                hex.push_str(&format!("{b:02x} "));
            }
            let ascii: String = chunk
                .iter()
                .map(|&b| {
                    if (0x20..=0x7e).contains(&b) {
                        b as char
                    } else {
                        '.'
                    }
                })
                .collect();
            format!("{:08x}  {:<49} |{}|", base + (i as u64) * 16, hex, ascii)
        })
        .collect()
}

/// The decoder this build ships with, if any (`--features disasm`).
pub fn default_decoder() -> Option<Box<dyn decode::InsnDecoder>> {
    #[cfg(feature = "disasm")]
    {
        Some(Box::new(decode::IcedDecoder))
    }
    #[cfg(not(feature = "disasm"))]
    {
        None
    }
}

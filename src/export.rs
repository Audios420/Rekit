//! `rekit export`: turn decompiled code into a project you can build and test.
//!
//! - **.NET**: ILSpy writes a real C# project (`.csproj`); `dotnet build` compiles it.
//! - **Native (C/C++)**: Ghidra's C is not directly compilable: it uses its own
//!   types (`undefined4`, `CONCAT44`), refers to data by address (`DAT_00403010`)
//!   and has no headers. This module writes the missing pieces:
//!
//!   ```text
//!   include/ghidra.h     every Ghidra type and helper macro, as real C
//!   include/globals.h    extern declarations for each data symbol the code uses
//!   include/functions.h  a prototype for every recovered function
//!   src/*.c              one file per function
//!   src/globals.c        definitions of those data symbols (zeroed) so it links
//!   tests/test_main.c    a place to call recovered functions and check results
//!   Makefile, CMakeLists.txt, BUILD_REPORT.md
//!   ```
//!
//!   then compiles every function on its own and reports which ones build and
//!   what the first error is for the rest. That turns "decompiled pseudo-C"
//!   into a project you fix one function at a time.

use crate::binary::Binary;
use crate::decompile::prototypes;
use crate::decompile::structs::Struct;
use crate::decompile::{Decompiled, Global};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

// ------------------------------------------------------------------ ghidra.h

fn utype(bytes: u32) -> &'static str {
    match bytes {
        1 => "uint8_t",
        2 => "uint16_t",
        3 | 4 => "uint32_t",
        5..=8 => "uint64_t",
        _ => "__uint128_t",
    }
}

fn stype(bytes: u32) -> &'static str {
    match bytes {
        1 => "int8_t",
        2 => "int16_t",
        3 | 4 => "int32_t",
        5..=8 => "int64_t",
        _ => "__int128_t",
    }
}

fn mask(bytes: u32) -> String {
    if bytes >= 8 {
        "(~(uint64_t)0)".into()
    } else {
        format!("((uint64_t)0x{:x})", (1u64 << (bytes * 8)) - 1)
    }
}

/// C definitions for everything Ghidra's decompiler output assumes exists.
pub fn ghidra_header() -> String {
    let mut h = String::from(
        r#"/* ghidra.h: written by rekit export.
 * Makes Ghidra's decompiler output compile as ordinary C (gcc or clang,
 * -std=gnu11). Types and helper macros follow Ghidra's own definitions. */
#ifndef REKIT_GHIDRA_H
#define REKIT_GHIDRA_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <math.h>

/* ---- sized "don't know the type yet" values ---- */
typedef uint8_t  undefined;
typedef uint8_t  undefined1;
typedef uint16_t undefined2;
typedef uint32_t undefined3;
typedef uint32_t undefined4;
typedef uint64_t undefined5;
typedef uint64_t undefined6;
typedef uint64_t undefined7;
typedef uint64_t undefined8;
#if defined(__SIZEOF_INT128__)
typedef __uint128_t undefined16;
typedef __uint128_t unkuint16;
typedef __int128_t  unkint16;
#endif

/* ---- odd-sized integers (int3, uint7...) Ghidra uses for partial registers ---- */
typedef int32_t int3;
typedef uint32_t uint3;
typedef int64_t int5;
typedef uint64_t uint5;
typedef int64_t int6;
typedef uint64_t uint6;
typedef int64_t int7;
typedef uint64_t uint7;

/* ---- Ghidra's names for ordinary types ---- */
typedef uint8_t  byte;
typedef uint8_t  uchar;
typedef int8_t   sbyte;
typedef uint16_t ushort;
typedef uint16_t word;
typedef uint32_t uint;
typedef uint32_t dword;
typedef unsigned long ulong;
typedef long long longlong;
typedef unsigned long long ulonglong;
typedef uint64_t qword;
typedef uint16_t wchar16;
typedef uint32_t wchar32;
typedef uint32_t ImageBaseOffset32;
typedef void *pointer;
typedef uint32_t pointer32;
typedef uint64_t pointer64;
typedef long double float10;
typedef long double unkbyte10;
typedef float float4;
typedef double float8;
/* A function of unknown signature: "(*(code *)p)(...)" calls through it. */
typedef void code();

/* ---- calling conventions (meaningful only on 32-bit Windows) ---- */
#if !defined(_MSC_VER) && !defined(__MINGW32__)
#define __cdecl
#define __stdcall
#define __fastcall
#define __thiscall
#define __vectorcall
#define __pascal
#endif
/* 16-bit DOS / Windows 3.x conventions: near and far calls, which a flat
   32/64-bit build doesn't have. */
#define __stdcall16near
#define __stdcall16far
#define __cdecl16near
#define __cdecl16far
#define __regcall

/* ---- things Ghidra emits for instructions with no C equivalent ---- */
#define halt_baddata() __builtin_trap()
#define halt_unimplemented() __builtin_trap()
#define halt_baddata_ret() __builtin_trap()
#define trap(n) __builtin_trap()
#define software_interrupt(n) __builtin_trap()
#define SQRT(x) sqrt(x)
#define ROUND(x) round(x)
#define TRUNC(x) trunc(x)
#define ABS(x) fabs(x)
#define NAN(x) isnan(x)
#define POPCOUNT(x) __builtin_popcountll((unsigned long long)(x))
#define LZCOUNT(x) ((x) == 0 ? 64 : __builtin_clzll((unsigned long long)(x)))

"#,
    );
    // CONCATab(hi, lo): join an a-byte and a b-byte value.
    h.push_str("/* ---- CONCATab(hi, lo): hi is a bytes, lo is b bytes ---- */\n");
    for a in 1..=8u32 {
        for b in 1..=8u32 {
            let t = utype(a + b);
            if t.contains("128") {
                h.push_str("#if defined(__SIZEOF_INT128__)\n");
            }
            let _ = writeln!(
                h,
                "#define CONCAT{a}{b}(hi, lo) (({t})((({t})(hi) << {}) | (({t})(lo) & ({t}){})))",
                b * 8,
                mask(b)
            );
            if t.contains("128") {
                h.push_str("#endif\n");
            }
        }
    }
    // SUBab(x, off): b bytes of an a-byte value, starting at byte off.
    h.push_str(
        "/* ---- SUBab(x, off): b bytes taken from an a-byte value at byte offset off ---- */\n",
    );
    for a in [2u32, 3, 4, 5, 6, 7, 8, 16] {
        for b in [1u32, 2, 3, 4, 5, 6, 7, 8] {
            if b >= a {
                continue;
            }
            let src = utype(a);
            let guard = src.contains("128");
            if guard {
                h.push_str("#if defined(__SIZEOF_INT128__)\n");
            }
            let _ = writeln!(
                h,
                "#define SUB{a}{b}(x, off) (({})((({src})(x)) >> ((off) * 8)))",
                utype(b)
            );
            if guard {
                h.push_str("#endif\n");
            }
        }
    }
    // ZEXTab / SEXTab: widen an a-byte value to b bytes.
    h.push_str("/* ---- ZEXTab / SEXTab: zero- / sign-extend from a to b bytes ---- */\n");
    for a in [1u32, 2, 3, 4, 5, 6, 7, 8] {
        for b in [2u32, 3, 4, 5, 6, 7, 8, 16] {
            if b <= a {
                continue;
            }
            let guard = b == 16;
            if guard {
                h.push_str("#if defined(__SIZEOF_INT128__)\n");
            }
            let _ = writeln!(h, "#define ZEXT{a}{b}(x) (({})({})(x))", utype(b), utype(a));
            let _ = writeln!(h, "#define SEXT{a}{b}(x) (({})({})(x))", stype(b), stype(a));
            if guard {
                h.push_str("#endif\n");
            }
        }
    }
    // CARRYn, SCARRYn, SBORROWn: flags from n-byte arithmetic.
    h.push_str("/* ---- CARRYn / SCARRYn / SBORROWn: flags from n-byte add/subtract ---- */\n");
    for n in [1u32, 2, 4, 8] {
        let (u, s) = (utype(n), stype(n));
        let _ = writeln!(
            h,
            "#define CARRY{n}(a, b) ((({u})(({u})(a) + ({u})(b))) < ({u})(a))"
        );
        let _ = writeln!(
            h,
            "#define SCARRY{n}(a, b) (((({s})(a) ^ ({s})(({u})(a) + ({u})(b))) & (({s})(b) ^ ({s})(({u})(a) + ({u})(b)))) < 0)"
        );
        let _ = writeln!(
            h,
            "#define SBORROW{n}(a, b) (((({s})(a) ^ ({s})(b)) & (({s})(a) ^ ({s})(({u})(a) - ({u})(b)))) < 0)"
        );
    }
    h.push_str(
        r#"
/* ---- C library types the decompiled code names (FILE *, tm *) ---- */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
typedef struct tm tm;
typedef code *qsort_compar;
typedef code *signal_handler;

/* ---- Windows types, for decompiled Windows programs built elsewhere ----
 * From rekit's prototype list (src/decompile/prototypes.h). */
#if !defined(_WINDOWS_) && !defined(_WINDEF_) && !defined(_INC_WINDOWS)
typedef uintptr_t ULONG_PTR;
typedef uintptr_t DWORD_PTR;
typedef uintptr_t UINT_PTR;
typedef uintptr_t SIZE_T;
typedef uintptr_t WPARAM;
typedef intptr_t LONG_PTR;
typedef intptr_t INT_PTR;
typedef intptr_t LPARAM;
typedef intptr_t LRESULT;
"#,
    );
    for t in crate::decompile::prototypes::windows_typedefs() {
        h.push_str(t);
        h.push('\n');
    }
    h.push_str("#endif\n\n#endif /* REKIT_GHIDRA_H */\n");
    h
}

// ------------------------------------------------------------------ C text helpers

/// Replace comments, string and char literals with spaces (same length), so
/// scanning for identifiers and braces can't be fooled by their contents.
pub fn blank_noncode(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let end = src[i + 2..]
                    .find("*/")
                    .map(|e| i + 2 + e + 2)
                    .unwrap_or(b.len());
                for c in &mut out[i..end] {
                    if *c != b'\n' {
                        *c = b' ';
                    }
                }
                i = end;
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                let end = src[i..].find('\n').map(|e| i + e).unwrap_or(b.len());
                out[i..end].fill(b' ');
                i = end;
            }
            q @ (b'"' | b'\'') => {
                let mut j = i + 1;
                while j < b.len() && b[j] != q && b[j] != b'\n' {
                    if b[j] == b'\\' {
                        j += 1;
                    }
                    j += 1;
                }
                let end = (j + 1).min(b.len());
                out[i..end].fill(b' ');
                i = end;
            }
            _ => i += 1,
        }
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Replace the name `from` with `to` wherever it appears as a whole name in
/// code: not inside a longer identifier (`foo` in `foobar`), not as part of a
/// longer `A::B` path, and not inside comments or string literals.
pub fn replace_name(code: &str, from: &str, to: &str) -> String {
    if from.is_empty() {
        return code.to_string();
    }
    let blank = blank_noncode(code);
    if blank.len() != code.len() {
        return code.to_string();
    }
    let joins = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b':';
    let b = blank.as_bytes();
    let mut out = String::with_capacity(code.len());
    let mut last = 0;
    let mut from_i = 0;
    while let Some(pos) = blank[from_i..].find(from).map(|p| p + from_i) {
        let end = pos + from.len();
        let before_ok = pos == 0 || !joins(b[pos - 1]);
        let after_ok = end >= b.len() || !joins(b[end]);
        if before_ok && after_ok && code.is_char_boundary(pos) && code.is_char_boundary(end) {
            out.push_str(&code[last..pos]);
            out.push_str(to);
            last = end;
            from_i = end;
        } else {
            from_i = pos + blank[pos..].chars().next().map_or(1, char::len_utf8);
        }
    }
    out.push_str(&code[last..]);
    out
}

/// Identifiers in C source (outside comments and literals), with whether a `(` follows.
pub fn identifiers(src: &str) -> Vec<(String, bool)> {
    let code = blank_noncode(src);
    let b = code.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_alphabetic() || c == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let mut k = i;
            while k < b.len() && (b[k] == b' ' || b[k] == b'\t') {
                k += 1;
            }
            out.push((code[start..i].to_string(), b.get(k) == Some(&b'(')));
        } else if c.is_ascii_digit() {
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'.') {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

/// The prototype of a decompiled function: everything before its first `{`,
/// minus comments, on one line, ending in `;`.
pub fn prototype(code: &str) -> Option<String> {
    let blank = blank_noncode(code);
    let brace = blank.find('{')?;
    let sig: String = blank[..brace]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    // `undefined (*f(int x))[16]` (see fix_array_return) ends in `]`.
    (sig.contains('(') && (sig.ends_with(')') || (sig.ends_with(']') && sig.contains("(*"))))
        .then(|| format!("{sig};"))
}

/// A valid C identifier for any Ghidra name (`Player::Update` -> `Player__Update`).
pub fn c_ident(name: &str) -> String {
    let s: String = name
        .replace("::", "__")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    match s.chars().next() {
        Some(c) if c.is_ascii_digit() => format!("_{s}"),
        None => "_unnamed".into(),
        _ => s,
    }
}

/// Prefixes Ghidra uses for data and register placeholders that the code
/// references but never declares.
const GLOBAL_PREFIXES: &[&str] = &[
    "DAT_",
    "_DAT_",
    "PTR_",
    "_PTR_",
    "UNK_",
    "BYTE_",
    "WORD_",
    "DWORD_",
    "QWORD_",
    "s_",
    "u_",
    "in_",
    "unaff_",
    "extraout_",
];

/// What kind of C declaration a placeholder needs.
fn global_decl(name: &str) -> (&'static str, bool) {
    if name.starts_with("s_") {
        ("char", true)
    } else if name.starts_with("u_") {
        ("wchar16", true)
    } else {
        ("undefined8", false)
    }
}

fn is_ram_placeholder(name: &str) -> bool {
    // uRam00401000, pcRam0040a000, ... : memory Ghidra couldn't type.
    let Some(pos) = name.find("Ram") else {
        return false;
    };
    pos <= 3
        && name[..pos].chars().all(|c| c.is_ascii_lowercase())
        && name.len() > pos + 3
        && name[pos + 3..].chars().all(|c| c.is_ascii_hexdigit())
}

// ------------------------------------------------------------------ data the code uses

/// What `rekit export` knows beyond the C itself.
#[derive(Default)]
pub struct Extras<'a> {
    /// Globals with the decompiler's types (built-in engine).
    pub globals: &'a [Global],
    /// Recovered structures, defined in types.h.
    pub structs: &'a [Struct],
    /// The program's bytes, for starting values.
    pub image: Option<&'a DataImage<'a>>,
}

/// The program's data, read by virtual address.
pub struct DataImage<'a> {
    pub bin: &'a Binary,
    pub data: &'a [u8],
    /// Function addresses -> exported C names, for function pointers.
    pub functions: BTreeMap<u64, String>,
}

impl DataImage<'_> {
    /// `len` bytes at `addr`: Some(bytes) where the file holds them, zeros for
    /// memory the loader zeroes (.bss), None outside the program.
    pub fn read(&self, addr: u64, len: u64) -> Option<Vec<u8>> {
        let s = self.bin.sections.iter().find(|s| s.contains_addr(addr))?;
        let span = s.vsize.max(s.size);
        if addr + len > s.addr + span {
            return None;
        }
        let mut v = vec![0u8; len as usize];
        for (i, b) in v.iter_mut().enumerate() {
            let rel = addr + i as u64 - s.addr;
            if rel < s.size {
                *b = *self.data.get((s.offset + rel) as usize)?;
            }
        }
        Some(v)
    }

    fn read_only(&self, addr: u64) -> bool {
        self.bin
            .sections
            .iter()
            .any(|s| s.contains_addr(addr) && !s.writable)
    }

    /// A NUL-terminated printable string at `addr` (up to 4 KB).
    pub fn string_at(&self, addr: u64) -> Option<String> {
        let s = self
            .bin
            .sections
            .iter()
            .find(|s| s.contains_addr(addr) && s.size > 0)?;
        let off = (s.offset + (addr - s.addr)) as usize;
        let end = (s.offset + s.size) as usize;
        let bytes = self.data.get(off..end.min(self.data.len()))?;
        let n = bytes.iter().take(4096).position(|&b| b == 0)?;
        let text = &bytes[..n];
        let printable = text
            .iter()
            .all(|&b| (0x20..0x7f).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t'));
        (printable && !text.is_empty()).then(|| String::from_utf8_lossy(text).into_owned())
    }

    fn ptr_size(&self) -> u64 {
        if self.bin.bits == 64 {
            8
        } else {
            4
        }
    }
}

/// The address in a Ghidra-style name: DAT_00403010, PTR_140008010, s_text_00402004.
pub fn addr_in_name(name: &str) -> Option<u64> {
    let hex = name.rsplit('_').next()?;
    if hex.len() < 6 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let ok = [
        "DAT_", "_DAT_", "PTR_", "_PTR_", "s_", "u_", "BYTE_", "WORD_", "DWORD_", "QWORD_",
    ]
    .iter()
    .any(|p| name.starts_with(p));
    ok.then(|| u64::from_str_radix(hex, 16).ok()).flatten()
}

/// A C string literal.
fn c_string(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            '?' => o.push_str("\\?"), // no trigraphs
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn le(bytes: &[u8]) -> u64 {
    bytes.iter().rev().fold(0u64, |a, &b| (a << 8) | b as u64)
}

/// Integer-like C types the decompiler gives globals, with their size.
fn scalar_size(ty: &str) -> Option<u64> {
    Some(match ty {
        "char" | "byte" | "sbyte" | "uchar" | "bool" | "undefined" | "undefined1" => 1,
        "short" | "ushort" | "undefined2" | "wchar16" | "word" | "WORD" | "SHORT" | "USHORT" => 2,
        "int" | "uint" | "undefined3" | "undefined4" | "dword" | "wchar32" | "DWORD" | "UINT"
        | "BOOL" | "LONG" | "ULONG" | "INT" => 4,
        "longlong" | "ulonglong" | "undefined5" | "undefined6" | "undefined7" | "undefined8"
        | "qword" => 8,
        _ => return None,
    })
}

/// A number as a C literal of the type's width (sign shown for signed types).
fn int_literal(ty: &str, v: u64, size: u64) -> String {
    let signed = matches!(
        ty,
        "char" | "sbyte" | "short" | "int" | "longlong" | "LONG" | "INT" | "SHORT" | "BOOL"
    );
    if signed && size < 8 && v >> (size * 8 - 1) & 1 == 1 {
        let x = (v as i64) - (1i64 << (size * 8));
        return format!("{x}");
    }
    if signed && size == 8 && (v as i64) < 0 {
        return format!("{}LL", v as i64);
    }
    if v < 10 {
        format!("{v}")
    } else if size == 8 {
        format!("{v:#x}ULL")
    } else {
        format!("{v:#x}")
    }
}

/// The initializer for a pointer value: NULL, a string literal, a function or
/// another global; None if the target can't be named.
fn pointer_init(
    ty: &str,
    v: u64,
    img: &DataImage,
    by_addr: &BTreeMap<u64, &str>,
    self_name: &str,
) -> Option<String> {
    if v == 0 {
        return Some("0".into());
    }
    if let Some(f) = img.functions.get(&v) {
        return Some(format!("({ty})&{f}"));
    }
    if let Some(&g) = by_addr.get(&v) {
        if g != self_name {
            return Some(format!("({ty})&{g}"));
        }
    }
    if img.read_only(v) {
        if let Some(text) = img.string_at(v) {
            return Some(format!("({ty}){}", c_string(&text)));
        }
    }
    None
}

/// True if `v` is the address of a function or of a string in read-only data.
fn is_named_pointer(v: u64, img: &DataImage) -> bool {
    img.functions.contains_key(&v)
        || (img.read_only(v) && img.string_at(v).is_some_and(|t| t.len() >= 2))
}

/// `x = (undefined [16])0x0;` (an SSE store of zeros) as C: `memset(&(x),0,16);`
pub fn fix_array_zero(code: &str) -> String {
    let mut out = String::with_capacity(code.len());
    for line in code.split_inclusive('\n') {
        let t = line.trim_end();
        let indent = &t[..t.len() - t.trim_start().len()];
        let body = t.trim_start();
        if let Some((lhs, rhs)) = body.split_once(" = (undefined") {
            if let Some(n) = rhs
                .trim_start()
                .strip_prefix('[')
                .and_then(|r| r.split_once("])0x0;"))
                .filter(|(n, rest)| rest.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
                .map(|(n, _)| n)
            {
                out.push_str(&format!("{indent}memset(&({lhs}),0,{n});\n"));
                continue;
            }
        }
        out.push_str(line);
    }
    out
}

/// `extern` declaration and definition (with its starting value) for one
/// placeholder the code names.
fn global_definition(
    name: &str,
    g: Option<&Global>,
    img: Option<&DataImage>,
    by_addr: &BTreeMap<u64, &str>,
    layout: &mut NativeLayout,
) -> (String, String) {
    let (gty, garray) = global_decl(name);
    let addr = g.map(|g| g.addr).or_else(|| addr_in_name(name));
    let plain = || {
        if garray {
            (
                format!("extern {gty} {name}[];"),
                format!("{gty} {name}[256];"),
            )
        } else {
            (format!("extern {gty} {name};"), format!("{gty} {name};"))
        }
    };
    let (Some(img), Some(addr)) = (img, addr) else {
        return plain();
    };
    // Strings: the text itself.
    if garray && gty == "char" {
        if let Some(text) = img.string_at(addr) {
            layout.initialized += 1;
            return (
                format!("extern char {name}[];"),
                format!("char {name}[] = {};", c_string(&text)),
            );
        }
        return plain();
    }
    let (ty, suffix, size) = match g {
        Some(g) if !g.ty.is_empty() => (g.ty.clone(), g.suffix.clone(), g.size),
        _ if garray => return plain(),
        _ => ("undefined8".to_string(), String::new(), 8),
    };
    let decl = format!("extern {ty} {name}{suffix};");
    let bare = format!("{ty} {name}{suffix};");
    let Some(bytes) = img.read(addr, size) else {
        return (decl, bare);
    };
    if bytes.iter().all(|&b| b == 0) {
        return (decl, bare);
    }
    let init = if ty.ends_with('*') && suffix.is_empty() {
        let v = le(&bytes[..(img.ptr_size().min(size)) as usize]);
        match pointer_init(&ty, v, img, by_addr, name) {
            Some(i) => i,
            None => {
                return (
                    decl,
                    format!("{bare} /* points to {v:#x} in the program */"),
                )
            }
        }
    } else if suffix.is_empty() {
        match (ty.as_str(), size) {
            ("float", 4) => {
                let f = f32::from_bits(le(&bytes) as u32);
                if !f.is_finite() {
                    return (decl, format!("{bare} /* bytes: {:02x?} */", bytes));
                }
                format!("{f:?}f")
            }
            ("double", 8) => {
                let f = f64::from_bits(le(&bytes));
                if !f.is_finite() {
                    return (decl, format!("{bare} /* bytes: {:02x?} */", bytes));
                }
                format!("{f:?}")
            }
            // undefined8 holding the address of a string or function (a char *
            // the decompiler didn't type): the address, so it stays valid.
            (t, n)
                if n == img.ptr_size()
                    && t.starts_with("undefined")
                    && is_named_pointer(le(&bytes), img) =>
            {
                let v = le(&bytes);
                let target = pointer_init("uintptr_t", v, img, &BTreeMap::new(), name)
                    .unwrap_or_else(|| "0".into());
                format!("({t}){target}")
            }
            (t, n) if scalar_size(t) == Some(n) || (n <= 8 && t.starts_with("undefined")) => {
                int_literal(t, le(&bytes), n)
            }
            _ if size <= 8 && !ty.contains("struct") && scalar_size(&ty).is_none() => {
                // A typedef the C side knows by name (HANDLE, DWORD...): write the bytes.
                return (decl, format!("{bare} /* starting bytes: {:02x?} */", bytes));
            }
            _ => {
                return (
                    decl,
                    format!(
                        "{bare} /* starting bytes: {:02x?} */",
                        &bytes[..bytes.len().min(16)]
                    ),
                )
            }
        }
    } else {
        // Arrays of scalars: element by element.
        let elem = scalar_size(&ty).or_else(|| ty.ends_with('*').then(|| img.ptr_size()));
        let Some(elem) = elem.filter(|e| *e > 0 && size % e == 0) else {
            return (decl, bare);
        };
        if suffix.matches('[').count() != 1 {
            return (decl, bare);
        }
        let items: Vec<String> = bytes
            .chunks(elem as usize)
            .map(|c| {
                let v = le(c);
                if ty.ends_with('*') {
                    pointer_init(&ty, v, img, by_addr, name).unwrap_or_else(|| "0".into())
                } else {
                    int_literal(&ty, v, elem)
                }
            })
            .collect();
        format!("{{{}}}", items.join(", "))
    };
    layout.initialized += 1;
    (decl, format!("{ty} {name}{suffix} = {init};"))
}

/// Ghidra writes a piece of a variable as `x._1_2_` (2 bytes at offset 1),
/// which isn't C. Rewrite each to `(*(undefined2 *)((byte *)&(x) + 1))`.
pub fn fix_partial_access(code: &str) -> String {
    let b = code.as_bytes();
    let mut out = String::with_capacity(code.len());
    let mut last = 0;
    let mut i = 0;
    while let Some(pos) = code[i..].find("._") {
        let dot = i + pos;
        i = dot + 2;
        // ._A_B_
        let rest = &code[dot + 2..];
        let mut parts = rest.splitn(3, '_');
        let (Some(a), Some(bsz)) = (parts.next(), parts.next()) else {
            continue;
        };
        if a.is_empty()
            || bsz.is_empty()
            || !a.bytes().all(|c| c.is_ascii_digit())
            || !bsz.bytes().all(|c| c.is_ascii_digit())
        {
            continue;
        }
        let end = dot + 2 + a.len() + 1 + bsz.len() + 1;
        if end > b.len()
            || b[end - 1] != b'_'
            || b.get(end)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
        {
            continue;
        }
        // The expression before the dot: names, ->, ., [..].
        let mut s = dot;
        loop {
            if s >= 2 && &code[s - 2..s] == "->" {
                s -= 2;
            } else if s >= 1 && b[s - 1] == b'.' {
                s -= 1;
            } else if s >= 1 && b[s - 1] == b']' {
                let mut depth = 0;
                let mut k = s;
                while k > 0 {
                    k -= 1;
                    match b[k] {
                        b']' => depth += 1,
                        b'[' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                s = k;
            } else if s >= 1 && (b[s - 1].is_ascii_alphanumeric() || b[s - 1] == b'_') {
                while s >= 1 && (b[s - 1].is_ascii_alphanumeric() || b[s - 1] == b'_') {
                    s -= 1;
                }
            } else {
                break;
            }
        }
        if s == dot || s < last {
            continue;
        }
        let expr = &code[s..dot];
        out.push_str(&code[last..s]);
        out.push_str(&format!("(*(undefined{bsz} *)((byte *)&({expr}) + {a}))"));
        last = end;
        i = end;
    }
    out.push_str(&code[last..]);
    out
}

/// Ghidra prints a function returning a pointer to an array as
/// `undefined (*) [16] name(args)`, which isn't C. Rewrite its header to
/// `undefined (*name(args))[16]`.
pub fn fix_array_return(code: &str) -> String {
    let Some(brace) = code.find('{') else {
        return code.to_string();
    };
    let head = &code[..brace];
    let Some(star) = head.find("(*) [") else {
        return code.to_string();
    };
    let Some(close) = head[star..].find(']').map(|i| star + i) else {
        return code.to_string();
    };
    let dims = &head[star + 4..=close]; // "[16]"
    let rest = &head[close + 1..];
    let Some(open) = rest.find('(') else {
        return code.to_string();
    };
    let Some(end) = rest.rfind(')') else {
        return code.to_string();
    };
    let name = rest[..open].trim();
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return code.to_string();
    }
    format!(
        "{}(*{}{}){}{}{}",
        &head[..star],
        name,
        &rest[open..=end],
        dims,
        &rest[end + 1..],
        &code[brace..]
    )
}

// ------------------------------------------------------------------ project writer

/// Compiler start-up and runtime code that every program contains. It isn't
/// yours, and it would clash with the C library when linked, so it's declared
/// but not exported.
pub const RUNTIME_NAMES: &[&str] = &[
    "_start",
    "_init",
    "_fini",
    "deregister_tm_clones",
    "register_tm_clones",
    "__do_global_dtors_aux",
    "frame_dummy",
    "__libc_csu_init",
    "__libc_csu_fini",
    "_dl_relocate_static_pie",
    "__x86.get_pc_thunk.bx",
    "__x86.get_pc_thunk.ax",
    "entry",
    "mainCRTStartup",
    "WinMainCRTStartup",
    "__tmainCRTStartup",
    "_mainCRTStartup",
    "__security_init_cookie",
    "__security_check_cookie",
    "__report_gsfailure",
    "_initterm",
    "_initterm_e",
    "__scrt_common_main_seh",
    "__scrt_common_main",
    "_RTC_Initialize",
    "_RTC_Terminate",
    "__gmon_start__",
    "___main",
    "__main",
    "__mingw_CRTStartup",
    "__tmainCRTStartup",
    "_pei386_runtime_relocator",
    "__do_global_ctors",
    "__do_global_dtors",
    "_setargv",
    "__getmainargs",
];

fn is_runtime(name: &str) -> bool {
    RUNTIME_NAMES.contains(&name)
        || name.starts_with("__scrt_")
        || name.starts_with("__acrt_")
        || name.starts_with("__vcrt_")
}

/// The program's own `main`/`WinMain` is renamed so a test program can have its own `main`.
fn entry_rename(name: &str) -> Option<&'static str> {
    match name {
        "main" => Some("original_main"),
        "WinMain" | "_WinMain@16" => Some("original_WinMain"),
        "wmain" => Some("original_wmain"),
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub struct ExportedFunction {
    pub addr: u64,
    pub name: String,
    pub file: String,
}

#[derive(Debug, Default)]
pub struct NativeLayout {
    pub dir: PathBuf,
    pub functions: Vec<ExportedFunction>,
    /// Functions Ghidra couldn't decompile: (addr, name, error).
    pub failed: Vec<(u64, String, String)>,
    /// Import thunks (printf, MessageBoxA...): declared, not exported as source.
    pub imports: Vec<String>,
    pub globals: usize,
    /// Globals given their starting value from the program's data.
    pub initialized: usize,
    /// Structures recovered and defined in types.h.
    pub structs: usize,
    /// Start-up / runtime functions left out.
    pub runtime: Vec<String>,
    /// The recovered entry point (`original_main`) and its prototype, if found.
    pub entry: Option<(String, String)>,
}

fn write(path: &Path, text: &str) -> Result<(), String> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Write a buildable C project from Ghidra's output.
pub fn write_native_project(
    dir: &Path,
    project: &str,
    funcs: &[Decompiled],
    import_names: &HashSet<String>,
    extra: &Extras,
) -> Result<NativeLayout, String> {
    let mut layout = NativeLayout {
        dir: dir.to_path_buf(),
        ..Default::default()
    };
    // Name -> C identifier, for names that aren't valid C as they stand. Only
    // the first function with a name is renamed everywhere; a later function
    // with the same name gets `<ident>_<addr>` in its own body only (callers
    // can't be told apart by name, so they keep pointing at the first).
    let mut renames: BTreeMap<String, String> = BTreeMap::new();
    let mut own_rename: HashMap<u64, (String, String)> = HashMap::new();
    let mut seen_idents: HashSet<String> = HashSet::new();
    let mut bodies: Vec<(u64, String, String)> = Vec::new(); // (addr, c name, code)
    let mut protos: Vec<String> = Vec::new();
    let mut import_protos: Vec<String> = Vec::new();

    for f in funcs {
        let name = f
            .name
            .clone()
            .unwrap_or_else(|| format!("FUN_{:08x}", f.addr));
        let Some(code) = &f.code else {
            layout.failed.push((
                f.addr,
                name,
                f.error.clone().unwrap_or_else(|| "no output".into()),
            ));
            continue;
        };
        if is_runtime(&name) {
            layout.runtime.push(name);
            continue;
        }
        let code = &fix_array_zero(&fix_partial_access(&fix_array_return(code)));
        let mut ident = entry_rename(&name)
            .map(str::to_string)
            .unwrap_or_else(|| c_ident(&name));
        if !seen_idents.insert(ident.clone()) {
            ident = format!("{ident}_{:x}", f.addr);
            seen_idents.insert(ident.clone());
            own_rename.insert(f.addr, (name.clone(), ident.clone()));
        } else if ident != name {
            renames.entry(name.clone()).or_insert_with(|| ident.clone());
        }
        if import_names.contains(&name) {
            // A known function: its real declaration (C library ones come from
            // the system headers ghidra.h includes). Otherwise Ghidra's view.
            match prototypes::lookup(&name) {
                Some(d) if prototypes::is_c_library(d) => {}
                Some(d) => import_protos.push(prototypes::as_c(d)),
                None => {
                    if let Some(p) = prototype(code) {
                        import_protos.push(p);
                    }
                }
            }
            layout.imports.push(name);
            continue;
        }
        bodies.push((f.addr, ident, code.clone()));
    }

    // Apply renames inside code: whole names only, outside comments and
    // string literals, longest names first so A::B::C beats A::B.
    let mut order: Vec<(&String, &String)> = renames.iter().collect();
    order.sort_by_key(|(k, _)| std::cmp::Reverse(k.len()));
    let fix_at = |code: &str, own: Option<&(String, String)>| {
        let mut c = code.to_string();
        if let Some((from, to)) = own {
            c = replace_name(&c, from, to);
        }
        for (from, to) in &order {
            if own.is_some_and(|(o, _)| o == *from) {
                continue;
            }
            c = replace_name(&c, from, to);
        }
        c
    };
    let fix = |code: &str| fix_at(code, None);

    let mut globals: BTreeSet<String> = BTreeSet::new();
    let defined: HashSet<String> = bodies.iter().map(|b| b.1.clone()).collect();
    for (addr, ident, code) in &mut bodies {
        *code = fix_at(code, own_rename.get(addr));
        if let Some(p) = prototype(code) {
            if ident.starts_with("original_") && layout.entry.is_none() {
                layout.entry = Some((ident.clone(), p.clone()));
            }
            protos.push(p);
        }
        for (id, call) in identifiers(code) {
            let placeholder = GLOBAL_PREFIXES
                .iter()
                .any(|p| id.starts_with(p) && id.len() > p.len());
            // Named globals too (`speed`, from the symbol table), when the
            // decompiler reported them.
            let named = extra.globals.iter().any(|g| g.name == id);
            if (placeholder || named || is_ram_placeholder(&id)) && !call && !defined.contains(&id)
            {
                globals.insert(id);
            }
        }
        let file = format!(
            "{:08x}_{}.c",
            addr,
            ident.chars().take(60).collect::<String>()
        );
        let text = format!(
            "/* {ident} @ {addr:#x}: decompiled by Ghidra, exported by rekit. */\n#include \"ghidra.h\"\n#include \"globals.h\"\n#include \"functions.h\"\n\n{}\n",
            code.trim()
        );
        write(&dir.join("src").join(&file), &text)?;
        layout.functions.push(ExportedFunction {
            addr: *addr,
            name: ident.clone(),
            file,
        });
    }
    import_protos = import_protos.into_iter().map(|p| fix(&p)).collect();
    layout.globals = globals.len();

    write(&dir.join("include/ghidra.h"), &ghidra_header())?;
    if let Some((name, proto)) = &layout.entry {
        write(&dir.join("app/main.c"), &entry_wrapper(name, proto))?;
    }

    // Imports the code calls through their slot (no thunk in the program),
    // and that the list knows: declared from the list.
    for (id, call) in bodies.iter().flat_map(|b| identifiers(&b.2)) {
        if !call || defined.contains(&id) || layout.imports.contains(&id) {
            continue;
        }
        if let Some(d) = prototypes::lookup(&id) {
            if !prototypes::is_c_library(d) && prototypes::function_name(d) == Some(id.as_str()) {
                let c = prototypes::as_c(d);
                if !import_protos.contains(&c) {
                    import_protos.push(c);
                    layout.imports.push(id);
                }
            }
        }
    }

    let mut g_h = String::from(
        "/* globals.h: data the decompiled code refers to by address (DAT_...), strings (s_...)\n * and registers Ghidra couldn't name (in_..., unaff_...). Types are the decompiler's\n * best guess: give them real types as you learn what they are. */\n#ifndef REKIT_GLOBALS_H\n#define REKIT_GLOBALS_H\n#include \"ghidra.h\"\n#include \"types.h\"\n\n",
    );
    let mut g_c = String::from(
        "/* globals.c: storage for every placeholder in globals.h, with the starting values\n * copied from the program's data sections (zero where the program starts them at\n * zero, or where the value can't be written as C: see the comments). */\n#include \"ghidra.h\"\n#include \"types.h\"\n#include \"functions.h\"\n\n",
    );
    let known: HashMap<&str, &Global> =
        extra.globals.iter().map(|g| (g.name.as_str(), g)).collect();
    let by_addr: BTreeMap<u64, &str> = globals
        .iter()
        .filter_map(|n| {
            Some((
                known
                    .get(n.as_str())
                    .map(|g| g.addr)
                    .or_else(|| addr_in_name(n))?,
                n.as_str(),
            ))
        })
        .collect();
    // Function pointers may only name functions this project defines.
    let img = extra.image.map(|i| DataImage {
        bin: i.bin,
        data: i.data,
        functions: i
            .functions
            .iter()
            .filter_map(|(a, n)| {
                let n = entry_rename(n)
                    .map(str::to_string)
                    .unwrap_or_else(|| n.clone());
                defined.contains(&n).then_some((*a, n))
            })
            .collect(),
    });
    for gname in &globals {
        let g = known.get(gname.as_str()).copied();
        let (decl, def) = global_definition(gname, g, img.as_ref(), &by_addr, &mut layout);
        let _ = writeln!(g_h, "{decl}");
        let _ = writeln!(g_c, "{def}");
    }
    g_h.push_str("\n#endif\n");
    write(&dir.join("include/globals.h"), &g_h)?;
    write(&dir.join("src/globals.c"), &g_c)?;

    let known = known_types();
    let all_protos: Vec<String> = import_protos.iter().chain(protos.iter()).cloned().collect();
    let mut types_h = String::from(
        "/* types.h: types the code names but Ghidra didn't define (classes, structs).\n * Declared incomplete, so pointers to them compile. Fill in the fields as you\n * recover them: a function that reads `this->x` needs them. */\n#ifndef REKIT_TYPES_H\n#define REKIT_TYPES_H\n\n",
    );
    let mut named: BTreeSet<String> = unknown_types(&all_protos, &known);
    for st in extra.structs {
        named.insert(st.name.clone());
    }
    for t in &named {
        let _ = writeln!(types_h, "typedef struct {t} {t};");
    }
    if !extra.structs.is_empty() {
        types_h.push_str("\n/* Structures rekit recovered from how the code uses pointers. The fields are\n * named by offset (field_0x1c): rename them in your copy as you learn them. */\n#include \"ghidra.h\"\n");
        for st in extra.structs {
            types_h.push('\n');
            types_h.push_str(&st.c_definition());
        }
    }
    layout.structs = extra.structs.len();
    types_h.push_str("\n#endif\n");
    write(&dir.join("include/types.h"), &types_h)?;

    let mut f_h = String::from(
        "/* functions.h: prototypes of every recovered function, plus the imported\n * functions the program calls (from Ghidra's view of them). */\n#ifndef REKIT_FUNCTIONS_H\n#define REKIT_FUNCTIONS_H\n#include \"ghidra.h\"\n#include \"types.h\"\n\n/* imported */\n",
    );
    for p in &import_protos {
        let _ = writeln!(f_h, "{p}");
    }
    f_h.push_str("\n/* recovered */\n");
    for p in &protos {
        let _ = writeln!(f_h, "{p}");
    }
    f_h.push_str("\n#endif\n");
    write(&dir.join("include/functions.h"), &f_h)?;

    write(
        &dir.join("tests/test_main.c"),
        "/* A place to test recovered functions, one at a time.\n *\n * Call a function with known inputs and compare its result with what the\n * original program does (run it, or step through it in a debugger). When a\n * function passes, rename it and its variables: `rekit rename` keeps the\n * names in sync for the next export.\n *\n *   make test\n */\n#include <stdio.h>\n#include \"ghidra.h\"\n#include \"globals.h\"\n#include \"functions.h\"\n\nstatic int failures;\n#define CHECK(cond) do { if (!(cond)) { printf(\"FAIL %s:%d: %s\\n\", __FILE__, __LINE__, #cond); failures++; } } while (0)\n\nint main(void) {\n    /* Example: if FUN_00401230 adds points to the score held in DAT_00403010:\n     *   DAT_00403010 = 0;\n     *   FUN_00401230(10);\n     *   CHECK(DAT_00403010 == 10);\n     */\n    printf(failures ? \"%d check(s) failed\\n\" : \"all checks passed\\n\", failures);\n    return failures != 0;\n}\n",
    )?;

    let cflags = "-std=gnu11 -w -fno-builtin -fno-strict-aliasing -Iinclude";
    write(
        &dir.join("Makefile"),
        &format!(
            "# Builds the recovered functions into lib{p}.a, and tests/test_main.c into a test program.\n# Relaxed flags: decompiled code mixes integer and pointer types freely.\nCC ?= cc\n# flags.mk is written by rekit: relaxations this compiler needs (newer gcc/clang\n# reject int/pointer mixing by default).\n-include flags.mk\nCFLAGS ?= {cflags} -O0 -g\nCFLAGS += $(EXTRA_CFLAGS)\nSRC := $(wildcard src/*.c)\nOBJ := $(SRC:src/%.c=build/%.o)\n\nall: lib{p}.a\n\nbuild/%.o: src/%.c | build\n\t$(CC) $(CFLAGS) -c $< -o $@\n\nbuild:\n\tmkdir -p build\n\nlib{p}.a: $(OBJ)\n\tar rcs $@ $^\n\n# Builds only the files that compile (see BUILD_REPORT.md), so tests can run early.\nOK_SRC := $(shell cat build_ok.txt 2>/dev/null)\nOK_OBJ := $(OK_SRC:src/%.c=build/%.o)\n\ntest: $(OK_OBJ) tests/test_main.c | build\n\t$(CC) $(CFLAGS) tests/test_main.c $(OK_OBJ) -o build/test_main -lm\n\t./build/test_main\n\n# Runs the recovered program (app/main.c calls original_main). Needs every
# function it reaches to compile; the linker names any that are missing.
run: $(OK_OBJ) app/main.c | build\n\t$(CC) $(CFLAGS) app/main.c $(OK_OBJ) -o build/{p} -lm\n\t./build/{p}\n\nclean:\n\trm -rf build lib{p}.a\n\n.PHONY: all test run clean\n",
            p = project
        ),
    )?;
    write(
        &dir.join("CMakeLists.txt"),
        &format!(
            "cmake_minimum_required(VERSION 3.16)\nproject({p} C)\n\n# Recovered functions. By default only those that compile (build_ok.txt, written by\n# rekit's compile check); -DREKIT_ALL=ON builds every file, to see what's left to fix.\noption(REKIT_ALL \"Build every recovered function\" OFF)\nif(EXISTS ${{CMAKE_CURRENT_SOURCE_DIR}}/build_ok.txt AND NOT REKIT_ALL)\n  file(STRINGS build_ok.txt SOURCES)\nelse()\n  file(GLOB SOURCES src/*.c)\nendif()\nadd_library({p} STATIC ${{SOURCES}})\ntarget_include_directories({p} PUBLIC include)\nset_target_properties({p} PROPERTIES C_STANDARD 11 C_EXTENSIONS ON)\nif(CMAKE_C_COMPILER_ID MATCHES \"GNU|Clang\")\n  target_compile_options({p} PRIVATE -w -fno-builtin -fno-strict-aliasing)\n  include(CheckCCompilerFlag)\n  foreach(flag implicit-function-declaration int-conversion incompatible-pointer-types implicit-int return-mismatch return-type)\n    string(MAKE_C_IDENTIFIER \"HAS_${{flag}}\" var)\n    check_c_compiler_flag(-Wno-error=${{flag}} ${{var}})\n    if(${{var}})\n      target_compile_options({p} PRIVATE -Wno-error=${{flag}})\n    endif()\n  endforeach()\nendif()\n\nadd_executable(test_main tests/test_main.c)\ntarget_link_libraries(test_main PRIVATE {p})\nif(EXISTS ${{CMAKE_CURRENT_SOURCE_DIR}}/app/main.c)\n  add_executable({p}_app app/main.c)\n  target_link_libraries({p}_app PRIVATE {p})\nendif()\nif(NOT MSVC)\n  target_link_libraries(test_main PRIVATE m)\nendif()\n",
            p = project
        ),
    )?;
    Ok(layout)
}

/// app/main.c: a real `main` that calls the recovered one, so `make run` runs the program.
fn entry_wrapper(name: &str, proto: &str) -> String {
    let open = proto.find('(').unwrap_or(0);
    let params = proto[open + 1..proto.rfind(')').unwrap_or(proto.len())].trim();
    let n = if params.is_empty() || params == "void" {
        0
    } else {
        params.split(',').count().min(3)
    };
    let args = ["argc", "argv", "envp"][..n].join(", ");
    let ret_void =
        proto[..open].split_whitespace().next() == Some("void") && !proto[..open].contains('*');
    let call = if ret_void {
        format!("    {name}({args});\n    return 0;")
    } else {
        format!("    return (int)(intptr_t){name}({args});")
    };
    format!(
        "/* app/main.c: starts the recovered program by calling {name}.\n * Built by `make run`, from the files that compile (see BUILD_REPORT.md). */\n#include \"ghidra.h\"\n#include \"globals.h\"\n#include \"functions.h\"\n\nint main(int argc, char **argv, char **envp) {{\n    (void)argc; (void)argv; (void)envp;\n{call}\n}}\n"
    )
}

/// Type names `ghidra.h` and C already know.
fn known_types() -> HashSet<String> {
    let mut k: HashSet<String> = [
        "void",
        "char",
        "short",
        "int",
        "long",
        "float",
        "double",
        "signed",
        "unsigned",
        "_Bool",
        "bool",
        "const",
        "volatile",
        "struct",
        "union",
        "enum",
        "register",
        "static",
        "extern",
        "inline",
        "restrict",
        "__thiscall",
        "__cdecl",
        "__stdcall",
        "__fastcall",
        "__vectorcall",
        "__pascal",
        "__stdcall16near",
        "__stdcall16far",
        "__cdecl16near",
        "__cdecl16far",
        "__regcall",
        "size_t",
        "ptrdiff_t",
        "intptr_t",
        "uintptr_t",
        "wchar_t",
        "FILE",
        "time_t",
        "ssize_t",
        "__int128_t",
        "__uint128_t",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    for line in ghidra_header().lines() {
        if let Some(rest) = line.strip_prefix("typedef ") {
            if let Some(name) = rest
                .trim_end_matches(';')
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .rfind(|s| !s.is_empty())
            {
                // "typedef void code();" -> the name is before "(".
                let name = if rest.contains('(') {
                    rest.split('(')
                        .next()
                        .unwrap_or("")
                        .split_whitespace()
                        .last()
                        .unwrap_or("")
                } else {
                    name
                };
                k.insert(name.to_string());
            }
        }
    }
    for n in [8, 16, 32, 64] {
        k.insert(format!("int{n}_t"));
        k.insert(format!("uint{n}_t"));
    }
    k
}

/// Type names a prototype uses that nothing declares (`Player` in
/// `void Player__update(Player *this, ...)`). Declared as incomplete structs in
/// types.h, so pointers to them work everywhere; a function that reaches inside
/// one still needs its fields, which the compile report points at.
fn unknown_types(protos: &[String], known: &HashSet<String>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for p in protos {
        let Some(mut open) = p.find('(') else {
            continue;
        };
        let mut close = p.rfind(')').unwrap_or(p.len());
        // `undefined (*name(args))[16]`: the parameters are in the inner list.
        if p[open..].starts_with("(*") {
            let Some(inner) = p[open + 2..].find('(') else {
                continue;
            };
            open += 2 + inner;
            close = p[..close].rfind(')').unwrap_or(close);
        }
        let mut decls: Vec<&str> = p[open + 1..close].split(',').collect();
        // return type: everything before the function name
        let head = &p[..open];
        let head = head
            .rsplit_once(|c: char| c.is_whitespace() || c == '*')
            .map_or("", |h| h.0);
        decls.push(head);
        for d in decls {
            let first = d
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .find(|w| {
                    !w.is_empty()
                        && !matches!(
                            *w,
                            "const"
                                | "volatile"
                                | "struct"
                                | "union"
                                | "enum"
                                | "unsigned"
                                | "signed"
                        )
                });
            if let Some(w) = first {
                let first_char = w.chars().next().unwrap_or('0');
                if !known.contains(w) && !first_char.is_ascii_digit() && w != "..." && d.trim() != w
                {
                    out.insert(w.to_string());
                }
            }
        }
    }
    out
}

// ------------------------------------------------------------------ compile check

/// A C compiler: $CC, else cc, gcc, clang (in that order) if present.
pub fn find_compiler() -> Option<String> {
    if let Ok(cc) = std::env::var("CC") {
        if !cc.trim().is_empty() {
            return Some(cc);
        }
    }
    ["cc", "gcc", "clang"]
        .iter()
        .find(|c| crate::decompile::which(c).is_some())
        .map(|c| c.to_string())
}

/// Flags this compiler accepts, from a list that relaxes errors GCC 14+ and
/// clang 16+ raise on decompiled code. Each is probed on an empty file.
pub fn probe_flags(cc: &str, scratch: &Path) -> Vec<String> {
    let probe = scratch.join("probe.c");
    let _ = fs::write(&probe, "int rekit_probe;\n");
    let candidates = [
        "-Wno-error=implicit-function-declaration",
        "-Wno-error=int-conversion",
        "-Wno-error=incompatible-pointer-types",
        "-Wno-error=implicit-int",
        "-Wno-error=return-mismatch",
        "-Wno-error=return-type",
    ];
    let ok: Vec<String> = candidates
        .iter()
        .filter(|f| {
            Command::new(cc)
                .args(["-std=gnu11", "-Werror", f, "-fsyntax-only"])
                .arg(&probe)
                .output()
                .is_ok_and(|o| o.status.success())
        })
        .map(|f| f.to_string())
        .collect();
    let _ = fs::remove_file(&probe);
    ok
}

#[derive(Debug, Clone)]
pub struct CheckResult {
    pub file: String,
    pub name: String,
    pub ok: bool,
    pub first_error: String,
}

/// Compile every exported function on its own and record what happens.
pub fn compile_check(
    layout: &NativeLayout,
    cc: &str,
) -> Result<(Vec<CheckResult>, Vec<String>), String> {
    let flags = probe_flags(cc, &layout.dir);
    let mut out = Vec::new();
    for f in &layout.functions {
        let o = Command::new(cc)
            .args([
                "-std=gnu11",
                "-w",
                "-fno-builtin",
                "-fno-strict-aliasing",
                "-fsyntax-only",
            ])
            .args(&flags)
            .arg("-Iinclude")
            .arg(format!("src/{}", f.file))
            .current_dir(&layout.dir)
            .output()
            .map_err(|e| format!("could not run {cc}: {e}"))?;
        let err = String::from_utf8_lossy(&o.stderr);
        let first = err
            .lines()
            .find(|l| l.contains("error"))
            .unwrap_or_else(|| err.lines().next().unwrap_or(""))
            .trim()
            .to_string();
        out.push(CheckResult {
            file: f.file.clone(),
            name: f.name.clone(),
            ok: o.status.success(),
            first_error: first,
        });
    }
    // globals.c too: it must compile for anything to link.
    let g = Command::new(cc)
        .args([
            "-std=gnu11",
            "-w",
            "-fsyntax-only",
            "-Iinclude",
            "src/globals.c",
        ])
        .args(&flags)
        .current_dir(&layout.dir)
        .output()
        .map_err(|e| e.to_string())?;
    if !g.status.success() {
        return Err(format!(
            "globals.c does not compile:\n{}",
            String::from_utf8_lossy(&g.stderr)
        ));
    }
    let ok_list: String = out
        .iter()
        .filter(|r| r.ok)
        .map(|r| format!("src/{}\n", r.file))
        .chain(std::iter::once("src/globals.c\n".to_string()))
        .collect();
    write(&layout.dir.join("build_ok.txt"), &ok_list)?;
    write(
        &layout.dir.join("flags.mk"),
        &format!("EXTRA_CFLAGS += {}\n", flags.join(" ")),
    )?;
    Ok((out, flags))
}

/// BUILD_REPORT.md: where the project stands and what to do next.
pub fn report(
    layout: &NativeLayout,
    binary: &str,
    checks: Option<&(Vec<CheckResult>, Vec<String>)>,
    cc: Option<&str>,
) -> String {
    let mut r = format!(
        "# Recovered source: {binary}\n\nExported by `rekit export` from Ghidra's decompiler output.\n\n\
         - **{}** functions exported to `src/`\n- **{}** import stubs declared (not exported: they live in system libraries)\n\
         - **{}** data placeholders declared in `include/globals.h`, **{}** with their starting value from the program\n",
        layout.functions.len(),
        layout.imports.len(),
        layout.globals,
        layout.initialized
    );
    if layout.structs > 0 {
        let _ = writeln!(r, "- **{}** structures recovered from how the code uses pointers (`include/types.h`, fields named by offset)", layout.structs);
    }
    if !layout.runtime.is_empty() {
        let _ = writeln!(r, "- **{}** compiler start-up functions left out (`_start`, `frame_dummy`…): the compiler adds them again", layout.runtime.len());
    }
    if !layout.failed.is_empty() {
        let _ = writeln!(
            r,
            "- **{}** functions Ghidra could not decompile (listed at the end)",
            layout.failed.len()
        );
    }
    match (checks, cc) {
        (Some((res, flags)), Some(cc)) => {
            let ok = res.iter().filter(|c| c.ok).count();
            let pct = if res.is_empty() { 0 } else { ok * 100 / res.len() };
            let _ = write!(
                r,
                "\n## Compile check\n\n**{ok} of {} functions compile ({pct}%)** with `{cc} -std=gnu11 {}`.\n\n\
                 `make` builds everything; `make test` builds only the files that compile (listed in `build_ok.txt`) plus `tests/test_main.c`; `make run` links those into the program and runs it (its `main` is now `original_main`, called from `app/main.c`).\n\n",
                res.len(),
                flags.join(" ")
            );
            let bad: Vec<_> = res.iter().filter(|c| !c.ok).collect();
            if !bad.is_empty() {
                r.push_str("### Still to fix\n\n| Function | File | First error |\n|---|---|---|\n");
                for c in bad.iter().take(500) {
                    let e = c.first_error.replace('|', "\\|");
                    let _ = writeln!(r, "| `{}` | `src/{}` | {} |", c.name, c.file, e);
                }
                if bad.len() > 500 {
                    let _ = writeln!(r, "\n…and {} more.", bad.len() - 500);
                }
                r.push_str(
                    "\nCommon fixes: give a struct its fields in `include/types.h` (\"incomplete type\" errors),\n\
                     give a `DAT_` global its real type in `globals.h`, or include the right system header.\n",
                );
            }
        }
        _ => r.push_str(
            "\n## Compile check\n\nNo C compiler was found, so nothing was compiled. Install gcc or clang (on Windows: LLVM or MSYS2), then run `make`.\n",
        ),
    }
    r.push_str(
        "\n## What this is, and isn't\n\n\
         Decompiled C is a reconstruction, not your original source: names, comments, macros and\n\
         struct layouts are gone, and optimized code can be restructured. Compiling proves each\n\
         function is valid C; it doesn't prove it behaves like the original. Use `tests/test_main.c`\n\
         to check functions against the real program, and `rekit rename` / `rekit comment` to\n\
         restore names as you go: they're applied on the next export.\n",
    );
    if !layout.failed.is_empty() {
        r.push_str("\n## Not decompiled\n\n");
        for (a, n, e) in &layout.failed {
            let _ = writeln!(r, "- `{n}` @ {a:#x}: {e}");
        }
    }
    r
}

#[cfg(test)]
mod tests {

    #[test]
    fn ghidra_forms_become_c() {
        let code = "undefined (*) [16] new_player(char *param_1)\n\n{\n  undefined (*pauVar1) [16];\n  pauVar1 = malloc(0x28);\n  *pauVar1 = (undefined  [16])0x0;\n  return pauVar1;\n}\n";
        let fixed = fix_array_zero(&fix_array_return(code));
        assert!(
            fixed.starts_with("undefined (*new_player(char *param_1))[16]\n"),
            "{fixed}"
        );
        assert!(fixed.contains("  memset(&(*pauVar1),0,16);\n"), "{fixed}");
        assert_eq!(
            prototype(&fixed).as_deref(),
            Some("undefined (*new_player(char *param_1))[16];")
        );
        assert_eq!(
            fix_partial_access("x = p->field_0x8._1_1_ + uVar2._0_4_;"),
            "x = (*(undefined1 *)((byte *)&(p->field_0x8) + 1)) + (*(undefined4 *)((byte *)&(uVar2) + 0));"
        );
        // Not a partial access: left alone.
        assert_eq!(
            fix_partial_access("s._name_ = a._1_x;"),
            "s._name_ = a._1_x;"
        );
    }

    #[test]
    fn names_carry_addresses() {
        assert_eq!(addr_in_name("DAT_00403010"), Some(0x403010));
        assert_eq!(addr_in_name("PTR_140008010"), Some(0x140008010));
        assert_eq!(addr_in_name("s_HIGH_SCORE__d_00402004"), Some(0x402004));
        assert_eq!(addr_in_name("player_count"), None);
        assert_eq!(int_literal("int", 0xffff_fffe, 4), "-2");
        assert_eq!(int_literal("undefined4", 0xffff_fffe, 4), "0xfffffffe");
        assert_eq!(int_literal("short", 7, 2), "7");
        assert_eq!(c_string("say \"hi\"\n"), "\"say \\\"hi\\\"\\n\"");
    }

    use super::*;

    #[test]
    fn prototypes_and_identifiers() {
        let code = "/* WARNING: x { */\n\nundefined8 FUN_00101149(int param_1,char *param_2)\n\n{\n  puts(\"a { b\");\n  DAT_00104010 = DAT_00104010 + param_1;\n  return 0;\n}\n";
        assert_eq!(
            prototype(code).as_deref(),
            Some("undefined8 FUN_00101149(int param_1,char *param_2);")
        );
        let ids: Vec<String> = identifiers(code).into_iter().map(|i| i.0).collect();
        assert!(ids.contains(&"DAT_00104010".to_string()));
        assert!(
            !ids.iter().any(|i| i == "WARNING" || i == "a" || i == "b"),
            "comments and strings are skipped: {ids:?}"
        );
        assert!(identifiers("puts (x)")
            .iter()
            .any(|(n, call)| n == "puts" && *call));
    }

    #[test]
    fn names_become_c_identifiers() {
        assert_eq!(c_ident("Player::Update"), "Player__Update");
        assert_eq!(c_ident("operator.new"), "operator_new");
        assert_eq!(c_ident("~Foo"), "_Foo");
        assert_eq!(c_ident("1st"), "_1st");
        assert!(is_ram_placeholder("uRam00401000"));
        assert!(is_ram_placeholder("pcRam0040a000"));
        assert!(!is_ram_placeholder("Rambo"));
    }
}

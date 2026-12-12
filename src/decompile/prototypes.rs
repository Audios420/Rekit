//! Signatures of common Windows API and C library functions
//! ([`prototypes.h`](prototypes.h)), for the built-in decompiler and for
//! `rekit export`. With them a call prints as
//! `HANDLE h = CreateFileA("save.dat",0x40000000,0,NULL,2,0x80,NULL);`
//! instead of `lVar2 = CreateFileA(...)` with every argument a guess.

use std::collections::HashMap;
use std::sync::OnceLock;

/// The list itself: Ghidra-flavoured C, one declaration per line.
pub const DB: &str = include_str!("prototypes.h");

/// Declaration lines of the list, comments and blank lines removed.
fn lines() -> impl Iterator<Item = &'static str> {
    let mut in_comment = false;
    DB.lines().filter_map(move |l| {
        let t = l.trim();
        if in_comment {
            if t.contains("*/") {
                in_comment = false;
            }
            return None;
        }
        if t.starts_with("/*") {
            in_comment = !t.contains("*/");
            return None;
        }
        (!t.is_empty() && !t.starts_with("//")).then_some(t)
    })
}

/// Where the C library's types start in the list.
fn c_types_start() -> usize {
    DB.find("/* ---- C library types").unwrap_or(DB.len())
}

/// Where the C library's functions start in the list.
fn c_library_start() -> usize {
    DB.find("/* ---- C library (").unwrap_or(DB.len())
}

/// `typedef ...;` lines, in order (later ones use earlier ones).
pub fn typedefs() -> Vec<&'static str> {
    lines().filter(|l| l.starts_with("typedef ")).collect()
}

/// The Windows typedefs only: what an exported project's ghidra.h defines
/// (the C library's own types come from its headers).
pub fn windows_typedefs() -> Vec<&'static str> {
    let cut = c_types_start();
    lines()
        .filter(|l| l.starts_with("typedef "))
        .filter(|l| DB.find(*l).is_some_and(|at| at < cut))
        .collect()
}

/// True for C library functions (printf, malloc...): an exported project
/// gets their declarations from the system headers, not from the list.
pub fn is_c_library(decl: &str) -> bool {
    DB.find(decl).is_some_and(|at| at >= c_library_start())
}

/// Types whose size depends on the target, defined before the list is read.
/// Ghidra's names: `int` is 4 bytes, `longlong` 8.
pub fn target_typedefs(bits: u32, windows: bool) -> Vec<String> {
    let (ptr_u, ptr_s) = if bits == 64 {
        ("ulonglong", "longlong")
    } else {
        ("uint", "int")
    };
    // C's long: 4 bytes on Windows and on 32-bit, 8 on 64-bit Linux.
    let (long, ulong) = if windows || bits != 64 {
        ("int", "uint")
    } else {
        ("longlong", "ulonglong")
    };
    let wchar = if windows { "wchar16" } else { "wchar32" };
    let time_t = if bits == 64 || windows {
        "longlong"
    } else {
        "int"
    };
    let mut v = vec![
        format!("typedef {long} long;"),
        format!("typedef {ulong} ulong;"),
        format!("typedef {ptr_u} size_t;"),
        format!("typedef {ptr_s} ssize_t;"),
        format!("typedef {wchar} wchar_t;"),
        format!("typedef {time_t} time_t;"),
    ];
    for (n, t) in [
        ("ULONG_PTR", ptr_u),
        ("DWORD_PTR", ptr_u),
        ("UINT_PTR", ptr_u),
        ("SIZE_T", ptr_u),
        ("WPARAM", ptr_u),
        ("LONG_PTR", ptr_s),
        ("INT_PTR", ptr_s),
        ("LPARAM", ptr_s),
        ("LRESULT", ptr_s),
    ] {
        v.push(format!("typedef {t} {n};"));
    }
    v
}

/// Function name -> its declaration line.
fn table() -> &'static HashMap<&'static str, &'static str> {
    static T: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    T.get_or_init(|| {
        lines()
            .filter(|l| !l.starts_with("typedef "))
            .filter_map(|l| Some((function_name(l)?, l)))
            .collect()
    })
}

/// The name a declaration declares: the identifier just before its first `(`.
pub fn function_name(decl: &str) -> Option<&str> {
    let open = decl.find('(')?;
    let head = decl[..open].trim_end();
    let start = head
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map_or(0, |i| i + 1);
    let n = &head[start..];
    (!n.is_empty()).then_some(n)
}

/// The declaration for an import or function name, if the list has it.
/// Accepts `printf@GLIBC_2.2.5`, `KERNEL32!CreateFileA`, `KERNEL32::CreateFileA`,
/// `__imp_CreateFileA` and MSVC's 32-bit `_CreateFileA@28` spellings.
pub fn lookup(name: &str) -> Option<&'static str> {
    let t = table();
    let mut n = name;
    if let Some((_, r)) = n.rsplit_once('!') {
        n = r;
    }
    if let Some((_, r)) = n.rsplit_once("::") {
        n = r;
    }
    n = n.strip_prefix("__imp_").unwrap_or(n);
    if let Some(d) = t.get(n) {
        return Some(d);
    }
    let base = n.split('@').next().unwrap_or(n);
    if let Some(d) = t.get(base) {
        return Some(d);
    }
    // _CreateFileA@28 (stdcall decoration)
    if n.contains('@') {
        if let Some(d) = base.strip_prefix('_').and_then(|b| t.get(b)) {
            return Some(d);
        }
    }
    None
}

/// The declaration as real C for `include/imports.h`: Ghidra's pointer-sized
/// spellings are already typedefs in ghidra.h, so the line works as is.
pub fn as_c(decl: &str) -> String {
    decl.trim_end_matches(';').to_string() + ";"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_declarations() {
        assert!(lookup("CreateFileA")
            .unwrap()
            .starts_with("HANDLE __stdcall CreateFileA("));
        assert!(lookup("KERNEL32!WriteFile").is_some());
        assert!(lookup("printf@GLIBC_2.2.5").unwrap().contains("..."));
        assert!(lookup("_MessageBoxA@16").is_some());
        assert!(lookup("__imp_Sleep").is_some());
        assert!(lookup("my_own_function").is_none());
        assert_eq!(
            function_name("void * __cdecl malloc(size_t size);"),
            Some("malloc")
        );
        assert!(is_c_library(lookup("malloc").unwrap()));
        assert!(!is_c_library(lookup("CreateFileA").unwrap()));
        assert!(windows_typedefs().iter().any(|t| t.contains("HANDLE;")));
        assert!(!windows_typedefs().iter().any(|t| t.contains(" FILE;")));
    }

    #[test]
    fn every_line_is_one_declaration() {
        // Every non-typedef line declares a function, with no duplicates.
        let mut seen = std::collections::HashSet::new();
        for l in lines().filter(|l| !l.starts_with("typedef ")) {
            assert!(l.ends_with(");"), "not a prototype: {l}");
            let n = function_name(l).unwrap_or_else(|| panic!("no name: {l}"));
            assert!(seen.insert(n), "declared twice: {n}");
        }
        assert!(seen.len() > 300, "{}", seen.len());
        for l in typedefs() {
            assert!(l.ends_with(';'), "{l}");
        }
    }
}

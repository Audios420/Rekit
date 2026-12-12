//! Structure recovery for the built-in decompiler.
//!
//! The engine has no type information for the program's own data, so a
//! function that takes a pointer to a structure comes out as
//!
//! ```c
//! void FUN_00401230(longlong param_1) {
//!   *(int *)(param_1 + 0x1c) = *(int *)(param_1 + 0x1c) + 100;
//!   *(short *)(param_1 + 8) = *(short *)(param_1 + 8) + -1;
//! ```
//!
//! This module reads that first-pass C, collects every `*(T *)(param_N + off)`
//! access per parameter, joins parameters that are passed straight on to other
//! functions (so a structure used by several functions is one structure), and
//! builds structures with a field at each offset. The engine then decompiles
//! those functions again with the parameter typed, and the C reads
//! `param_1->field_0x1c = param_1->field_0x1c + 100;`.

use super::Decompiled;
use crate::export::{blank_noncode, prototype};
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, PartialEq)]
pub struct Field {
    pub offset: u64,
    pub size: u64,
    /// Ghidra type name (`int`, `undefined4`, `char *`).
    pub ty: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Struct {
    pub name: String,
    pub size: u64,
    pub fields: Vec<Field>,
}

/// Gaps up to this size are filled with single `undefined` bytes named by
/// offset (`field_0x24`), as Ghidra's own structure editor does, so an access
/// the analysis didn't see still prints as `*(int *)&p->field_0x24`.
const BYTE_GAP: u64 = 64;

impl Struct {
    /// Every member in order: the recovered fields and the filler between them.
    pub fn members(&self) -> Vec<Field> {
        let mut v = Vec::new();
        let mut at = 0;
        let gap = |v: &mut Vec<Field>, from: u64, to: u64| {
            if to - from <= BYTE_GAP {
                for o in from..to {
                    v.push(Field {
                        offset: o,
                        size: 1,
                        ty: "undefined".into(),
                        name: format!("field_{o:#x}"),
                    });
                }
            } else {
                v.push(Field {
                    offset: from,
                    size: to - from,
                    ty: format!("undefined[{}]", to - from),
                    name: format!("_pad_{from:#x}"),
                });
            }
        };
        for f in &self.fields {
            if f.offset > at {
                gap(&mut v, at, f.offset);
            }
            v.push(f.clone());
            at = f.offset + f.size;
        }
        if self.size > at {
            gap(&mut v, at, self.size);
        }
        v
    }

    /// `name size off:type:field ...` for the engine's `struct` request line.
    pub fn request_line(&self) -> String {
        let mut s = format!("{} {}", self.name, self.size);
        for f in self.members() {
            s.push_str(&format!(
                " {:#x}:{}:{}",
                f.offset,
                f.ty.replace(' ', "~"),
                f.name
            ));
        }
        s
    }

    /// The structure as C. Every member is naturally aligned and the filler
    /// is explicit, so any compiler puts each field at its offset.
    pub fn c_definition(&self) -> String {
        let mut s = format!("struct {} {{ /* {} bytes */\n", self.name, self.size);
        for f in self.members() {
            match f.ty.strip_prefix("undefined[") {
                Some(n) => s.push_str(&format!(
                    "    undefined {}[{}; /* {:#x} */\n",
                    f.name, n, f.offset
                )),
                None => s.push_str(&format!("    {} {}; /* {:#x} */\n", f.ty, f.name, f.offset)),
            }
        }
        s.push_str("};\n");
        s
    }
}

#[derive(Debug, Default)]
pub struct Recovery {
    pub structs: Vec<Struct>,
    /// Function address -> its prototype with the structure-pointer parameters.
    pub protos: BTreeMap<u64, String>,
}

/// Size in bytes of a Ghidra scalar type name, or of a pointer.
fn type_size(ty: &str, ptr: u64) -> Option<u64> {
    let t = ty.trim();
    if t.ends_with('*') {
        return Some(ptr);
    }
    Some(match t {
        "char" | "byte" | "sbyte" | "uchar" | "bool" | "undefined" | "undefined1" => 1,
        "short" | "ushort" | "undefined2" | "wchar16" | "word" => 2,
        "int" | "uint" | "undefined4" | "float" | "dword" | "wchar32" => 4,
        "longlong" | "ulonglong" | "undefined8" | "double" | "qword" => 8,
        "long" | "ulong" => ptr,
        _ => return None,
    })
}

/// Integer-like parameter types: a pointer the engine didn't recognize as one.
fn is_integer(ty: &str) -> bool {
    matches!(
        ty,
        "int" | "uint" | "longlong" | "ulonglong" | "undefined4" | "undefined8" | "long" | "ulong"
    )
}

/// Parameters of a prototype: (index from 1, type) for each `param_N`.
fn params(proto: &str) -> Vec<(usize, String)> {
    let Some(open) = proto.find('(') else {
        return Vec::new();
    };
    let close = proto.rfind(')').unwrap_or(proto.len());
    proto[open + 1..close]
        .split(',')
        .filter_map(|p| {
            let p = p.trim();
            let at = p.rfind("param_")?;
            let idx: usize = p[at + 6..].parse().ok()?;
            Some((idx, p[..at].trim().to_string()))
        })
        .collect()
}

fn parse_num(s: &str) -> Option<i64> {
    let s = s.trim();
    let (neg, s) = match s.strip_prefix('-') {
        Some(r) => (true, r.trim()),
        None => (false, s),
    };
    let v = if let Some(h) = s.strip_prefix("0x") {
        i64::from_str_radix(h, 16).ok()?
    } else {
        s.parse().ok()?
    };
    Some(if neg { -v } else { v })
}

/// One memory access through a parameter.
#[derive(Debug, Clone)]
struct Access {
    offset: u64,
    size: u64,
    ty: String,
}

/// What one function does with its parameters.
#[derive(Debug, Default)]
struct Uses {
    /// variable (param_N or a local) -> accesses through it
    access: HashMap<String, Vec<Access>>,
    /// (variable, callee name, callee argument index from 1)
    passes: Vec<(String, String, usize)>,
}

/// Skip spaces backwards from `i` (exclusive); index of the last non-space byte.
fn back(b: &[u8], mut i: usize) -> Option<usize> {
    while i > 0 {
        i -= 1;
        if b[i] != b' ' && b[i] != b'\t' && b[i] != b'\n' {
            return Some(i);
        }
    }
    None
}

/// True if the `*` at `k` dereferences (rather than multiplies): what comes
/// before it is not a value. `(int)*p` and `return *p` are dereferences.
fn unary_star(code: &str, k: usize) -> bool {
    let b = code.as_bytes();
    let Some(p) = back(b, k) else { return true };
    if b[p] == b')' {
        // A cast closes here: "(int)*p".
        let Some(open) = code[..p].rfind('(') else {
            return false;
        };
        let inner = code[open + 1..p].trim();
        return inner.ends_with('*') || type_size(inner, 8).is_some();
    }
    if b[p].is_ascii_alphanumeric() || b[p] == b'_' || b[p] == b']' {
        return code[..=p].ends_with("return");
    }
    true
}

/// If `code[..end]` ends with `*(T *)` (optionally followed by `(` and a cast),
/// return T. `end` is where the parameter name starts.
fn cast_before(code: &str, end: usize) -> Option<(String, bool)> {
    let b = code.as_bytes();
    let mut i = end;
    // An optional integer cast right before the name: ((longlong)param_1 + 8)
    let mut j = back(b, i)?;
    if b[j] == b')' {
        let open = code[..j].rfind('(')?;
        let inner = code[open + 1..j].trim();
        if !inner.ends_with('*') && type_size(inner, 8).is_some() {
            i = open;
            j = back(b, i)?;
        }
    }
    // "(" opening "(param_1 + off)"?
    let paren = b[j] == b'(';
    if paren {
        i = j;
        j = back(b, i)?;
    }
    if b[j] != b')' {
        return None;
    }
    let open = code[..j].rfind('(')?;
    let ty = code[open + 1..j].trim();
    let ty = ty.strip_suffix('*')?.trim();
    // The dereference star before "(T *)".
    let k = back(b, open)?;
    if b[k] != b'*' {
        return None;
    }
    if !unary_star(code, k) {
        return None;
    }
    Some((ty.to_string(), paren))
}

/// Local variable declarations at the top of a function body: name -> type.
fn locals(body: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for l in body.lines().skip(1) {
        let t = l.trim();
        if t.is_empty() {
            break;
        }
        let Some(decl) = t.strip_suffix(';') else {
            break;
        };
        if decl.contains('(') || decl.contains('=') || decl.contains('[') {
            continue;
        }
        let Some(cut) = decl.rfind([' ', '*']) else {
            continue;
        };
        let name = decl[cut + 1..].trim();
        let ty = decl[..=cut].trim();
        if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            m.insert(name.to_string(), ty.to_string());
        }
    }
    m
}

fn scan_function(code: &str, ptr: u64) -> (Vec<(usize, String)>, Uses) {
    let Some(proto) = prototype(code) else {
        return (Vec::new(), Uses::default());
    };
    let ps = params(&proto);
    let blank = blank_noncode(code);
    let body_at = blank.find('{').unwrap_or(0);
    let body = &blank[body_at..];
    let mut vars = locals(body);
    for (i, t) in &ps {
        vars.insert(format!("param_{i}"), t.clone());
    }
    let b = body.as_bytes();
    let mut uses = Uses::default();
    let mut i = 0;
    while i < b.len() {
        // next identifier
        if !(b[i].is_ascii_alphabetic() || b[i] == b'_')
            || (i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_'))
        {
            i += 1;
            continue;
        }
        let start = i;
        let mut e = i;
        while e < b.len() && (b[e].is_ascii_alphanumeric() || b[e] == b'_') {
            e += 1;
        }
        i = e;
        let var = &body[start..e];
        let Some(pty) = vars.get(var) else { continue };
        // Element size for pointer arithmetic on the variable itself.
        let elem = if let Some(t) = pty.strip_suffix('*') {
            match type_size(t, ptr) {
                Some(s) => s,
                None => continue, // already a pointer to a named type
            }
        } else if is_integer(pty) {
            1
        } else {
            continue;
        };
        let var = var.to_string();
        let rest = body[e..].trim_start();
        // var[k]
        if pty.ends_with('*') {
            if let Some(r) = rest.strip_prefix('[') {
                if let Some(k) = r.split(']').next().and_then(parse_num) {
                    if k >= 0 {
                        let t = pty.trim_end_matches('*').trim().to_string();
                        uses.access.entry(var).or_default().push(Access {
                            offset: k as u64 * elem,
                            size: elem,
                            ty: t,
                        });
                    }
                }
                continue;
            }
        }
        let cast = cast_before(body, start);
        // *(T *)(var + off)
        if let Some((ty, true)) = &cast {
            let r = rest.strip_prefix('+').map(str::trim_start);
            let off = match r {
                Some(r) => r.split(')').next().and_then(parse_num),
                None if rest.starts_with(')') => Some(0),
                None => None,
            };
            if let (Some(off), Some(sz)) = (off, type_size(ty, ptr)) {
                if off >= 0 {
                    uses.access.entry(var).or_default().push(Access {
                        offset: off as u64 * elem,
                        size: sz,
                        ty: ty.clone(),
                    });
                }
            }
            continue;
        }
        // *(T *)var
        if let Some((ty, false)) = &cast {
            if let Some(sz) = type_size(ty, ptr) {
                uses.access.entry(var).or_default().push(Access {
                    offset: 0,
                    size: sz,
                    ty: ty.clone(),
                });
            }
            continue;
        }
        // *var (pointer variable)
        if pty.ends_with('*') {
            if let Some(k) = back(b, start) {
                let unary = b[k] == b'*' && unary_star(body, k);
                if unary {
                    let t = pty.trim_end_matches('*').trim().to_string();
                    uses.access.entry(var).or_default().push(Access {
                        offset: 0,
                        size: elem,
                        ty: t,
                    });
                    continue;
                }
            }
        }
        // Passed on as a whole argument: f(..., var, ...)
        if rest.starts_with(',') || rest.starts_with(')') {
            if let Some((callee, argi)) = call_arg(body, start) {
                uses.passes.push((var, callee, argi));
            }
        }
    }
    (ps, uses)
}

/// If the expression at `at` is a whole argument of a call, the callee's name
/// and the argument's position (from 1).
fn call_arg(body: &str, at: usize) -> Option<(String, usize)> {
    let b = body.as_bytes();
    let mut depth = 0i32;
    let mut commas = 0;
    let mut i = at;
    // Only a bare name or a cast name is an argument as is.
    let k = back(b, at)?;
    if b[k] != b'(' && b[k] != b',' {
        // allow "(longlong)param_1"
        if b[k] != b')' {
            return None;
        }
    }
    while i > 0 {
        i -= 1;
        match b[i] {
            b')' => depth += 1,
            b'(' if depth > 0 => depth -= 1,
            b'(' => {
                // name before "("
                let e = back(b, i)? + 1;
                let s = body[..e]
                    .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .map_or(0, |x| x + 1);
                let name = &body[s..e];
                if name.is_empty() || name.as_bytes()[0].is_ascii_digit() {
                    return None;
                }
                if matches!(
                    name,
                    "if" | "while" | "for" | "switch" | "return" | "sizeof"
                ) {
                    return None;
                }
                return Some((name.to_string(), commas + 1));
            }
            b',' if depth == 0 => commas += 1,
            b';' | b'{' | b'}' | b'=' if depth == 0 => return None,
            _ => {}
        }
    }
    None
}

fn find(parent: &mut [usize], x: usize) -> usize {
    let mut r = x;
    while parent[r] != r {
        r = parent[r];
    }
    let mut y = x;
    while parent[y] != r {
        let n = parent[y];
        parent[y] = r;
        y = n;
    }
    r
}

/// A function's prototype, its `param_N` types, and what it does with its variables.
type Scanned = (String, Vec<(usize, String)>, Uses);

/// Recover structures from first-pass C. `ptr` is the pointer size in bytes.
pub fn recover(funcs: &[Decompiled], ptr: u64) -> Recovery {
    let by_name: HashMap<&str, u64> = funcs
        .iter()
        .filter_map(|f| Some((f.name.as_deref()?, f.addr)))
        .collect();
    let mut scanned: BTreeMap<u64, Scanned> = BTreeMap::new();
    for f in funcs {
        let Some(code) = &f.code else { continue };
        let Some(proto) = prototype(code) else {
            continue;
        };
        // Ghidra's pointer-to-array returns and similar don't re-parse: leave those alone.
        if proto.contains("(*)") {
            continue;
        }
        let (ps, uses) = scan_function(code, ptr);
        scanned.insert(f.addr, (proto, ps, uses));
    }
    // One node per (function, variable): parameters and locals.
    let mut ids: HashMap<(u64, String), usize> = HashMap::new();
    let mut keys: Vec<(u64, String)> = Vec::new();
    let node = |ids: &mut HashMap<(u64, String), usize>,
                keys: &mut Vec<(u64, String)>,
                k: (u64, String)| {
        *ids.entry(k.clone()).or_insert_with(|| {
            keys.push(k);
            keys.len() - 1
        })
    };
    for (&a, (_, ps, uses)) in &scanned {
        for (i, _) in ps {
            node(&mut ids, &mut keys, (a, format!("param_{i}")));
        }
        for v in uses.access.keys() {
            node(&mut ids, &mut keys, (a, v.clone()));
        }
        for (v, _, _) in &uses.passes {
            node(&mut ids, &mut keys, (a, v.clone()));
        }
    }
    let mut parent: Vec<usize> = (0..keys.len()).collect();
    for (&a, (_, _, uses)) in &scanned {
        for (v, callee, ai) in &uses.passes {
            let Some(&ca) = by_name.get(callee.as_str()) else {
                continue;
            };
            let target = (ca, format!("param_{ai}"));
            if let (Some(&x), Some(&y)) = (ids.get(&(a, v.clone())), ids.get(&target)) {
                let (rx, ry) = (find(&mut parent, x), find(&mut parent, y));
                if rx != ry {
                    parent[rx.max(ry)] = rx.min(ry);
                }
            }
        }
    }
    // Gather accesses per class.
    let mut classes: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for n in 0..keys.len() {
        let r = find(&mut parent, n);
        classes.entry(r).or_default().push(n);
    }
    let param_type = |a: u64, v: &str| -> Option<String> {
        let i: usize = v.strip_prefix("param_")?.parse().ok()?;
        scanned[&a]
            .1
            .iter()
            .find(|(pi, _)| *pi == i)
            .map(|(_, t)| t.clone())
    };
    let mut out = Recovery::default();
    let mut retype: BTreeMap<u64, Vec<(usize, String)>> = BTreeMap::new();
    for members in classes.values() {
        // Only classes that reach a parameter can be typed.
        if !members
            .iter()
            .any(|&n| param_type(keys[n].0, &keys[n].1).is_some())
        {
            continue;
        }
        let mut acc: Vec<&Access> = Vec::new();
        let mut any_integer = false;
        for &n in members {
            let (a, v) = &keys[n];
            let (_, _, uses) = &scanned[a];
            if let Some(x) = uses.access.get(v) {
                acc.extend(x.iter());
                if param_type(*a, v).is_some_and(|t| is_integer(&t)) {
                    any_integer = true;
                }
            }
        }
        if acc.is_empty() {
            continue;
        }
        let mut offsets: Vec<u64> = acc.iter().map(|a| a.offset).collect();
        offsets.sort_unstable();
        offsets.dedup();
        let mixed = acc.iter().any(|a| a.size != acc[0].size);
        // A structure: several fields, and either a parameter the engine took
        // for an integer or fields of different sizes (an int* used as int[]
        // stays an array).
        if offsets.len() < 2 || !(any_integer || mixed) {
            continue;
        }
        let fields = layout(&acc, ptr);
        if fields.len() < 2 {
            continue;
        }
        let align = fields
            .iter()
            .map(|f| f.size.min(ptr))
            .max()
            .unwrap_or(1)
            .max(1);
        let end = fields.last().map_or(0, |f| f.offset + f.size);
        let size = end.div_ceil(align) * align;
        let name = format!("struct_{}", out.structs.len() + 1);
        for &n in members {
            let (a, v) = &keys[n];
            // Parameters used as pointers (not plain counters passed along).
            if let Some(t) = param_type(*a, v) {
                if is_integer(&t) || t.ends_with('*') {
                    let i: usize = v["param_".len()..].parse().unwrap_or(0);
                    retype.entry(*a).or_default().push((i, name.clone()));
                }
            }
        }
        out.structs.push(Struct { name, size, fields });
    }
    for (a, list) in retype {
        let (proto, _, _) = &scanned[&a];
        if let Some(p) = retyped(proto, &list) {
            out.protos.insert(a, p);
        }
    }
    out
}

/// Fields from accesses: per offset the most used size, preferring a real
/// type over `undefinedN`; naturally aligned and non-overlapping.
fn layout(acc: &[&Access], ptr: u64) -> Vec<Field> {
    let mut per: BTreeMap<u64, Vec<&Access>> = BTreeMap::new();
    for a in acc {
        per.entry(a.offset).or_default().push(a);
    }
    let mut fields: Vec<Field> = Vec::new();
    for (off, list) in per {
        let mut count: HashMap<u64, usize> = HashMap::new();
        for a in &list {
            *count.entry(a.size).or_default() += 1;
        }
        let size = *count
            .iter()
            .max_by_key(|(s, c)| (**c, **s))
            .map(|(s, _)| s)
            .unwrap();
        let ty = list
            .iter()
            .filter(|a| a.size == size)
            .map(|a| a.ty.as_str())
            .find(|t| !t.starts_with("undefined"))
            .or_else(|| list.iter().find(|a| a.size == size).map(|a| a.ty.as_str()))
            .unwrap_or("undefined")
            .to_string();
        let align = size.min(ptr).max(1);
        if off % align != 0 {
            continue;
        }
        if let Some(last) = fields.last() {
            if last.offset + last.size > off {
                continue;
            }
        }
        fields.push(Field {
            offset: off,
            size,
            ty,
            name: format!("field_{off:#x}"),
        });
    }
    fields
}

/// The prototype with the given parameters retyped as pointers to structures.
fn retyped(proto: &str, list: &[(usize, String)]) -> Option<String> {
    let open = proto.find('(')?;
    let close = proto.rfind(')')?;
    let args: Vec<String> = proto[open + 1..close]
        .split(',')
        .map(|p| {
            let p = p.trim();
            if let Some(at) = p.rfind("param_") {
                if let Ok(idx) = p[at + 6..].parse::<usize>() {
                    if let Some((_, s)) = list.iter().find(|(i, _)| *i == idx) {
                        return format!("{s} *param_{idx}");
                    }
                }
            }
            p.to_string()
        })
        .collect();
    Some(format!("{}({});", &proto[..open], args.join(",")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(addr: u64, name: &str, code: &str) -> Decompiled {
        Decompiled {
            addr,
            name: Some(name.into()),
            code: Some(code.into()),
            error: None,
        }
    }

    #[test]
    fn recovers_a_struct_across_calls() {
        let funcs = vec![
            f(0x1000, "move_player", "void move_player(int *param_1,int param_2,int param_3)\n{\n  *param_1 = *param_1 + param_2 * 7;\n  param_1[1] = param_1[1] + param_3;\n  if (200 < param_1[1]) {\n    *(short *)(param_1 + 2) = *(short *)(param_1 + 2) + -1;\n    param_1[1] = 0;\n  }\n  return;\n}\n"),
            f(0x1040, "add_score", "void add_score(longlong param_1,uint param_2)\n{\n  *(int *)(param_1 + 0x1c) = *(int *)(param_1 + 0x1c) + *(int *)(&DAT_00403000 + (ulonglong)(param_2 & 7) * 4);\n  return;\n}\n"),
            f(0x1080, "update", "void update(longlong param_1)\n{\n  add_score(param_1,3);\n  move_player((int *)param_1,1,2);\n  return;\n}\n"),
            f(0x10c0, "table", "int table(int *param_1)\n{\n  return *param_1 + param_1[1] + param_1[2];\n}\n"),
        ];
        let r = recover(&funcs, 8);
        assert_eq!(r.structs.len(), 1, "{:#?}", r.structs);
        let s = &r.structs[0];
        let offs: Vec<(u64, &str)> = s.fields.iter().map(|f| (f.offset, f.ty.as_str())).collect();
        assert_eq!(
            offs,
            vec![(0, "int"), (4, "int"), (8, "short"), (0x1c, "int")]
        );
        assert_eq!(s.size, 0x20);
        assert_eq!(
            r.protos[&0x1040],
            "void add_score(struct_1 *param_1,uint param_2);"
        );
        assert_eq!(
            r.protos[&0x1000],
            "void move_player(struct_1 *param_1,int param_2,int param_3);"
        );
        assert_eq!(r.protos[&0x1080], "void update(struct_1 *param_1);");
        // int* read as an array stays an array.
        assert!(!r.protos.contains_key(&0x10c0));
        let c = s.c_definition();
        assert!(c.contains("undefined field_0xa; /* 0xa */"), "{c}");
        assert!(c.contains("int field_0x1c; /* 0x1c */"), "{c}");
        assert!(c.contains("short field_0x8;"), "{c}");
        assert!(s
            .request_line()
            .starts_with("struct_1 32 0x0:int:field_0x0"));
    }

    #[test]
    fn multiplication_is_not_a_dereference() {
        let funcs = vec![f(0x1000, "g", "int g(int *param_1,int param_2)\n{\n  return param_2 * *(short *)(param_1 + 1) + *(int *)(param_1 + 2);\n}\n")];
        let r = recover(&funcs, 4);
        assert_eq!(r.structs.len(), 1);
        let offs: Vec<u64> = r.structs[0].fields.iter().map(|f| f.offset).collect();
        assert_eq!(offs, vec![4, 8]);
    }
}

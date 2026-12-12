//! Android's binary XML (AXML): the compiled `AndroidManifest.xml` (and layout
//! files) inside an APK. [`decode`] turns it back into readable XML, and
//! [`Manifest`] pulls out the app's package name, version and entry activity.
//!
//! Hostile-input safe: every offset is bounds-checked, sizes are capped, and a
//! damaged file gives an error or partial XML, never a panic.

use std::fmt::Write;

const RES_XML: u16 = 0x0003;
const STRING_POOL: u16 = 0x0001;
const RESOURCE_MAP: u16 = 0x0180;
const START_NS: u16 = 0x0100;
const START_EL: u16 = 0x0102;
const END_EL: u16 = 0x0103;
const CDATA: u16 = 0x0104;
const NONE: u32 = 0xffff_ffff;
const MAX_STRINGS: usize = 1 << 20;
const MAX_DEPTH: usize = 256;

/// Is this compiled Android XML?
pub fn is_axml(data: &[u8]) -> bool {
    data.len() >= 8 && u16le(data, 0) == Some(RES_XML) && u16le(data, 2) == Some(8)
}

fn u16le(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o.checked_add(2)?)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}
fn u32le(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o.checked_add(4)?)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_pool(d: &[u8], at: usize, header: usize, size: usize) -> Option<Vec<String>> {
    let chunk = d.get(at..at.checked_add(size)?)?;
    let count = u32le(chunk, 8)? as usize;
    let flags = u32le(chunk, 16)?;
    let start = u32le(chunk, 20)? as usize;
    if count > MAX_STRINGS {
        return None;
    }
    let utf8 = flags & 0x100 != 0;
    let mut out = Vec::with_capacity(count.min(4096));
    for i in 0..count {
        let off = u32le(chunk, header + i * 4)? as usize;
        let p = start.checked_add(off)?;
        out.push(
            if utf8 {
                utf8_at(chunk, p)
            } else {
                utf16_at(chunk, p)
            }
            .unwrap_or_default(),
        );
    }
    Some(out)
}

fn utf8_at(c: &[u8], mut p: usize) -> Option<String> {
    // UTF-16 length, then UTF-8 length; each 1 or 2 bytes.
    for i in 0..2 {
        let b = *c.get(p)? as usize;
        p += 1;
        let n = if b & 0x80 != 0 {
            let lo = *c.get(p)? as usize;
            p += 1;
            ((b & 0x7f) << 8) | lo
        } else {
            b
        };
        if i == 1 {
            let bytes = c.get(p..p.checked_add(n)?)?;
            return Some(String::from_utf8_lossy(bytes).into_owned());
        }
    }
    None
}

fn utf16_at(c: &[u8], mut p: usize) -> Option<String> {
    let mut n = u16le(c, p)? as usize;
    p += 2;
    if n & 0x8000 != 0 {
        n = ((n & 0x7fff) << 16) | u16le(c, p)? as usize;
        p += 2;
    }
    let bytes = c.get(p..p.checked_add(n.checked_mul(2)?)?)?;
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u16::from_le_bytes(*b))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

/// Names of common `android:` attributes, by resource id, for manifests whose
/// attribute-name strings were stripped by an obfuscator.
fn android_attr(id: u32) -> Option<&'static str> {
    Some(match id {
        0x0101_0000 => "theme",
        0x0101_0001 => "label",
        0x0101_0002 => "icon",
        0x0101_0003 => "name",
        0x0101_0006 => "permission",
        0x0101_000c => "process",
        0x0101_000e => "enabled",
        0x0101_0010 => "exported",
        0x0101_001d => "screenOrientation",
        0x0101_0024 => "value",
        0x0101_0025 => "resource",
        0x0101_0026 => "mimeType",
        0x0101_0027 => "scheme",
        0x0101_0028 => "host",
        0x0101_002a => "path",
        0x0101_002b => "pathPrefix",
        0x0101_020c => "minSdkVersion",
        0x0101_021b => "versionCode",
        0x0101_021c => "versionName",
        0x0101_0270 => "targetSdkVersion",
        0x0101_0271 => "maxSdkVersion",
        0x0101_000f => "debuggable",
        0x0101_0011 => "allowBackup",
        0x0101_001f => "configChanges",
        0x0101_022b => "installLocation",
        0x0101_02b7 => "hardwareAccelerated",
        0x0101_0280 => "allowTaskReparenting",
        0x0101_0018 => "authorities",
        0x0101_0020 => "launchMode",
        0x0101_0021 => "required",
        0x0101_02d3 => "largeHeap",
        0x0101_0473 => "extractNativeLibs",
        0x0101_04ec => "usesCleartextTraffic",
        0x0101_0527 => "roundIcon",
        0x0101_0572 => "compileSdkVersion",
        0x0101_0573 => "compileSdkVersionCodename",
        0x0101_0202 => "windowSoftInputMode",
        _ => return None,
    })
}

fn escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            c if (c as u32) < 0x20 && c != '\n' && c != '\t' && c != '\r' => {
                let _ = write!(o, "&#x{:x};", c as u32);
            }
            c => o.push(c),
        }
    }
    o
}

fn value(strings: &[String], raw: u32, ty: u8, data: u32) -> String {
    if raw != NONE {
        if let Some(s) = strings.get(raw as usize) {
            return s.clone();
        }
    }
    match ty {
        0x00 => String::new(),
        0x01 => format!("@0x{data:08x}"),
        0x02 => format!("?0x{data:08x}"),
        0x03 => strings.get(data as usize).cloned().unwrap_or_default(),
        0x04 => f32::from_bits(data).to_string(),
        0x05 => {
            let units = ["px", "dp", "sp", "pt", "in", "mm"];
            format!(
                "{}{}",
                complex(data),
                units.get((data & 0xf) as usize).copied().unwrap_or("")
            )
        }
        0x06 => format!(
            "{}{}",
            complex(data) * 100.0,
            if data & 0xf == 0 { "%" } else { "%p" }
        ),
        0x10 => (data as i32).to_string(),
        0x11 => format!("0x{data:x}"),
        0x12 => (data != 0).to_string(),
        0x1c..=0x1f => format!("#{data:08x}"),
        _ => format!("0x{data:08x}"),
    }
}

fn complex(data: u32) -> f32 {
    let mantissa = (data & 0xffff_ff00) as i32 as f32;
    let radix = [
        1.0 / 256.0,
        1.0 / 32768.0,
        1.0 / 8388608.0,
        1.0 / 2147483648.0,
    ];
    mantissa * radix[((data >> 4) & 3) as usize]
}

/// What the manifest says about the app.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Manifest {
    pub package: Option<String>,
    pub version_name: Option<String>,
    pub version_code: Option<String>,
    pub min_sdk: Option<String>,
    pub target_sdk: Option<String>,
    /// The `android:name` of the application class, if it has its own.
    pub application: Option<String>,
    /// The activity that opens from the launcher.
    pub launcher: Option<String>,
}

/// Decode binary XML into text XML, and read the manifest fields on the way.
pub fn decode(d: &[u8]) -> Result<(String, Manifest), String> {
    if !is_axml(d) {
        return Err("not Android binary XML".into());
    }
    let total = (u32le(d, 4).unwrap_or(0) as usize).min(d.len());
    let mut strings: Vec<String> = Vec::new();
    let mut res_ids: Vec<u32> = Vec::new();
    let mut ns: Vec<(String, String)> = Vec::new(); // (uri, prefix)
    let mut pending_ns: Vec<(String, String)> = Vec::new();
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    let mut m = Manifest::default();
    let mut stack: Vec<String> = Vec::new();
    // For the launcher activity: the current activity's name and what its intent-filter holds.
    let mut activity: Option<String> = None;
    let (mut has_main, mut has_launcher) = (false, false);
    let mut open_tag = false;
    let mut at = 8usize;
    while at + 8 <= total {
        let ty = u16le(d, at).unwrap_or(0);
        let hsize = u16le(d, at + 2).unwrap_or(0) as usize;
        let size = u32le(d, at + 4).unwrap_or(0) as usize;
        if size < 8 || at + size > total || hsize > size {
            break;
        }
        let name_of = |idx: u32| -> String {
            let s = strings.get(idx as usize).cloned().unwrap_or_default();
            if s.is_empty() {
                if let Some(n) = res_ids.get(idx as usize).and_then(|&id| android_attr(id)) {
                    return n.to_string();
                }
                if let Some(id) = res_ids.get(idx as usize) {
                    return format!("attr_0x{id:08x}");
                }
            }
            s
        };
        match ty {
            STRING_POOL => {
                strings = read_pool(d, at, hsize, size).ok_or("damaged string pool")?;
            }
            RESOURCE_MAP => {
                res_ids = (at + hsize..at + size)
                    .step_by(4)
                    .filter_map(|o| u32le(d, o))
                    .take(MAX_STRINGS)
                    .collect();
            }
            START_NS => {
                let prefix = u32le(d, at + 16).map(&name_of).unwrap_or_default();
                let uri = u32le(d, at + 20).map(&name_of).unwrap_or_default();
                ns.push((uri.clone(), prefix.clone()));
                pending_ns.push((uri, prefix));
            }
            START_EL => {
                if stack.len() >= MAX_DEPTH {
                    return Err("elements nested too deeply".into());
                }
                let e = at + 16;
                let name = u32le(d, e + 4).map(&name_of).unwrap_or_default();
                let a_start = u16le(d, e + 8).unwrap_or(20) as usize;
                let a_size = (u16le(d, e + 10).unwrap_or(20) as usize).max(20);
                let a_count = u16le(d, e + 12).unwrap_or(0) as usize;
                if open_tag {
                    xml.push_str(">\n");
                }
                let indent = "    ".repeat(stack.len());
                let _ = write!(xml, "{indent}<{}", escape(&name));
                for (uri, prefix) in pending_ns.drain(..) {
                    let _ = write!(xml, " xmlns:{}=\"{}\"", escape(&prefix), escape(&uri));
                }
                let mut attrs: Vec<(String, String)> = Vec::new();
                for i in 0..a_count {
                    let a = e + a_start + i * a_size;
                    if a + 20 > at + size {
                        break;
                    }
                    let a_ns = u32le(d, a).unwrap_or(NONE);
                    let a_name = u32le(d, a + 4).map(&name_of).unwrap_or_default();
                    let raw = u32le(d, a + 8).unwrap_or(NONE);
                    let vty = d.get(a + 15).copied().unwrap_or(0);
                    let vdata = u32le(d, a + 16).unwrap_or(0);
                    let v = value(&strings, raw, vty, vdata);
                    let prefix = if a_ns == NONE {
                        String::new()
                    } else {
                        let uri = strings.get(a_ns as usize).cloned().unwrap_or_default();
                        ns.iter()
                            .rev()
                            .find(|(u, _)| *u == uri)
                            .map(|(_, p)| format!("{p}:"))
                            .unwrap_or_default()
                    };
                    let _ = write!(
                        xml,
                        "\n{indent}    {}{}=\"{}\"",
                        escape(&prefix),
                        escape(&a_name),
                        escape(&v)
                    );
                    attrs.push((a_name, v));
                }
                let get = |k: &str| attrs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
                let parent = stack.last().map(String::as_str).unwrap_or("");
                match (parent, name.as_str()) {
                    ("", "manifest") => {
                        m.package = get("package");
                        m.version_name = get("versionName");
                        m.version_code = get("versionCode");
                    }
                    ("manifest", "uses-sdk") => {
                        m.min_sdk = get("minSdkVersion");
                        m.target_sdk = get("targetSdkVersion");
                    }
                    ("manifest", "application") => m.application = get("name"),
                    ("application", "activity" | "activity-alias") => {
                        activity = get("name").or_else(|| get("targetActivity"));
                        has_main = false;
                        has_launcher = false;
                    }
                    ("intent-filter", "action")
                        if get("name").as_deref() == Some("android.intent.action.MAIN") =>
                    {
                        has_main = true
                    }
                    ("intent-filter", "category")
                        if get("name").as_deref() == Some("android.intent.category.LAUNCHER") =>
                    {
                        has_launcher = true
                    }
                    _ => {}
                }
                if has_main && has_launcher && m.launcher.is_none() {
                    m.launcher = activity.clone();
                }
                stack.push(name);
                open_tag = true;
            }
            END_EL => {
                let name = stack.pop().unwrap_or_default();
                if open_tag {
                    xml.push_str(" />\n");
                } else {
                    let _ = writeln!(xml, "{}</{}>", "    ".repeat(stack.len()), escape(&name));
                }
                open_tag = false;
            }
            CDATA => {
                if open_tag {
                    xml.push_str(">\n");
                    open_tag = false;
                }
                let t = u32le(d, at + 16).map(&name_of).unwrap_or_default();
                let _ = writeln!(xml, "{}{}", "    ".repeat(stack.len()), escape(&t));
            }
            _ => {}
        }
        at += size;
    }
    if open_tag {
        xml.push_str(" />\n");
    }
    // Close anything a truncated file left open.
    while let Some(n) = stack.pop() {
        let _ = writeln!(xml, "{}</{}>", "    ".repeat(stack.len()), escape(&n));
    }
    // Relative class names (".MainActivity") are relative to the package.
    let full = |n: &Option<String>| -> Option<String> {
        let n = n.as_ref()?;
        Some(match (&m.package, n.starts_with('.')) {
            (Some(p), true) => format!("{p}{n}"),
            _ => n.clone(),
        })
    };
    m.launcher = full(&m.launcher);
    m.application = full(&m.application);
    Ok((xml, m))
}

/// Builds binary XML (for tests here and in tests/recover.rs).
#[doc(hidden)]
pub struct Builder {
    body: Vec<u8>,
}

impl Builder {
    fn node(&mut self, ty: u16, ext: &[u8]) {
        let size = 16 + ext.len() as u32;
        self.body.extend(ty.to_le_bytes());
        self.body.extend(16u16.to_le_bytes());
        self.body.extend(size.to_le_bytes());
        self.body.extend(1u32.to_le_bytes()); // line
        self.body.extend(NONE.to_le_bytes()); // comment
        self.body.extend(ext);
    }
    pub fn ns(&mut self, prefix: u32, uri: u32) {
        let mut e = prefix.to_le_bytes().to_vec();
        e.extend(uri.to_le_bytes());
        self.node(START_NS, &e);
    }
    /// Attributes: (namespace, name, raw string, value type, value data).
    pub fn start(&mut self, name: u32, attrs: &[(u32, u32, Option<u32>, u8, u32)]) {
        let mut e = Vec::new();
        e.extend(NONE.to_le_bytes());
        e.extend(name.to_le_bytes());
        e.extend(20u16.to_le_bytes());
        e.extend(20u16.to_le_bytes());
        e.extend((attrs.len() as u16).to_le_bytes());
        e.extend([0u8; 6]);
        for &(ns, n, raw, ty, data) in attrs {
            e.extend(ns.to_le_bytes());
            e.extend(n.to_le_bytes());
            e.extend(raw.unwrap_or(NONE).to_le_bytes());
            e.extend(8u16.to_le_bytes());
            e.push(0);
            e.push(ty);
            e.extend(data.to_le_bytes());
        }
        self.node(START_EL, &e);
    }
    pub fn end(&mut self, name: u32) {
        let mut e = NONE.to_le_bytes().to_vec();
        e.extend(name.to_le_bytes());
        self.node(END_EL, &e);
    }
}

#[doc(hidden)]
pub fn build(strings: &[&str], res_ids: &[u32], f: impl FnOnce(&mut Builder)) -> Vec<u8> {
    // String pool, UTF-8.
    let mut data = Vec::new();
    let mut offs = Vec::new();
    for s in strings {
        offs.push(data.len() as u32);
        let n = s.chars().count();
        data.push(n as u8);
        data.push(s.len() as u8);
        data.extend(s.as_bytes());
        data.push(0);
    }
    while data.len() % 4 != 0 {
        data.push(0);
    }
    let header = 28u32;
    let start = header + 4 * strings.len() as u32;
    let mut pool = Vec::new();
    pool.extend(STRING_POOL.to_le_bytes());
    pool.extend((header as u16).to_le_bytes());
    pool.extend((start + data.len() as u32).to_le_bytes());
    pool.extend((strings.len() as u32).to_le_bytes());
    pool.extend(0u32.to_le_bytes());
    pool.extend(0x100u32.to_le_bytes());
    pool.extend(start.to_le_bytes());
    pool.extend(0u32.to_le_bytes());
    for o in offs {
        pool.extend(o.to_le_bytes());
    }
    pool.extend(data);
    let mut map = Vec::new();
    map.extend(RESOURCE_MAP.to_le_bytes());
    map.extend(8u16.to_le_bytes());
    map.extend((8 + 4 * res_ids.len() as u32).to_le_bytes());
    for id in res_ids {
        map.extend(id.to_le_bytes());
    }
    let mut b = Builder { body: Vec::new() };
    f(&mut b);
    let mut out = Vec::new();
    out.extend(RES_XML.to_le_bytes());
    out.extend(8u16.to_le_bytes());
    out.extend(((8 + pool.len() + map.len() + b.body.len()) as u32).to_le_bytes());
    out.extend(pool);
    out.extend(map);
    out.extend(b.body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal compiled manifest, built the way aapt2 lays it out.
    pub fn sample() -> Vec<u8> {
        let strings = [
            "versionCode",
            "versionName",
            "name",
            "android",
            "http://schemas.android.com/apk/res/android",
            "",
            "package",
            "manifest",
            "com.example.game",
            "1.2",
            "application",
            "activity",
            ".Main",
            "intent-filter",
            "action",
            "android.intent.action.MAIN",
            "category",
            "android.intent.category.LAUNCHER",
            "uses-sdk",
            "minSdkVersion",
        ];
        crate::recover::axml::build(&strings, &[0x0101_021b, 0x0101_021c, 0x0101_0003], |b| {
            b.ns(3, 4);
            b.start(
                7,
                &[
                    (4, 0, None, 0x10, 12),
                    (4, 1, Some(9), 0x03, 9),
                    (NONE, 6, Some(8), 0x03, 8),
                ],
            );
            b.start(18, &[(4, 19, None, 0x10, 21)]);
            b.end(18);
            b.start(10, &[]);
            b.start(11, &[(4, 2, Some(12), 0x03, 12)]);
            b.start(13, &[]);
            b.start(14, &[(4, 2, Some(15), 0x03, 15)]);
            b.end(14);
            b.start(16, &[(4, 2, Some(17), 0x03, 17)]);
            b.end(16);
            b.end(13);
            b.end(11);
            b.end(10);
            b.end(7);
        })
    }

    #[test]
    fn decodes_a_manifest() {
        let (xml, m) = decode(&sample()).unwrap();
        assert_eq!(m.package.as_deref(), Some("com.example.game"));
        assert_eq!(m.version_name.as_deref(), Some("1.2"));
        assert_eq!(m.version_code.as_deref(), Some("12"));
        assert_eq!(m.min_sdk.as_deref(), Some("21"));
        assert_eq!(m.launcher.as_deref(), Some("com.example.game.Main"));
        assert!(
            xml.contains("xmlns:android=\"http://schemas.android.com/apk/res/android\""),
            "{xml}"
        );
        assert!(xml.contains("android:versionName=\"1.2\""), "{xml}");
        assert!(xml.contains("</manifest>"), "{xml}");
    }

    #[test]
    fn damaged_never_panics() {
        let s = sample();
        for cut in 0..s.len() {
            let _ = decode(&s[..cut]);
        }
        let mut x = s.clone();
        for i in 8..x.len() {
            let old = x[i];
            x[i] = 0xff;
            let _ = decode(&x);
            x[i] = old;
        }
    }
}

//! Regression tests for the v0.9 code review: crafted files that used to
//! exhaust memory, quadratic symbol loading, overflow on hostile headers,
//! "--" text in rename/comment, duplicate names in the native export, the
//! analysis cache, and the MCP server's concurrency, cancel and timeouts.

mod common;
use rekit::binary::{self, MAX_IMPORTS};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

fn put<const N: usize>(f: &mut Vec<u8>, at: usize, b: [u8; N]) {
    if f.len() < at + N {
        f.resize(at + N, 0);
    }
    f[at..at + N].copy_from_slice(&b);
}

/// 64-bit ELF section header.
#[allow(clippy::too_many_arguments)]
fn sh(
    name: u32,
    kind: u32,
    flags: u64,
    addr: u64,
    off: u64,
    size: u64,
    link: u32,
    ent: u64,
) -> Vec<u8> {
    let mut v = Vec::with_capacity(64);
    v.extend(name.to_le_bytes());
    v.extend(kind.to_le_bytes());
    v.extend(flags.to_le_bytes());
    v.extend(addr.to_le_bytes());
    v.extend(off.to_le_bytes());
    v.extend(size.to_le_bytes());
    v.extend(link.to_le_bytes());
    v.extend(0u32.to_le_bytes());
    v.extend(8u64.to_le_bytes());
    v.extend(ent.to_le_bytes());
    v
}

/// 64-bit ELF header with `shnum` section headers at `shoff`.
fn elf_header(kind: u16, entry: u64, shoff: u64, shnum: u16, shstrndx: u16) -> Vec<u8> {
    let mut h = b"\x7fELF\x02\x01\x01".to_vec();
    h.resize(16, 0);
    h.extend(kind.to_le_bytes());
    h.extend(0x3eu16.to_le_bytes());
    h.extend(1u32.to_le_bytes());
    h.extend(entry.to_le_bytes());
    h.extend(0u64.to_le_bytes());
    h.extend(shoff.to_le_bytes());
    h.extend(0u32.to_le_bytes());
    for v in [64u16, 0, 0, 64, shnum, shstrndx] {
        h.extend(v.to_le_bytes());
    }
    h
}

/// `n` distinct function symbols f0000000.. in .symtab, listed by `copies`
/// identical section headers (review: mkelf.py, and the SHT_SYMTAB variant
/// of mkbomb.py).
fn elf_with_symbols(n: usize, copies: usize) -> Vec<u8> {
    let text = vec![0xc3u8; 16];
    let mut names = vec![0u8];
    let mut syms = vec![0u8; 24];
    for i in 0..n {
        let off = names.len() as u32;
        names.extend(format!("f{i:07}\0").as_bytes());
        syms.extend(off.to_le_bytes());
        syms.extend([0x12, 0]);
        syms.extend(1u16.to_le_bytes());
        syms.extend((0x401000u64 + i as u64 * 16).to_le_bytes());
        syms.extend(16u64.to_le_bytes());
    }
    let o_text = 64u64;
    let o_sym = o_text + text.len() as u64;
    let o_str = o_sym + syms.len() as u64;
    let o_sh = (o_str + names.len() as u64 + 7) & !7;
    let mut shs = sh(0, 0, 0, 0, 0, 0, 0, 0);
    shs.extend(sh(0, 1, 6, 0x401000, o_text, 16, 0, 0));
    shs.extend(sh(0, 3, 0, 0, o_str, names.len() as u64, 0, 0));
    for _ in 0..copies {
        shs.extend(sh(0, 2, 0, 0, o_sym, syms.len() as u64, 2, 24));
    }
    let mut d = elf_header(2, 0x401000, o_sh, (3 + copies) as u16, 0);
    d.extend(&text);
    d.extend(&syms);
    d.extend(&names);
    d.resize(o_sh as usize, 0);
    d.extend(shs);
    d
}

/// Review repro mkbomb.py: `k` .dynsym headers over one `size`-byte table, entsize 1.
fn elf_dynsym_bomb(k: usize, size: usize) -> Vec<u8> {
    let o_str = 64u64;
    let o_tab = 128u64;
    let o_sh = (o_tab + size as u64 + 7) & !7;
    let mut d = elf_header(3, 0, o_sh, (k + 2) as u16, 1);
    d.resize(o_str as usize, 0);
    d.extend(b"AAAAAAAA\0");
    d.resize(o_tab as usize + size, 0);
    d.resize(o_sh as usize, 0);
    d.extend(sh(0, 0, 0, 0, 0, 0, 0, 0));
    d.extend(sh(0, 3, 0, 0, o_str, 9, 0, 0));
    for _ in 0..k {
        d.extend(sh(0, 11, 0, 0, o_tab, size as u64, 1, 1));
    }
    d
}

/// Review repro mkpe.py: `ndesc` import descriptors that all share one table
/// of `nthunk` thunks.
fn pe_import_bomb(ndesc: usize, nthunk: usize, image_base: u64) -> Vec<u8> {
    let mut h = vec![0u8; 0x200];
    h[0..2].copy_from_slice(b"MZ");
    put(&mut h, 0x3c, 0x40u32.to_le_bytes());
    h[0x40..0x44].copy_from_slice(b"PE\0\0");
    let coff = 0x44;
    put(&mut h, coff, 0x8664u16.to_le_bytes());
    put(&mut h, coff + 2, 1u16.to_le_bytes());
    put(&mut h, coff + 16, 240u16.to_le_bytes());
    put(&mut h, coff + 18, 0x22u16.to_le_bytes());
    let opt = coff + 20;
    put(&mut h, opt, 0x20bu16.to_le_bytes());
    put(&mut h, opt + 16, 0x1000u32.to_le_bytes());
    put(&mut h, opt + 24, image_base.to_le_bytes());
    put(&mut h, opt + 60, 0x200u32.to_le_bytes());
    put(&mut h, opt + 68, 3u16.to_le_bytes());
    put(&mut h, opt + 108, 16u32.to_le_bytes());
    let desc_rva = 0x1000usize;
    put(&mut h, opt + 112 + 8, (desc_rva as u32).to_le_bytes());
    put(&mut h, opt + 112 + 12, ((ndesc * 20) as u32).to_le_bytes());
    let thunk_rva = (desc_rva + (ndesc + 1) * 20 + 7) & !7;
    let name_rva = thunk_rva + (nthunk + 1) * 8;
    let lib_rva = name_rva + 16;
    let body_size = lib_rva + 16 - 0x1000;
    let sec = opt + 240;
    h[sec..sec + 5].copy_from_slice(b".text");
    for (i, v) in [body_size, 0x1000, body_size, 0x200]
        .into_iter()
        .enumerate()
    {
        put(&mut h, sec + 8 + i * 4, (v as u32).to_le_bytes());
    }
    put(&mut h, sec + 36, 0x6000_0020u32.to_le_bytes());
    let mut body = vec![0u8; body_size];
    for i in 0..ndesc {
        for (j, v) in [thunk_rva, 0, 0, lib_rva, thunk_rva]
            .into_iter()
            .enumerate()
        {
            put(&mut body, i * 20 + j * 4, (v as u32).to_le_bytes());
        }
    }
    for i in 0..nthunk {
        put(
            &mut body,
            thunk_rva - 0x1000 + i * 8,
            (name_rva as u64).to_le_bytes(),
        );
    }
    body[name_rva - 0x1000 + 2..name_rva - 0x1000 + 8].copy_from_slice(b"Sleep\0");
    body[lib_rva - 0x1000..lib_rva - 0x1000 + 13].copy_from_slice(b"KERNEL32.dll\0");
    h.extend(body);
    h
}

// ------------------------------------------------------------------ parsers

#[test]
fn pe_import_table_bomb_is_bounded() {
    // Used to expand to 268 million imports.
    let start = Instant::now();
    let b = binary::parse(&pe_import_bomb(4096, 65_536, 0x1_4000_0000)).unwrap();
    assert!(
        b.imports.len() <= MAX_IMPORTS,
        "{} imports",
        b.imports.len()
    );
    assert_eq!(b.imports.len(), 65_536, "the shared table is read once");
    assert!(start.elapsed() < Duration::from_secs(20));
}

#[test]
fn pe_distinct_import_tables_stop_at_the_cap() {
    // Every descriptor gets its own (overlapping) table: the import cap holds.
    let mut f = pe_import_bomb(8, 65_536, 0x1_4000_0000);
    let base = 0x200;
    for i in 0..8usize {
        let t = u32::from_le_bytes(f[base + i * 20..base + i * 20 + 4].try_into().unwrap())
            + i as u32 * 8;
        put(&mut f, base + i * 20, t.to_le_bytes());
    }
    let b = binary::parse(&f).unwrap();
    assert!(b.imports.len() <= MAX_IMPORTS);
}

#[test]
fn pe_image_base_near_the_top_does_not_overflow() {
    // Debug test builds have overflow checks on: this used to panic.
    let data = pe_import_bomb(1, 4, u64::MAX - 0x10);
    let b = binary::parse(&data).unwrap();
    assert!(b.entry.is_none());
    assert!(b.warnings.iter().any(|w| w.contains("overflows")));
    let _ = rekit::strings::find(&data, 0, Default::default());
    for a in [0u64, u64::MAX, u64::MAX - 0x10] {
        let _ = b.addr_to_offset(a);
        let _ = b.is_code(a);
    }
    let _ = b.offset_to_addr(0x200);
}

#[test]
fn elf_dynsym_bomb_is_rejected() {
    // 4,000 .dynsym headers over one table with entsize 1: used to ask for 4 GB.
    let start = Instant::now();
    let b = binary::parse(&elf_dynsym_bomb(4000, 1_000_000)).unwrap();
    assert!(b.imports.is_empty() && b.symbols.is_empty());
    assert_eq!(
        b.warnings
            .iter()
            .filter(|w| w.contains("entry size"))
            .count(),
        1,
        "one warning, not one per table: {:?}",
        b.warnings.len()
    );
    assert!(start.elapsed() < Duration::from_secs(10));
}

#[test]
fn repeated_symtab_headers_are_read_once() {
    let b = binary::parse(&elf_with_symbols(2_000, 3_000)).unwrap();
    assert_eq!(b.symbols.len(), 2_000);
}

#[test]
fn many_symbols_load_in_linear_time() {
    // 100k symbols took 13.6 s in a release build; quadratic in the count.
    let data = elf_with_symbols(100_000, 1);
    let start = Instant::now();
    let b = binary::parse(&data).unwrap();
    assert_eq!(b.symbols.len(), 100_000);
    let ix = b.symbol_index();
    assert_eq!(
        ix.named("f0099999").map(|i| b.symbols[i].addr),
        Some(0x401000 + 99_999 * 16)
    );
    assert_eq!(
        ix.at(0x401000 + 16, true)
            .map(|i| b.symbols[i].name.as_str()),
        Some("f0000001")
    );
    // Debug build, so generous; the quadratic version takes minutes here.
    assert!(
        start.elapsed() < Duration::from_secs(15),
        "{:?}",
        start.elapsed()
    );
}

// ------------------------------------------------------------------ CLI "--"

fn temp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rekit-review-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn rekit(dir: &std::path::Path, args: &[&str]) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_rekit"))
        .args(args)
        .current_dir(dir)
        .env("REKIT_CACHE", dir.join("cache"))
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into(),
        String::from_utf8_lossy(&out.stderr).into(),
    )
}

#[test]
fn comment_text_starting_with_dashes_is_kept() {
    let dir = temp("dashes");
    std::fs::write(dir.join("g.exe"), common::build_pe()).unwrap();
    let at = format!("{:#x}", common::IMAGE_BASE + 0x1000);
    assert!(rekit(&dir, &["comment", "g.exe", &at, "keep me"]).0);
    // "--json" used to be read as the flag, leaving empty text: the comment was deleted.
    let (ok, _, err) = rekit(&dir, &["comment", "g.exe", &at, "--", "--json"]);
    assert!(ok, "{err}");
    let (ok, _, err) = rekit(
        &dir,
        &["comment", "g.exe", "--", &at, "--- TODO check this"],
    );
    assert!(ok, "{err}");
    let notes = std::fs::read_to_string(dir.join("g.exe.rekit.json")).unwrap();
    assert!(notes.contains("--- TODO check this"), "{notes}");
    let (ok, _, err) = rekit(&dir, &["rename", "g.exe", "--", &at, "--weird"]);
    assert!(
        !ok || std::fs::read_to_string(dir.join("g.exe.rekit.json"))
            .unwrap()
            .contains("--weird"),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------------------------------ export renames

#[test]
fn export_keeps_two_functions_with_the_same_name_apart() {
    use rekit::decompile::Decompiled;
    use rekit::export::{replace_name, write_native_project, Extras};
    let d = |addr, name: &str, code: &str| Decompiled {
        addr,
        name: Some(name.into()),
        code: Some(code.into()),
        error: None,
    };
    let funcs = [
        d(0x10, "foo", "int foo(void)\n{\n  return 1;\n}\n"),
        d(0x20, "foo", "int foo(void)\n{\n  return foo() + 2;\n}\n"),
        d(
            0x30,
            "caller",
            "int caller(void)\n{\n  /* calls foo */\n  puts(\"foo\");\n  return foo() + foobar;\n}\n",
        ),
        d(0x40, "Game::Update", "void Game::Update(void)\n{\n  Game::UpdateAll();\n}\n"),
    ];
    let dir = temp("dupnames");
    let out = dir.join("proj");
    let layout = write_native_project(
        &out,
        "proj",
        &funcs,
        &Default::default(),
        &Extras::default(),
    )
    .unwrap();
    let names: Vec<&str> = layout.functions.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["foo", "foo_20", "caller", "Game__Update"]);
    let src = |addr: u64| {
        let f = layout.functions.iter().find(|f| f.addr == addr).unwrap();
        std::fs::read_to_string(out.join("src").join(&f.file)).unwrap()
    };
    assert!(src(0x10).contains("int foo(void)"), "{}", src(0x10));
    assert!(src(0x20).contains("int foo_20(void)"));
    let caller = src(0x30);
    assert!(caller.contains("return foo() + foobar;"), "{caller}");
    assert!(
        caller.contains("/* calls foo */") && caller.contains("\"foo\""),
        "{caller}"
    );
    assert!(src(0x40).contains("void Game__Update(void)"));
    assert!(src(0x40).contains("Game::UpdateAll()"), "{}", src(0x40));

    assert_eq!(
        replace_name("foo(foobar, foo_1, xfoo, foo);", "foo", "g"),
        "g(foobar, foo_1, xfoo, g);"
    );
    assert_eq!(
        replace_name("s = \"foo\"; // foo\nfoo();", "foo", "g"),
        "s = \"foo\"; // foo\ng();"
    );
    assert_eq!(
        replace_name("A::B::C(); A::B();", "A::B", "A__B"),
        "A::B::C(); A__B();"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------------------------------ analysis cache

#[test]
fn analysis_cache_round_trips_and_rejects_damage() {
    let data = common::build_pe();
    let bin = binary::parse(&data).unwrap();
    let an =
        rekit::analysis::analyze(&bin, &data, &common::MiniDecoder, Default::default()).unwrap();
    let bytes = an.to_cache_bytes();
    let back = rekit::analysis::Analysis::from_cache_bytes(&bytes).expect("round trip");
    assert_eq!(
        format!("{:?}", an.functions),
        format!("{:?}", back.functions)
    );
    assert_eq!(format!("{:?}", an.xrefs), format!("{:?}", back.xrefs));
    assert_eq!(an.covered_insns(), back.covered_insns());
    assert_eq!(an.total_insns, back.total_insns);
    for cut in 0..bytes.len() {
        assert!(rekit::analysis::Analysis::from_cache_bytes(&bytes[..cut]).is_none());
    }
    let mut bad = bytes.clone();
    bad[3] ^= 0xff;
    assert!(rekit::analysis::Analysis::from_cache_bytes(&bad).is_none());
}

// ------------------------------------------------------------------ child processes

#[cfg(unix)]
fn alive(pid: u32) -> bool {
    // A zombie still has a /proc entry; count it as gone.
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(s) => !s
            .rsplit_once(')')
            .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')),
        Err(_) => false,
    }
}

#[cfg(unix)]
fn wait_gone(pid: u32) -> bool {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        if !alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

#[cfg(target_os = "linux")]
#[test]
fn kill_tree_stops_grandchildren() {
    let dir = temp("killtree");
    let pidf = dir.join("pid");
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(format!("sleep 60 & echo $! > '{}'; wait", pidf.display()))
        .spawn()
        .unwrap();
    let start = Instant::now();
    while !pidf.exists() && start.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(50));
    let grandchild: u32 = std::fs::read_to_string(&pidf)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(alive(grandchild));
    rekit::proc::kill_tree(&mut child);
    assert!(wait_gone(grandchild), "sleep {grandchild} survived");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Fake Ghidra: the import is instant; decompiling starts a long-running
/// "JVM" and waits on it, the way analyzeHeadless runs java.
#[cfg(unix)]
const SLOW_HEADLESS: &str = r#"#!/bin/sh
proj="$1"; name="$2"
case " $* " in
  *" -import "*) mkdir -p "$proj"; touch "$proj/$name.gpr"; exit 0 ;;
esac
sleep 120 &
echo $! > "$FAKE_PID"
wait
"#;

#[cfg(unix)]
fn slow_ghidra(dir: &std::path::Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let g = dir.join("ghidra");
    std::fs::create_dir_all(g.join("support")).unwrap();
    let p = g.join("support/analyzeHeadless");
    std::fs::write(&p, SLOW_HEADLESS).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    g
}

#[cfg(unix)]
fn read_pid(p: &std::path::Path) -> u32 {
    let start = Instant::now();
    loop {
        if let Some(n) = std::fs::read_to_string(p)
            .ok()
            .and_then(|s| s.trim().parse().ok())
        {
            return n;
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "fake Ghidra never started"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn decompile_timeout_stops_ghidras_java_too() {
    let dir = temp("timeout");
    let ghidra = slow_ghidra(&dir);
    std::fs::write(dir.join("g.exe"), common::build_pe()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_rekit"))
        .args(["decompile", "g.exe", "--ghidra"])
        .arg(&ghidra)
        .args(["--timeout", "1"])
        .current_dir(&dir)
        .env("REKIT_CACHE", dir.join("cache"))
        .env("FAKE_PID", dir.join("java.pid"))
        .env_remove("GHIDRA_INSTALL_DIR")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains("timed out"), "{err}");
    let java = read_pid(&dir.join("java.pid"));
    assert!(
        wait_gone(java),
        "Ghidra's child {java} kept running after the timeout"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
#[test]
fn mcp_answers_while_a_call_runs_and_cancel_stops_it() {
    use rekit::json::{self, Json};
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;

    let dir = temp("mcpcancel");
    let ghidra = slow_ghidra(&dir);
    std::fs::write(dir.join("g.exe"), common::build_pe()).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_rekit"))
        .args(["mcp", "--root"])
        .arg(&dir)
        .arg("--ghidra")
        .arg(&ghidra)
        .env("REKIT_CACHE", dir.join("cache"))
        .env("FAKE_PID", dir.join("java.pid"))
        .env_remove("GHIDRA_INSTALL_DIR")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut send = |s: &str| {
        writeln!(stdin, "{s}").unwrap();
        stdin.flush().unwrap();
    };
    let mut read = || {
        let mut l = String::new();
        stdout.read_line(&mut l).unwrap();
        json::parse(&l).unwrap()
    };
    send(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
    );
    read();
    send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    let file = dir.join("g.exe");
    send(&format!(
        r#"{{"jsonrpc":"2.0","id":"slow","method":"tools/call","params":{{"name":"rekit_decompile","arguments":{{"file":{}}}}}}}"#,
        Json::from(file.to_string_lossy().into_owned()).compact()
    ));
    let java = read_pid(&dir.join("java.pid"));

    // The long call no longer blocks the server.
    let t = Instant::now();
    send(r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#);
    assert_eq!(read().get("id").and_then(Json::as_u64), Some(2));
    send(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"rekit_comment","arguments":{"file":"g.exe","target":"0x140001000","text":"--json"}}}"#,
    );
    let r = read();
    assert_eq!(
        r.get("id").and_then(Json::as_u64),
        Some(3),
        "{}",
        r.compact()
    );
    assert!(t.elapsed() < Duration::from_secs(20));
    let notes = std::fs::read_to_string(dir.join("g.exe.rekit.json")).unwrap_or_default();
    assert!(
        notes.contains("--json"),
        "MCP comment text \"--json\" was lost: {notes}"
    );

    // Cancel: rekit, Ghidra and its "JVM" all stop, and no reply is sent.
    send(r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"slow"}}"#);
    assert!(
        wait_gone(java),
        "Ghidra's child {java} kept running after cancel"
    );
    send(r#"{"jsonrpc":"2.0","id":4,"method":"ping"}"#);
    assert_eq!(read().get("id").and_then(Json::as_u64), Some(4));


    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}

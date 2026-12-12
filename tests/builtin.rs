//! The built-in decompiler (engine/, Ghidra's C++ decompiler) end to end:
//! real machine code in a PE, decompiled through `rekit decompile --with builtin`.
//! Skipped when the engine isn't built (cargo build --release in engine/, or
//! REKIT_DECOMP + REKIT_SPECS).

mod common;
use std::process::Command;

/// build_pe() with real code at GameMain (0x140001000):
///   sub rsp,0x28 ; lea rcx,["GAME OVER"] ; call show ; mov ecx,7 ; call [ExitProcess]
/// and show (0x140001020): xor eax,eax ; ret
fn game_pe() -> Vec<u8> {
    let mut f = common::build_pe();
    let code: &[u8] = &[
        0x48, 0x83, 0xec, 0x28, // sub rsp,0x28
        0x48, 0x8d, 0x0d, 0xf5, 0x20, 0x00, 0x00, // lea rcx,[rip+0x20f5] -> 0x140003100
        0xe8, 0x10, 0x00, 0x00, 0x00, // call 0x140001020
        0xb9, 0x07, 0x00, 0x00, 0x00, // mov ecx,7
        0xff, 0x15, 0x85, 0x10, 0x00, 0x00, // call [rip+0x1085] -> IAT 0x1400020a0
        0xcc,
    ];
    f[0x400..0x400 + code.len()].copy_from_slice(code);
    f[0x420..0x423].copy_from_slice(&[0x31, 0xc0, 0xc3]); // xor eax,eax ; ret
    f[0x900..0x90a].copy_from_slice(b"GAME OVER\0"); // .edata RVA 0x3100, read-only
    f
}

fn engine_available() -> bool {
    if std::env::var_os("REKIT_DECOMP").is_some() {
        return true;
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let exe = root.join("engine/target/release").join(if cfg!(windows) {
        "rekit-decomp.exe"
    } else {
        "rekit-decomp"
    });
    exe.is_file()
}

#[test]
fn builtin_engine_decompiles_a_pe() {
    if !engine_available() {
        eprintln!("skipped: the built-in engine isn't built");
        return;
    }
    let dir = std::env::temp_dir().join(format!("rekit-builtin-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let exe = dir.join("game.exe");
    std::fs::write(&exe, game_pe()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_rekit"))
        .args(["decompile"])
        .arg(&exe)
        .args([
            "--at",
            "0x140001000",
            "--with",
            "builtin",
            "--no-project",
            "--json",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}\n{stderr}");
    let j = rekit::json::parse(&stdout).unwrap();
    let rekit::json::Json::Arr(items) = j else {
        panic!("{stdout}")
    };
    let code = items[0]
        .get("code")
        .and_then(|c| c.as_str())
        .unwrap_or_else(|| panic!("no code: {stdout}"));
    assert!(code.contains("GameMain"), "{code}");
    assert!(code.contains("\"GAME OVER\""), "string literal: {code}");
    assert!(code.contains("ExitProcess"), "import by name: {code}");
    assert!(code.contains("(7)"), "{code}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn builtin_refuses_other_architectures_clearly() {
    if !engine_available() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("rekit-builtin-arm-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut pe = game_pe();
    pe[0x84..0x86].copy_from_slice(&0xaa64u16.to_le_bytes()); // machine: ARM64
    let exe = dir.join("arm.exe");
    std::fs::write(&exe, pe).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_rekit"))
        .arg("decompile")
        .arg(&exe)
        .args(["--at", "0x140001000", "--with", "builtin", "--no-project"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("x86"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------- real programs
//
// tests/data/game.c (a tiny game: a Player struct, a score table, globals with
// starting values, file saving through Windows or C library calls) compiled
// with whatever compilers are installed, then exported with the built-in
// engine. Each check is skipped when its compiler isn't there.

fn compile(cc: &str, out: &std::path::Path) -> bool {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/game.c");
    Command::new(cc)
        .args(["-O1", "-fno-inline", "-o"])
        .arg(out)
        .arg(&src)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn export(exe: &std::path::Path, out: &std::path::Path) -> (String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_rekit"))
        .arg("export")
        .arg(exe)
        .arg("--out")
        .arg(out)
        .args(["--with", "builtin", "--no-project"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(o.status.success(), "{stdout}\n{stderr}");
    (stdout, stderr)
}

fn read(p: std::path::PathBuf) -> String {
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// The C of the exported function whose code contains `needle`.
fn function_with(dir: &std::path::Path, needle: &str) -> String {
    for e in std::fs::read_dir(dir.join("src")).unwrap() {
        let t = read(e.unwrap().path());
        if t.contains(needle) && !t.contains("globals.c:") {
            return t;
        }
    }
    panic!("no function contains {needle}");
}

#[test]
fn builtin_export_recovers_globals_structs_and_signatures_linux() {
    if !engine_available() || cfg!(windows) || !have("cc") {
        eprintln!("skipped: needs the engine and cc");
        return;
    }
    let dir = std::env::temp_dir().join(format!("rekit-game-elf-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let exe = dir.join("game");
    assert!(compile("cc", &exe));
    let out = dir.join("out");
    let (stdout, stderr) = export(&exe, &out);
    assert!(stderr.contains("recovered 1 structure"), "{stderr}");
    assert!(
        stdout.contains("of 13 functions compile") || stdout.contains("functions compile"),
        "{stdout}"
    );

    // Starting values from the data sections.
    let g = read(out.join("src/globals.c"));
    assert!(g.contains("speed = 7;"), "{g}");
    assert!(
        g.contains("level_scores[32] = {0x64, 0, 0, 0, 0xfa,"),
        "{g}"
    );
    assert!(g.contains("\"SPACE ROCKS\""), "{g}");
    assert!(g.contains("palette = 0x10fffe030201;"), "{g}");

    // The Player structure, its fields at their offsets, used by every function that takes one.
    let t = read(out.join("include/types.h"));
    assert!(t.contains("int field_0x0; /* 0x0 */"), "{t}");
    assert!(t.contains("short field_0x8; /* 0x8 */"), "{t}");
    assert!(t.contains("int field_0x1c; /* 0x1c */"), "{t}");
    let add = function_with(&out, "level_scores");
    assert!(add.contains("(struct_1 *param_1,"), "{add}");
    assert!(
        add.contains("param_1->field_0x1c = param_1->field_0x1c +"),
        "{add}"
    );
    let mv = function_with(&out, "200 <");
    assert!(
        mv.contains("param_1->field_0x8 = param_1->field_0x8 + -1;"),
        "{mv}"
    );

    // C library calls with their real argument types.
    let save = function_with(&out, "save.dat");
    assert!(save.contains("FILE *"), "{save}");
    assert!(
        save.contains("stream = fopen(\"save.dat\",\"w\");"),
        "{save}"
    );
    // A short string the code points at ("ACE") is a literal, not an address.
    let main = function_with(&out, "original_main(int");
    assert!(main.contains("\"ACE\""), "{main}");

    // Everything compiles and the test harness links.
    let report = read(out.join("BUILD_REPORT.md"));
    assert!(
        report.contains("**13 of 13 functions compile (100%)**"),
        "{report}"
    );
    if have("make") {
        let o = Command::new("make")
            .arg("test")
            .current_dir(&out)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn builtin_export_types_windows_api_calls() {
    for (cc, bits) in [("x86_64-w64-mingw32-gcc", 64), ("i686-w64-mingw32-gcc", 32)] {
        if !engine_available() || !have(cc) {
            eprintln!("skipped: needs the engine and {cc}");
            continue;
        }
        let dir = std::env::temp_dir().join(format!("rekit-game-pe{bits}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("game.exe");
        assert!(compile(cc, &exe));
        let out = dir.join("out");
        export(&exe, &out);
        let save = function_with(&out, "save.dat");
        assert!(save.contains("HANDLE hFile;"), "{bits}-bit: {save}");
        assert!(
            save.contains("hFile = CreateFileA(\"save.dat\",0x40000000,0,(LPSECURITY_ATTRIBUTES)0x0,2,0x80,(HANDLE)0x0);"),
            "{bits}-bit: {save}"
        );
        assert!(
            save.contains("MessageBoxA((HWND)0x0,\"Cannot save\","),
            "{bits}-bit: {save}"
        );
        assert!(save.contains("CloseHandle(hFile);"), "{bits}-bit: {save}");
        assert!(save.contains("(struct_1 *param_1)"), "{bits}-bit: {save}");
        let fh = read(out.join("include/functions.h"));
        assert!(
            fh.contains("HANDLE __stdcall CreateFileA(LPCSTR lpFileName,"),
            "{fh}"
        );
        let g = read(out.join("src/globals.c"));
        assert!(g.contains("= (char *)\"SPACE ROCKS\";"), "{bits}-bit: {g}");
        assert!(g.contains("= 7;"), "{bits}-bit: {g}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

fn have(cmd: &str) -> bool {
    Command::new(cmd)
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

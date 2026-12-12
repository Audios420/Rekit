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

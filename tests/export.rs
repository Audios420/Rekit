//! `rekit export` end to end: a fake Ghidra answers with realistic decompiler
//! output, and the exported project is compiled and run with the real C compiler.
#![cfg(unix)]

mod common;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Fake analyzeHeadless: `-import` makes the project; a decompile request is
/// answered with the JSON in $FAKE_RESP.
const FAKE_HEADLESS: &str = r#"#!/bin/sh
proj="$1"; name="$2"; shift 2
mode=""; resp=""
while [ $# -gt 0 ]; do
  case "$1" in
    -import) mode=import ;;
    -postScript) resp="$4"; shift 3 ;;
  esac
  shift
done
if [ "$mode" = import ]; then mkdir -p "$proj"; touch "$proj/$name.gpr"; exit 0; fi
cp "$FAKE_RESP" "$resp"
"#;

const FAKE_ILSPY: &str = r#"#!/bin/sh
# ilspycmd -p -o DIR FILE
out=""
while [ $# -gt 0 ]; do [ "$1" = "-o" ] && out="$2"; shift; done
mkdir -p "$out"
printf '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType></PropertyGroup></Project>\n' > "$out/MyGame.csproj"
printf 'public class Game { public int Score; }\n' > "$out/Game.cs"
"#;

/// What Ghidra really produces for a small game: its own types, CONCAT/SUB/ZEXT,
/// DAT_/PTR_/s_ placeholders, in_ registers, a C++ method, thunks and CRT start-up.
fn functions() -> Vec<(u64, &'static str, Option<&'static str>)> {
    vec![
        (
            0x140001000,
            "main",
            Some(
                "/* WARNING: Unknown calling convention -- yet parameter storage is locked */\n\nundefined8 main(int param_1,char **param_2)\n\n{\n  int iVar1;\n  undefined4 uVar2;\n  \n  FUN_140001100();\n  uVar2 = 0;\n  while( true ) {\n    iVar1 = FUN_140001140(uVar2);\n    if (iVar1 == 0) break;\n    DAT_140004018 = DAT_140004018 + 10;\n  }\n  printf(\"HIGH SCORE: %d\\n\",(ulong)(uint)DAT_140004018);\n  puts(s_GAME_OVER_140003010);\n  return 0;\n}\n",
            ),
        ),
        (
            0x140001100,
            "FUN_140001100",
            Some("void FUN_140001100(void)\n\n{\n  DAT_140004018 = 0;\n  _DAT_140004020 = CONCAT44(3,5);\n  return;\n}\n"),
        ),
        (
            0x140001140,
            "FUN_140001140",
            Some("bool FUN_140001140(int param_1)\n\n{\n  return param_1 < (int)(uint)DAT_140004018 + -100;\n}\n"),
        ),
        (
            0x140001180,
            "FUN_140001180",
            Some("undefined8 FUN_140001180(undefined8 param_1,ulong param_2)\n\n{\n  byte bVar1;\n  undefined4 in_EAX;\n  ulong uVar2;\n  \n  bVar1 = SUB81(param_2,0);\n  uVar2 = ZEXT48(in_EAX) + (ulong)bVar1;\n  if (CARRY8(uVar2,param_2)) {\n    uVar2 = 0;\n  }\n  *(undefined4 *)(DAT_140004030 + 8) = SUB84(uVar2,0);\n  (*(code *)PTR_FUN_140004038)(uVar2);\n  return CONCAT71((int7)(uVar2 >> 8),(char)uVar2);\n}\n"),
        ),
        (
            0x140001200,
            "Player::update",
            Some("void __thiscall Player::update(Player *this,float param_1)\n\n{\n  this->x = this->x + param_1 * this->speed;\n  return;\n}\n"),
        ),
        (
            0x140001240,
            "FUN_140001240",
            Some("int FUN_140001240(int param_1,int param_2)\n\n{\n  return param_1 * 3 + param_2;\n}\n"),
        ),
        (
            0x140001280,
            "ExitProcess",
            Some("void ExitProcess(UINT uExitCode)\n\n{\n  (*(code *)PTR_ExitProcess_140002000)();\n  return;\n}\n"),
        ),
        (0x1400012c0, "__security_init_cookie", Some("void __security_init_cookie(void)\n\n{\n  return;\n}\n")),
        (0x140001300, "FUN_140001300", None),
    ]
}

fn esc(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            c => o.push(c),
        }
    }
    o
}

struct Env {
    dir: PathBuf,
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Env {
    fn new(tag: &str) -> Env {
        let dir = std::env::temp_dir().join(format!("rekit-exp-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("ghidra/support")).unwrap();
        let exe = |p: &Path, body: &str| {
            std::fs::write(p, body).unwrap();
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        exe(&dir.join("ghidra/support/analyzeHeadless"), FAKE_HEADLESS);
        exe(&dir.join("ilspycmd"), FAKE_ILSPY);
        let items: Vec<String> = functions()
            .iter()
            .map(|(a, n, c)| match c {
                Some(c) => format!(
                    r#"{{"addr":"{a:#x}","name":"{}","c":"{}","error":null}}"#,
                    esc(n),
                    esc(c)
                ),
                None => format!(
                    r#"{{"addr":"{a:#x}","name":"{}","c":null,"error":"decompiler timed out"}}"#,
                    esc(n)
                ),
            })
            .collect();
        std::fs::write(
            dir.join("resp.json"),
            format!(r#"{{"delta":"0x0","functions":[{}]}}"#, items.join(",")),
        )
        .unwrap();
        std::fs::write(dir.join("mygame.exe"), common::build_pe()).unwrap();
        Env { dir }
    }
    fn rekit(&self, args: &[&str], cc: Option<&str>) -> (bool, String, String) {
        let mut c = Command::new(env!("CARGO_BIN_EXE_rekit"));
        c.args(args)
            .current_dir(&self.dir)
            .env("REKIT_CACHE", self.dir.join("cache"))
            .env("FAKE_RESP", self.dir.join("resp.json"))
            .env_remove("GHIDRA_INSTALL_DIR");
        match cc {
            Some(cc) => c.env("CC", cc),
            None => c.env_remove("CC"),
        };
        let out = c.output().unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into(),
            String::from_utf8_lossy(&out.stderr).into(),
        )
    }
    fn read(&self, p: &str) -> String {
        std::fs::read_to_string(self.dir.join(p)).unwrap_or_else(|e| panic!("{p}: {e}"))
    }
}

fn have(cmd: &str) -> bool {
    Command::new(cmd)
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn export_native(cc: &str) {
    let env = Env::new(cc);
    let g = env.dir.join("ghidra").to_string_lossy().to_string();
    let (ok, out, err) = env.rekit(
        &["export", "mygame.exe", "--out", "out", "--ghidra", &g],
        Some(cc),
    );
    assert!(ok, "export failed:\n{out}\n{err}");
    assert!(out.contains("6 functions"), "{out}");
    assert!(
        out.contains("5 of 6 functions compile"),
        "{out}\n{}",
        env.read("out/BUILD_REPORT.md")
    );

    // Layout
    let fh = env.read("out/include/functions.h");
    assert!(
        fh.contains("undefined8 original_main(int param_1,char **param_2);"),
        "{fh}"
    );
    assert!(
        fh.contains("void __thiscall Player__update(Player *this,float param_1);"),
        "{fh}"
    );
    assert!(
        fh.contains("void __stdcall ExitProcess(UINT uExitCode);"),
        "imports are declared, from rekit's prototype list: {fh}"
    );
    assert!(
        !fh.contains("__security_init_cookie"),
        "start-up code is left out: {fh}"
    );
    let gh = env.read("out/include/globals.h");
    for g in [
        "DAT_140004018",
        "_DAT_140004020",
        "DAT_140004030",
        "PTR_FUN_140004038",
        "in_EAX",
    ] {
        assert!(
            gh.contains(&format!("extern undefined8 {g};")),
            "{g} missing:\n{gh}"
        );
    }
    assert!(gh.contains("extern char s_GAME_OVER_140003010[];"), "{gh}");
    assert!(
        !gh.contains("PTR_ExitProcess"),
        "the import thunk's pointer isn't needed: {gh}"
    );
    assert!(env.dir.join("out/src/140001200_Player__update.c").is_file());
    assert!(!env.dir.join("out/src/140001280_ExitProcess.c").exists());

    let report = env.read("out/BUILD_REPORT.md");
    assert!(
        report.contains("**5 of 6 functions compile (83%)**"),
        "{report}"
    );
    assert!(
        report.contains("`Player__update`") && report.contains("Player"),
        "{report}"
    );
    assert!(
        report.contains("FUN_140001300") && report.contains("decompiler timed out"),
        "{report}"
    );
    assert!(report.contains("start-up"), "{report}");

    // The project really builds and runs: the recovered game prints its score.
    let make = |target: &str| {
        Command::new("make")
            .arg(target)
            .env("CC", cc)
            .current_dir(env.dir.join("out"))
            .output()
            .unwrap()
    };
    if have("make") {
        let run = make("run");
        let so = String::from_utf8_lossy(&run.stdout);
        assert!(
            run.status.success(),
            "make run:\n{so}\n{}",
            String::from_utf8_lossy(&run.stderr)
        );
        assert!(so.contains("HIGH SCORE: 0"), "{so}");
        let test = make("test");
        assert!(
            test.status.success(),
            "make test: {}",
            String::from_utf8_lossy(&test.stderr)
        );
        assert!(String::from_utf8_lossy(&test.stdout).contains("all checks passed"));
        // `make` (everything) fails on exactly the function the report lists.
        let all = make("all");
        assert!(!all.status.success());
        assert!(String::from_utf8_lossy(&all.stderr).contains("Player__update"));
    }
}

#[test]
fn native_export_builds_with_gcc() {
    if have("gcc") {
        export_native("gcc");
    }
}

#[test]
fn native_export_builds_with_clang() {
    // clang 16+ makes int/pointer mixing an error by default: the probed flags must cover it.
    if have("clang") {
        export_native("clang");
    }
}

#[test]
fn export_without_compiler_still_writes_project() {
    let env = Env::new("nobuild");
    let g = env.dir.join("ghidra").to_string_lossy().to_string();
    let (ok, out, err) = env.rekit(
        &[
            "export",
            "mygame.exe",
            "--out",
            "out",
            "--ghidra",
            &g,
            "--no-build",
        ],
        None,
    );
    assert!(ok, "{err}");
    assert!(out.contains("not compile-checked"), "{out}");
    assert!(env.read("out/BUILD_REPORT.md").contains("No C compiler"));
    assert!(env.dir.join("out/Makefile").is_file() && env.dir.join("out/CMakeLists.txt").is_file());
    assert!(env
        .read("out/app/main.c")
        .contains("return (int)(intptr_t)original_main(argc, argv);"));
}

#[test]
fn export_refuses_a_non_empty_folder() {
    let env = Env::new("nonempty");
    std::fs::create_dir_all(env.dir.join("out")).unwrap();
    std::fs::write(env.dir.join("out/keep.txt"), "mine").unwrap();
    let g = env.dir.join("ghidra").to_string_lossy().to_string();
    let (ok, _, err) = env.rekit(
        &["export", "mygame.exe", "--out", "out", "--ghidra", &g],
        None,
    );
    assert!(!ok && err.contains("not empty"), "{err}");
    assert!(env.read("out/keep.txt") == "mine");
}

#[test]
fn dotnet_export_writes_csproj() {
    let env = Env::new("dotnet");
    let ilspy = env.dir.join("ilspycmd").to_string_lossy().to_string();
    let (ok, out, err) = env.rekit(
        &[
            "export",
            "mygame.exe",
            "--out",
            "out",
            "--with",
            "ilspy",
            "--ilspy",
            &ilspy,
            "--no-build",
        ],
        None,
    );
    assert!(ok, "{out}\n{err}");
    assert!(out.contains("wrote a C# project"), "{out}");
    assert!(env.dir.join("out/src/MyGame.csproj").is_file());
    let r = env.read("out/BUILD_REPORT.md");
    assert!(
        r.contains("dotnet build") && r.contains("MyGame.csproj"),
        "{r}"
    );
}

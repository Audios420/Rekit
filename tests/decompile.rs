//! `rekit decompile` end to end, against fake Ghidra and ILSpy that follow the
//! real tools' command-line contracts. (Unix only: the fakes are shell scripts.)
#![cfg(unix)]

mod common;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Fake analyzeHeadless: logs its arguments; `-import` creates the project file;
/// `-postScript RekitDecompile.java <req> <resp>` answers every `func` line.
const FAKE_HEADLESS: &str = r#"#!/bin/sh
echo "$@" >> "$FAKE_LOG"
proj="$1"; name="$2"; shift 2
mode=""; req=""; resp=""
while [ $# -gt 0 ]; do
  case "$1" in
    -import) mode=import ;;
    -postScript) script="$2"; req="$3"; resp="$4"; shift 3 ;;
  esac
  shift
done
if [ "$mode" = import ]; then mkdir -p "$proj"; touch "$proj/$name.gpr"; exit 0; fi
[ -f "$proj/scripts/$script" ] || { echo "script missing" >&2; exit 1; }
if grep -q '^all' "$req"; then
  printf '{"delta":"0x0","functions":[{"addr":"0x10","name":"alpha","c":"void alpha(void) {}\\n","error":null},{"addr":"0x20","name":"beta","c":null,"error":"timeout"}]}' > "$resp"
  exit 0
fi
tab=$(printf '\t')
{
  printf '{"delta":"0x0","functions":['
  sep=""
  grep '^func' "$req" | while IFS="$tab" read kind addr nm; do
    [ "$nm" = "-" ] && nm="FUN_$addr"
    printf '%s{"addr":"%s","name":"%s","c":"int %s(void)\\n{\\n  return 0;\\n}\\n","error":null}' "$sep" "$addr" "$nm" "$nm"
    sep=","
  done
  printf ']}'
} > "$resp"
"#;

const FAKE_ILSPY: &str =
    "#!/bin/sh\necho \"// ilspy args: $*\"\necho 'public class Game { void Update() {} }'\n";

struct Env {
    dir: PathBuf,
}

impl Env {
    fn new(tag: &str) -> Env {
        let dir = std::env::temp_dir().join(format!("rekit-dec-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("ghidra/support")).unwrap();
        let exe = |p: &Path, body: &str| {
            std::fs::write(p, body).unwrap();
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        exe(&dir.join("ghidra/support/analyzeHeadless"), FAKE_HEADLESS);
        exe(&dir.join("ilspycmd"), FAKE_ILSPY);
        Env { dir }
    }
    fn rekit(&self, args: &[&str]) -> (bool, String, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_rekit"))
            .args(args)
            .env("REKIT_CACHE", self.dir.join("cache"))
            .env("FAKE_LOG", self.dir.join("headless.log"))
            .env_remove("GHIDRA_INSTALL_DIR")
            .output()
            .unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into(),
            String::from_utf8_lossy(&out.stderr).into(),
        )
    }
    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("headless.log")).unwrap_or_default()
    }
    fn ghidra(&self) -> String {
        self.dir.join("ghidra").to_string_lossy().into()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Copy of this test executable: a real ELF with an entry point.
fn sample_elf(env: &Env) -> String {
    let p = env.dir.join("game");
    std::fs::copy(std::env::current_exe().unwrap(), &p).unwrap();
    p.to_string_lossy().into()
}

#[test]
fn imports_once_then_decompiles_from_cache() {
    let env = Env::new("cache");
    let game = sample_elf(&env);
    let g = env.ghidra();
    let (ok, out, err) = env.rekit(&["decompile", &game, "--ghidra", &g]);
    assert!(ok, "stdout: {out}\nstderr: {err}");
    assert!(err.contains("first time only"), "{err}");
    assert!(out.contains("return 0;"), "{out}");
    assert_eq!(env.log().matches("-import").count(), 1);
    assert!(
        env.log().contains("-process game -noanalysis -readOnly"),
        "{}",
        env.log()
    );

    let (ok, _, err) = env.rekit(&["decompile", &game, "--ghidra", &g]);
    assert!(ok);
    assert!(!err.contains("first time only"));
    assert_eq!(
        env.log().matches("-import").count(),
        1,
        "second run must reuse the cached project"
    );

    let (ok, _, _) = env.rekit(&["decompile", &game, "--ghidra", &g, "--fresh"]);
    assert!(ok);
    assert_eq!(
        env.log().matches("-import").count(),
        2,
        "--fresh re-imports"
    );
}

#[test]
fn user_renames_reach_ghidra() {
    let env = Env::new("names");
    let game = sample_elf(&env);
    let bin = rekit::binary::parse(&std::fs::read(&game).unwrap()).unwrap();
    let entry = format!("{:#x}", bin.entry.unwrap());
    let (ok, _, err) = env.rekit(&["rename", &game, &entry, "game_start"]);
    assert!(ok, "{err}");
    let (ok, out, err) = env.rekit(&["decompile", &game, "--ghidra", &env.ghidra(), "--json"]);
    assert!(ok, "{err}");
    let j = rekit::json::parse(&out).unwrap();
    let Some(rekit::json::Json::Arr(items)) = Some(j) else {
        panic!()
    };
    assert_eq!(
        items[0].get("name").and_then(|n| n.as_str()),
        Some("game_start")
    );
    assert!(items[0]
        .get("code")
        .and_then(|c| c.as_str())
        .unwrap()
        .contains("int game_start(void)"));
}

#[test]
fn all_functions_to_a_folder() {
    let env = Env::new("all");
    let game = sample_elf(&env);
    let out_dir = env.dir.join("src");
    let (ok, out, err) = env.rekit(&[
        "decompile",
        &game,
        "--ghidra",
        &env.ghidra(),
        "--all",
        "--out",
        out_dir.to_str().unwrap(),
    ]);
    assert!(ok, "{err}");
    assert!(out.contains("wrote 1 of 2 functions"), "{out}");
    assert!(std::fs::read_to_string(out_dir.join("00000010_alpha.c"))
        .unwrap()
        .contains("void alpha(void)"));
    let index = std::fs::read_to_string(out_dir.join("index.json")).unwrap();
    assert!(index.contains("\"error\": \"timeout\""), "{index}");
}

#[test]
fn missing_ghidra_explains_how_to_install() {
    let env = Env::new("missing");
    let game = sample_elf(&env);
    let nowhere = env.dir.join("nope");
    let (ok, _, err) = env.rekit(&["decompile", &game, "--ghidra", nowhere.to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("no analyzeHeadless under"), "{err}");
}

#[test]
fn dotnet_goes_to_ilspy_automatically() {
    let env = Env::new("ilspy");
    let mut pe = common::build_pe();
    let dirs = 0x84 + 20 + 112;
    common::put32(&mut pe, dirs + 14 * 8, 0x2000); // CLR header present -> .NET
    common::put32(&mut pe, dirs + 14 * 8 + 4, 0x48);
    let file = env.dir.join("Game.dll");
    std::fs::write(&file, pe).unwrap();
    let f = file.to_str().unwrap();
    let ilspy = env.dir.join("ilspycmd");
    let il = ilspy.to_str().unwrap();

    let (ok, out, err) = env.rekit(&["decompile", f, "--ilspy", il]);
    assert!(ok, "{err}");
    assert!(out.contains("public class Game"), "{out}");
    assert!(out.contains(&format!("ilspy args: {f}")), "{out}");

    let (ok, out, _) = env.rekit(&["decompile", f, "--ilspy", il, "--at", "MyGame.Player"]);
    assert!(ok);
    assert!(
        out.contains(&format!("ilspy args: -t MyGame.Player {f}")),
        "{out}"
    );

    let proj = env.dir.join("csharp");
    let (ok, out, _) = env.rekit(&[
        "decompile",
        f,
        "--ilspy",
        il,
        "--out",
        proj.to_str().unwrap(),
    ]);
    assert!(ok);
    assert!(out.contains("wrote a C# project"), "{out}");
}

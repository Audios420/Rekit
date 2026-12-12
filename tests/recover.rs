//! `rekit recover` end to end: detection, PyInstaller extraction, zips glued onto
//! an .exe (LÖVE, Launch4j), Unity, with fake decompilers that follow the real
//! tools' command lines. Hostile-input checks on the bundle readers.

mod common;
use rekit::inflate::zlib_store;
use rekit::recover::{self, python, Kind};
use rekit::zip::write_stored;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Env {
    dir: PathBuf,
}

impl Env {
    fn new(tag: &str) -> Env {
        let dir = std::env::temp_dir().join(format!("rekit-rec-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        std::fs::create_dir_all(dir.join("home")).unwrap();
        Env { dir }
    }
    fn path(&self, p: &str) -> PathBuf {
        self.dir.join(p)
    }
    fn write(&self, p: &str, body: &[u8]) -> String {
        let f = self.path(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(&f, body).unwrap();
        f.to_string_lossy().into()
    }
    #[cfg(unix)]
    fn tool(&self, name: &str, body: &str) -> String {
        use std::os::unix::fs::PermissionsExt;
        let p = self.path(&format!("bin/{name}"));
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p.to_string_lossy().into()
    }
    /// Run rekit with only our fake tools reachable.
    fn rekit(&self, args: &[&str]) -> (bool, String, String) {
        let mut path = self.path("bin").into_os_string();
        if cfg!(unix) {
            path.push(":/usr/bin:/bin");
        }
        let out = Command::new(env!("CARGO_BIN_EXE_rekit"))
            .args(args)
            .env("PATH", path)
            .env("HOME", self.path("home"))
            .env("USERPROFILE", self.path("home"))
            .env_remove("JAVA_HOME")
            .env_remove("REKIT_PYCDC")
            .env_remove("REKIT_JAVA_DECOMPILER")
            .env_remove("REKIT_UNCOMPYLE6")
            .env_remove("REKIT_DECOMPYLE3")
            .env_remove("GHIDRA_INSTALL_DIR")
            .env("REKIT_PYTHON38", "/nonexistent")
            .output()
            .unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into(),
            String::from_utf8_lossy(&out.stderr).into(),
        )
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn read(p: impl AsRef<Path>) -> String {
    std::fs::read_to_string(p.as_ref()).unwrap_or_else(|e| panic!("{}: {e}", p.as_ref().display()))
}

// ------------------------------------------------------------------ PyInstaller fixture

const MAGIC38: [u8; 4] = [0x55, 0x0d, b'\r', b'\n'];

fn put_u32be(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_be_bytes());
}

/// marshal.dumps([(name, (typecode, pos, len)), ...]) in Python 3 format.
fn pyz_toc(entries: &[(&str, i32, i32, i32)]) -> Vec<u8> {
    let mut t = vec![b'['];
    t.extend_from_slice(&(entries.len() as i32).to_le_bytes());
    for (name, tc, pos, len) in entries {
        t.extend_from_slice(&[b')', 2, b'z', name.len() as u8]);
        t.extend_from_slice(name.as_bytes());
        t.extend_from_slice(&[b')', 3]);
        for v in [tc, pos, len] {
            t.push(b'i');
            t.extend_from_slice(&v.to_le_bytes());
        }
    }
    t
}

/// A PyInstaller CArchive the way PyInstaller 6 writes it, appended to `exe`:
/// entry script `mygame`, a PYZ with `game.player` (yours) and `os` (stdlib),
/// a data file, and a DLL entry.
fn pyinstaller(exe: Vec<u8>) -> Vec<u8> {
    // PYZ: header (17 bytes), zlib'd code blobs, marshalled TOC.
    let player_code = b"CODE:game.player".to_vec();
    let os_code = b"CODE:os".to_vec();
    let mut pyz = vec![0u8; 17];
    let p1 = pyz.len() as i32;
    let z1 = zlib_store(&player_code);
    pyz.extend_from_slice(&z1);
    let p2 = pyz.len() as i32;
    let z2 = zlib_store(&os_code);
    pyz.extend_from_slice(&z2);
    let toc_off = pyz.len() as u32;
    pyz.extend_from_slice(&pyz_toc(&[
        ("game.player", 0, p1, z1.len() as i32),
        ("os", 0, p2, z2.len() as i32),
        ("game.ns", 3, 0, 0),
    ]));
    pyz[..4].copy_from_slice(b"PYZ\0");
    pyz[4..8].copy_from_slice(&MAGIC38);
    pyz[8..12].copy_from_slice(&toc_off.to_be_bytes());

    // CArchive entries.
    let script = zlib_store(b"CODE:mygame");
    let data = b"{\"level\": 1}".to_vec();
    let mut pkg = Vec::new();
    let mut toc = Vec::new();
    let mut add = |pkg: &mut Vec<u8>, name: &str, body: &[u8], ulen: usize, cflag: u8, tc: u8| {
        let pos = pkg.len() as u32;
        pkg.extend_from_slice(body);
        let mut nm = name.as_bytes().to_vec();
        nm.push(0);
        while !(18 + nm.len()).is_multiple_of(16) {
            nm.push(0);
        }
        put_u32be(&mut toc, (18 + nm.len()) as u32);
        put_u32be(&mut toc, pos);
        put_u32be(&mut toc, body.len() as u32);
        put_u32be(&mut toc, ulen as u32);
        toc.push(cflag);
        toc.push(tc);
        toc.extend_from_slice(&nm);
    };
    add(
        &mut pkg,
        "pyiboot01_bootstrap",
        &zlib_store(b"CODE:boot"),
        9,
        1,
        b's',
    );
    add(&mut pkg, "mygame", &script, 11, 1, b's');
    add(&mut pkg, "PYZ.pyz", &pyz, pyz.len(), 0, b'z');
    add(&mut pkg, "level1.json", &data, data.len(), 0, b'x');
    add(&mut pkg, "../escape.txt", b"nope", 4, 0, b'x');
    add(&mut pkg, "python38.dll", b"MZ", 2, 0, b'b');
    let toc_off = pkg.len() as u32;
    pkg.extend_from_slice(&toc);
    let toc_len = toc.len() as u32;
    let pkg_len = (pkg.len() + 88) as u32;
    pkg.extend_from_slice(b"MEI\x0c\x0b\x0a\x0b\x0e");
    put_u32be(&mut pkg, pkg_len);
    put_u32be(&mut pkg, toc_off);
    put_u32be(&mut pkg, toc_len);
    put_u32be(&mut pkg, 38);
    let mut lib = b"python38.dll".to_vec();
    lib.resize(64, 0);
    pkg.extend_from_slice(&lib);

    let mut out = exe;
    out.extend_from_slice(&pkg);
    out
}

#[test]
fn reads_a_pyinstaller_bundle() {
    let data = pyinstaller(common::build_pe());
    let det = recover::detect(Path::new("mygame.exe"), &data);
    assert_eq!(det.kind, Kind::PyInstaller);
    assert!(det.what.contains("Python 3.8"), "{}", det.what);

    let b = python::read_pyinstaller(&data).unwrap();
    assert_eq!(b.version, Some((3, 8)));
    let names: Vec<_> = b
        .modules
        .iter()
        .map(|m| (m.name.as_str(), m.yours()))
        .collect();
    assert!(names.contains(&("mygame", true)), "{names:?}");
    assert!(names.contains(&("pyiboot01_bootstrap", false)), "{names:?}");
    assert!(names.contains(&("game.player", true)), "{names:?}");
    assert!(names.contains(&("os", false)), "{names:?}");
    assert!(
        !names.iter().any(|(n, _)| *n == "game.ns"),
        "namespace packages have no code"
    );
    // Every module is a proper 3.8 .pyc: magic, 12 header bytes, then the code.
    let player = b.modules.iter().find(|m| m.name == "game.player").unwrap();
    assert_eq!(&player.pyc[..4], &MAGIC38);
    assert_eq!(&player.pyc[4..16], &[0u8; 12]);
    assert_eq!(&player.pyc[16..], b"CODE:game.player");
    let script = b.modules.iter().find(|m| m.name == "mygame").unwrap();
    assert_eq!(&script.pyc[16..], b"CODE:mygame");
    assert!(b
        .files
        .iter()
        .any(|(n, d)| n == "level1.json" && d == b"{\"level\": 1}"));
}

#[test]
fn damaged_bundles_never_panic() {
    let data = pyinstaller(b"MZ".repeat(64));
    for cut in (0..data.len()).step_by(7) {
        let _ = python::read_pyinstaller(&data[cut..]);
        let _ = python::read_pyinstaller(&data[..cut]);
    }
    let mut seed = 7u32;
    for _ in 0..3000 {
        let mut d = data.clone();
        for _ in 0..3 {
            seed = seed.wrapping_mul(1103515245).wrapping_add(12345);
            let i = (seed as usize >> 4) % d.len();
            d[i] = (seed >> 24) as u8;
        }
        let _ = python::read_pyinstaller(&d);
        let _ = recover::detect(Path::new("x.exe"), &d);
    }
}

#[cfg(unix)]
#[test]
fn recovers_pyinstaller_with_a_decompiler() {
    let env = Env::new("pyi");
    let exe = env.write("dist/mygame.exe", &pyinstaller(common::build_pe()));
    // Fake pycdc: prints Python for whatever .pyc it's given, after checking the header.
    env.tool(
        "pycdc",
        "#!/bin/sh\nhead -c 4 \"$1\" | od -An -tx1 | grep -q '55 0d 0d 0a' || { echo bad header >&2; exit 1; }\n\
         echo \"# Source Generated with Decompyle++\"\necho \"x = '$(basename \"$1\")'\"\n",
    );
    let (ok, out, err) = env.rekit(&["recover", &exe, "--json"]);
    assert!(ok, "{out}\n{err}");
    assert!(out.contains("\"kind\": \"pyinstaller\""), "{out}");
    let dir = env.path("dist/mygame-source");
    assert_eq!(
        read(dir.join("src/mygame.py")).lines().last(),
        Some("x = 'mygame.pyc'")
    );
    assert!(read(dir.join("src/game/player.py")).contains("player.pyc"));
    assert!(
        !dir.join("src/os.py").exists(),
        "stdlib isn't decompiled by default"
    );
    assert!(dir.join("pyc/lib/os.pyc").exists());
    assert!(dir.join("pyc/lib/pyiboot01_bootstrap.pyc").exists());
    assert_eq!(read(dir.join("files/level1.json")), "{\"level\": 1}");
    assert!(!env.path("dist/escape.txt").exists());
    let report = read(dir.join("RECOVERY.md"));
    assert!(report.contains("near-original"), "{report}");
    assert!(report.contains("| game.player | ok |"), "{report}");
    assert!(report.contains("Install Python 3.8"), "{report}");

    // A second run picks a new folder instead of mixing results.
    let (ok, _, err) = env.rekit(&["recover", &exe]);
    assert!(ok, "{err}");
    assert!(env.path("dist/mygame-source-2/src/mygame.py").exists());

    // --all decompiles the libraries too; --out into a non-empty folder needs --force.
    let o = env.path("all").to_string_lossy().into_owned();
    let (ok, _, _) = env.rekit(&["recover", &exe, "--out", &o, "--all"]);
    assert!(ok);
    assert!(env.path("all/src/os.py").exists());
    let (ok, _, err) = env.rekit(&["recover", &exe, "--out", &o]);
    assert!(!ok && err.contains("not empty"), "{err}");
}

#[cfg(unix)]
#[test]
fn without_a_decompiler_the_bytecode_is_still_extracted() {
    let env = Env::new("nopy");
    let exe = env.write("mygame.exe", &pyinstaller(common::build_pe()));
    let (ok, out, err) = env.rekit(&["recover", &exe, "--detect"]);
    assert!(ok, "{err}");
    assert!(out.contains("NOT FOUND"), "{out}");
    let (ok, out, err) = env.rekit(&["recover", &exe]);
    assert!(ok, "{out}\n{err}");
    let dir = env.path("mygame-source");
    assert!(dir.join("pyc/mygame.pyc").exists());
    let report = read(dir.join("RECOVERY.md"));
    assert!(report.contains("extracted"), "{report}");
    assert!(report.contains("pycdc"), "install advice: {report}");
    assert!(
        report.contains("**How close to the original:** none"),
        "{report}"
    );
}

// ------------------------------------------------------------------ zips in an .exe

#[test]
fn love_game_comes_back_as_the_original_files() {
    let env = Env::new("love");
    let mut exe = common::build_pe();
    exe.extend_from_slice(&write_stored(&[
        (
            "main.lua",
            b"function love.draw() love.graphics.print('HIGH SCORE', 10, 10) end\n",
        ),
        (
            "conf.lua",
            b"function love.conf(t) t.title = 'My Game' end\n",
        ),
        ("player/", b""),
        ("player/move.lua", b"return function(p) p.x = p.x + 1 end\n"),
        ("img/hero.png", b"\x89PNG fake"),
        ("../../evil.lua", b"os.exit()"),
    ]));
    let f = env.write("MyGame.exe", &exe);
    let det = recover::detect(Path::new(&f), &exe);
    assert!(
        matches!(&det.kind, Kind::ScriptZip { language, embedded: true } if language == "Lua (LÖVE)"),
        "{det:?}"
    );

    let (ok, out, err) = env.rekit(&["recover", &f]);
    assert!(ok, "{out}\n{err}");
    let dir = env.path("MyGame-source");
    assert!(read(dir.join("src/main.lua")).contains("HIGH SCORE"));
    assert!(read(dir.join("src/player/move.lua")).contains("p.x + 1"));
    assert!(dir.join("src/img/hero.png").exists());
    assert!(!env.path("evil.lua").exists() && !dir.join("evil.lua").exists());
    let report = read(dir.join("RECOVERY.md"));
    assert!(
        report.contains("**How close to the original:** original"),
        "{report}"
    );
    assert!(report.contains("love src"), "{report}");
}

#[cfg(unix)]
#[test]
fn java_exe_carves_the_jar_and_decompiles_it() {
    let env = Env::new("java");
    let class = [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52, 0, 0];
    let jar = write_stored(&[
        ("META-INF/MANIFEST.MF", b"Main-Class: game.Main\n"),
        ("game/Main.class", &class),
        ("game/level1.txt", b"level"),
    ]);
    let mut exe = common::build_pe();
    exe.extend_from_slice(&jar);
    let f = env.write("Game.exe", &exe);
    assert_eq!(recover::detect(Path::new(&f), &exe).kind, Kind::JavaExe);

    // Without Java the jar is still carved out, with advice.
    let (ok, _, err) = env.rekit(&["recover", &f]);
    assert!(ok, "{err}");
    assert_eq!(
        std::fs::read(env.path("Game-source/Game.jar")).unwrap(),
        jar
    );
    let report = read(env.path("Game-source/RECOVERY.md"));
    assert!(report.contains("Download Vineflower"), "{report}");

    // Fake java + Vineflower launcher: `vineflower <in> <outdir>`.
    std::fs::create_dir_all(env.path("jdk/bin")).unwrap();
    env.tool("java", "#!/bin/sh\nexit 1\n");
    std::fs::rename(env.path("bin/java"), env.path("jdk/bin/java")).unwrap();
    env.tool(
        "vineflower",
        "#!/bin/sh\n[ -f \"$1\" ] || exit 1\nmkdir -p \"$2/game\"\n\
         printf 'package game;\\npublic class Main {}\\n' > \"$2/game/Main.java\"\n\
         printf 'class Broken { // $VF: Couldn'\"'\"'t be decompiled\\n}\\n' > \"$2/game/Broken.java\"\n\
         echo level > \"$2/game/level1.txt\"\n",
    );
    let out_dir = env.path("j2").to_string_lossy().into_owned();
    let o = Command::new(env!("CARGO_BIN_EXE_rekit"))
        .args(["recover", &f, "--out", &out_dir, "--json"])
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", env.path("bin").display()),
        )
        .env("HOME", env.path("home"))
        .env("JAVA_HOME", env.path("jdk"))
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success(),
        "{out}\n{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(out.contains("\"kind\": \"java-exe\""), "{out}");
    let report = read(env.path("j2/RECOVERY.md"));
    assert!(
        report.contains("| game.Main | ok | src/game/Main.java"),
        "{report}"
    );
    assert!(report.contains("| game.Broken | partial |"), "{report}");
    assert!(report.contains("1 resource files"), "{report}");
}

// ------------------------------------------------------------------ other kinds

#[cfg(unix)]
#[test]
fn unity_game_decompiles_its_managed_dlls() {
    let env = Env::new("unity");
    let f = env.write("Game.exe", &common::build_pe());
    env.write("Game_Data/Managed/Assembly-CSharp.dll", &common::build_pe());
    let det = recover::detect(Path::new(&f), &common::build_pe());
    assert!(
        matches!(det.kind, Kind::Unity { ref assemblies } if assemblies.len() == 1),
        "{det:?}"
    );
    env.tool(
        "ilspycmd",
        "#!/bin/sh\n# ilspycmd -p -o DIR FILE\nmkdir -p \"$3\"\necho '<Project/>' > \"$3/Assembly-CSharp.csproj\"\n\
         echo 'public class Player { void Update() {} }' > \"$3/Player.cs\"\n",
    );
    let (ok, out, err) = env.rekit(&["recover", &f, "--no-build"]);
    assert!(ok, "{out}\n{err}");
    assert!(read(env.path("Game-source/Assembly-CSharp/src/Player.cs")).contains("Update"));
    let report = read(env.path("Game-source/RECOVERY.md"));
    assert!(report.contains("Unity game (Mono)"), "{report}");
    assert!(report.contains("AssetRipper"), "{report}");
}

#[test]
fn il2cpp_and_unknown_files_explain_themselves() {
    let env = Env::new("misc");
    let f = env.write("Game.exe", &common::build_pe());
    env.write("GameAssembly.dll", &common::build_pe());
    let (ok, _, err) = env.rekit(&["recover", &f]);
    assert!(!ok);
    assert!(
        err.contains("IL2CPP") && err.contains("Il2CppDumper"),
        "{err}"
    );

    let t = env.write("notes.txt", b"just some text");
    let (ok, _, err) = env.rekit(&["recover", &t]);
    assert!(
        !ok && err.contains("not a program rekit recognizes"),
        "{err}"
    );

    let (ok, out, _) = env.rekit(&["recover", &t, "--detect", "--json"]);
    assert!(ok);
    assert!(out.contains("\"kind\": \"unknown\""), "{out}");
}

#[test]
fn detects_single_pyc_and_class_files() {
    let mut pyc = MAGIC38.to_vec();
    pyc.extend_from_slice(&[0; 12]);
    pyc.extend_from_slice(b"\xe3code");
    let d = recover::detect(Path::new("game.cpython-38.pyc"), &pyc);
    assert_eq!(d.kind, Kind::Pyc);
    assert!(d.what.contains("3.8"));
    let b = python::single(Path::new("game.cpython-38.pyc"), &pyc);
    assert_eq!(b.modules[0].name, "game");

    let class = [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 49, 0, 0, 0, 0];
    assert_eq!(
        recover::detect(Path::new("Main.class"), &class).kind,
        Kind::Class
    );
    let jar = write_stored(&[("a/B.class", &class)]);
    assert_eq!(recover::detect(Path::new("x.jar"), &jar).kind, Kind::Jar);
    let lib = write_stored(&[("game/__init__.pyc", &pyc), ("game/player.pyc", &pyc)]);
    let d = recover::detect(Path::new("library.zip"), &lib);
    assert_eq!(d.kind, Kind::PythonZip { embedded: false });
    let b = python::read_zip(&rekit::zip::Zip::open(&lib).unwrap());
    let names: Vec<_> = b
        .modules
        .iter()
        .map(|m| (m.name.as_str(), m.is_pkg))
        .collect();
    assert_eq!(names, [("game", true), ("game.player", false)]);
}

#[test]
fn native_programs_are_reconstructions() {
    let pe = common::build_pe();
    let d = recover::detect(Path::new("game.exe"), &pe);
    assert_eq!(d.kind, Kind::Native);
    assert_eq!(d.fidelity, recover::Fidelity::Reconstruction);
    assert!(d.fidelity.explain().contains("not the original"));
}

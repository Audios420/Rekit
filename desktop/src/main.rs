//! rekit desktop: a window over the rekit engine.
//!
//! The screens (ui/) are plain HTML/CSS/JS. Every analysis runs the rekit
//! command-line program (installed next to this one) with `--json`, so the
//! window shows exactly what `rekit` prints, and the engine stays a single,
//! tested program. Only rekit's own analysis commands can be run.
//!
//! The exceptions are the AI features, which use your own Anthropic API key:
//! Explain (ai.rs) asks Claude about one function when you click it, and
//! Clean up / Make it build (agent.rs) let Claude work through a recovered
//! source folder, on a copy, within a spend cap you set.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod agent;
mod agent_core;
mod ai;
mod ai_core;
mod providers;

use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use tauri::{Emitter, Manager};

/// rekit commands the window may run. Nothing else is reachable from the UI.
const ALLOWED: &[&str] = &[
    "version", "info", "sections", "imports", "symbols", "strings", "functions", "disasm", "xrefs",
    "callgraph", "cfg", "hexdump", "decompile", "rename", "comment", "notes", "export", "recover", "unzip",
];

/// Options the window may pass, and whether each takes a value. Anything
/// else (--dir, --rules, --pycdc, --java-decompiler, --force...) is refused, so
/// a script in the page can't make rekit run another program or overwrite a
/// folder. `--ghidra`, `--ilspy` and `--with` values are checked too.
const ALLOWED_FLAGS: &[(&str, bool)] = &[
    ("--json", false),
    ("--min", true),
    ("--encoding", true),
    ("--section", true),
    ("--grep", true),
    ("--offset", true),
    ("--addr", true),
    ("--len", true),
    ("--at", true),
    ("--count", true),
    ("--until-ret", false),
    ("--limit", true),
    ("--to", true),
    ("--sort", true),
    ("--dot", false),
    ("--no-prologue", false),
    ("--no-analysis", false),
    ("--no-structs", false),
    ("--no-build", false),
    ("--all", false),
    ("--fresh", false),
    ("--detect", false),
    ("--timeout", true),
    ("--out", true),
    ("--with", true),
    ("--ghidra", true),
    ("--ilspy", true),
];

/// Check a command line from the page before running it.
fn check_args(args: &[String]) -> Result<(), String> {
    let first = args.first().ok_or("no command given")?;
    if !ALLOWED.contains(&first.as_str()) {
        return Err(format!("'{first}' is not a command the window may run"));
    }
    let mut it = args[1..].iter();
    while let Some(a) = it.next() {
        if a == "--" {
            break; // the rest are FILE / text
        }
        if !a.starts_with("--") {
            continue;
        }
        let Some(&(_, takes)) = ALLOWED_FLAGS.iter().find(|(f, _)| f == a) else {
            return Err(format!("option {a} is not one the window may pass"));
        };
        if !takes {
            continue;
        }
        let v = it.next().ok_or_else(|| format!("{a} needs a value"))?;
        match a.as_str() {
            "--ghidra" if !ghidra_ok(Path::new(v)) => {
                return Err(format!("{v} is not a Ghidra folder"));
            }
            "--ilspy" => {
                let p = Path::new(v);
                let name = p.file_stem().and_then(|n| n.to_str()).unwrap_or("");
                if !p.is_file() || !name.eq_ignore_ascii_case("ilspycmd") {
                    return Err(format!("{v} is not ilspycmd"));
                }
            }
            "--with" if !matches!(v.as_str(), "ghidra" | "ilspy" | "builtin") => {
                return Err(format!("--with {v} is not a decompiler the window knows"));
            }
            _ => {}
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct Output {
    ok: bool,
    stdout: String,
    stderr: String,
    /// Stopped with the Cancel button (rekit_cancel).
    cancelled: bool,
}

fn exe_name(stem: &str) -> String {
    if cfg!(windows) {
        format!("{stem}.exe")
    } else {
        stem.to_string()
    }
}

/// The rekit program: $REKIT_BIN, next to this app, a dev build, or PATH.
fn rekit_exe() -> PathBuf {
    if let Ok(p) = std::env::var("REKIT_BIN") {
        return p.into();
    }
    let name = exe_name("rekit");
    if let Ok(me) = std::env::current_exe() {
        if let Some(dir) = me.parent() {
            let candidates = [
                dir.join(&name),
                // desktop/target/release/rekit-desktop.exe -> target/release/rekit.exe
                dir.join("../../../target/release").join(&name),
                dir.join("../../../target/debug").join(&name),
            ];
            for c in candidates {
                if c.is_file() {
                    return c;
                }
            }
        }
    }
    PathBuf::from(name)
}

fn quiet(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW: no console flashing up
    }
    let _ = cmd;
}

/// Run `rekit <args>`; off the UI thread, so the window stays responsive.
#[tauri::command]
async fn rekit(args: Vec<String>) -> Result<Output, String> {
    check_args(&args)?;
    let exe = rekit_exe();
    let shown = exe.display().to_string();
    let out = tauri::async_runtime::spawn_blocking(move || {
        let mut c = Command::new(&exe);
        c.args(&args).stdin(Stdio::null());
        quiet(&mut c);
        c.output()
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| format!("could not run {shown}: {e}"))?;
    Ok(Output {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        cancelled: false,
    })
}

/// Long runs in progress (decompile, export), by the id the window gave them.
#[derive(Default)]
struct Runs {
    pids: Mutex<HashMap<u64, u32>>,
    cancelled: Mutex<HashSet<u64>>,
}

/// One line rekit printed on stderr during a streamed run.
#[derive(Clone, Serialize)]
struct LogLine {
    id: u64,
    text: String,
}

/// Its own process group on Linux/macOS, so Cancel stops the tools rekit started too.
fn own_group(cmd: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let _ = cmd;
}

/// Stop a run and everything it started (rekit-decomp, Ghidra's Java, ILSpy, the C compiler).
fn kill_tree(pid: u32) {
    if cfg!(windows) {
        let mut c = Command::new("taskkill");
        c.args(["/T", "/F", "/PID", &pid.to_string()]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        quiet(&mut c);
        let _ = c.status();
    } else {
        let _ = Command::new("kill")
            .args(["-KILL", "--", &format!("-{pid}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Run `rekit <args>` like `rekit`, but send each stderr line to the window as it
/// arrives (event "rekit-line"), so long runs show what they're doing. rekit is
/// told to report progress (REKIT_PROGRESS=1). `rekit_cancel` stops it.
#[tauri::command]
async fn rekit_stream(app: tauri::AppHandle, id: u64, args: Vec<String>) -> Result<Output, String> {
    check_args(&args)?;
    let exe = rekit_exe();
    let shown = exe.display().to_string();
    let mut c = Command::new(&exe);
    c.args(&args)
        .env("REKIT_PROGRESS", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    quiet(&mut c);
    own_group(&mut c);
    let mut child = c.spawn().map_err(|e| format!("could not run {shown}: {e}"))?;
    let runs = app.state::<Runs>();
    runs.pids.lock().unwrap().insert(id, child.id());
    let mut so = child.stdout.take().ok_or("no stdout")?;
    let se = child.stderr.take().ok_or("no stderr")?;
    let app2 = app.clone();
    let done = tauri::async_runtime::spawn_blocking(move || {
        let t_out = std::thread::spawn(move || {
            let mut v = Vec::new();
            let _ = so.read_to_end(&mut v);
            v
        });
        let mut err = String::new();
        let mut r = BufReader::new(se);
        let mut line = Vec::new();
        while r.read_until(b'\n', &mut line).unwrap_or(0) > 0 {
            let text = String::from_utf8_lossy(&line).trim_end().to_string();
            line.clear();
            if text.is_empty() {
                continue;
            }
            let _ = app2.emit("rekit-line", LogLine { id, text: text.clone() });
            // Keep the end for error messages; a chatty Ghidra log can be huge.
            if err.len() > 256 * 1024 {
                err.drain(..128 * 1024);
            }
            err.push_str(&text);
            err.push('\n');
        }
        let status = child.wait();
        let out = t_out.join().unwrap_or_default();
        (status, out, err)
    })
    .await
    .map_err(|e| e.to_string());
    runs.pids.lock().unwrap().remove(&id);
    let cancelled = runs.cancelled.lock().unwrap().remove(&id);
    let (status, out, err) = done?;
    let status = status.map_err(|e| e.to_string())?;
    Ok(Output {
        ok: status.success() && !cancelled,
        stdout: String::from_utf8_lossy(&out).into_owned(),
        stderr: err,
        cancelled,
    })
}

/// Stop a streamed run. False if it had already finished.
#[tauri::command]
fn rekit_cancel(runs: tauri::State<'_, Runs>, id: u64) -> bool {
    let pid = runs.pids.lock().unwrap().get(&id).copied();
    match pid {
        Some(pid) => {
            runs.cancelled.lock().unwrap().insert(id);
            kill_tree(pid);
            true
        }
        None => false,
    }
}

fn home() -> PathBuf {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Documents\rekit\runs (created), where Automatic writes its results.
fn runs_root() -> PathBuf {
    home().join("Documents").join("rekit").join("runs")
}

/// A new folder for one Automatic run: runs\<stamp>.
#[tauri::command]
fn new_run_dir(stamp: String) -> Result<String, String> {
    if stamp.is_empty() || !stamp.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err("bad run name".into());
    }
    let dir = runs_root().join(stamp);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(dir.display().to_string())
}

/// Write a report file, only inside the runs folder.
#[tauri::command]
fn write_report(path: String, text: String) -> Result<(), String> {
    let p = Path::new(&path);
    let root = runs_root().canonicalize().map_err(|e| e.to_string())?;
    let parent = p
        .parent()
        .ok_or("no folder")?
        .canonicalize()
        .map_err(|e| e.to_string())?;
    if !parent.starts_with(&root) || p.extension().and_then(|e| e.to_str()) != Some("md") {
        return Err("reports go in the runs folder, as .md".into());
    }
    // The parent was checked; a link named x.md could still point elsewhere.
    if std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err("reports go in the runs folder, as .md".into());
    }
    std::fs::write(p, text).map_err(|e| e.to_string())
}

/// Show a folder in Explorer / Finder / the file manager.
#[tauri::command]
fn open_folder(path: String) -> Result<(), String> {
    let p = Path::new(&path);
    if !p.is_dir() {
        return Err(format!("{path} is not a folder"));
    }
    let prog = if cfg!(windows) {
        "explorer"
    } else if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    Command::new(prog).arg(p).spawn().map(|_| ()).map_err(|e| e.to_string())
}

#[derive(Serialize)]
struct Tools {
    rekit: String,
    rekit_found: bool,
    /// rekit's built-in decompiler (rekit-decomp + specs next to rekit).
    engine: bool,
    ghidra: Option<String>,
    ilspy: Option<String>,
    runs: String,
}

fn on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        for ext in if cfg!(windows) { &["", ".exe", ".cmd", ".bat"][..] } else { &[""][..] } {
            let p = dir.join(format!("{name}{ext}"));
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn ghidra_ok(dir: &Path) -> bool {
    let s = dir.join("support");
    s.join("analyzeHeadless").is_file() || s.join("analyzeHeadless.bat").is_file()
}

/// What's installed: rekit itself, Ghidra (native decompile), ilspycmd (.NET).
#[tauri::command]
fn find_tools(ghidra: Option<String>) -> Tools {
    let exe = rekit_exe();
    let found = exe.is_file() || on_path("rekit").is_some();
    let ghidra = ghidra
        .filter(|g| !g.is_empty())
        .or_else(|| std::env::var("GHIDRA_INSTALL_DIR").ok())
        .filter(|g| ghidra_ok(Path::new(g)));
    let ilspy = on_path("ilspycmd")
        .or_else(|| {
            let p = home().join(".dotnet").join("tools").join(exe_name("ilspycmd"));
            p.is_file().then_some(p)
        })
        .map(|p| p.display().to_string());
    // Where rekit looks for it: next to rekit (installed), or engine/ (a source build).
    let dir = exe.parent().map(Path::to_path_buf).unwrap_or_default();
    let has = |exe_dir: PathBuf, specs: PathBuf| {
        exe_dir.join(exe_name("rekit-decomp")).is_file()
            && specs.join("Ghidra/Processors/x86/data/languages/x86.ldefs").is_file()
    };
    let engine = std::env::var_os("REKIT_DECOMP").is_some()
        || has(dir.clone(), dir.join("specs"))
        || has(dir.join("../../engine/target/release"), dir.join("../../engine/specs"));
    Tools {
        rekit: exe.display().to_string(),
        rekit_found: found,
        engine,
        ghidra,
        ilspy,
        runs: runs_root().display().to_string(),
    }
}

/// The GitHub repo ("owner/name") whose Releases the window checks for a newer
/// version. Baked in at build time (see build.rs); None turns update checks off.
fn update_repo() -> Option<&'static str> {
    let r = option_env!("REKIT_UPDATE_REPO")?.trim();
    let ok = |part: &str| !part.is_empty() && part.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
    match r.split_once('/') {
        Some((owner, name)) if ok(owner) && ok(name) && !name.contains('/') => Some(r),
        _ => None,
    }
}

#[derive(Serialize)]
struct AppInfo {
    version: &'static str,
    update_repo: Option<&'static str>,
}

/// This window's version and where it looks for updates.
#[tauri::command]
fn app_info() -> AppInfo {
    AppInfo { version: env!("CARGO_PKG_VERSION"), update_repo: update_repo() }
}

/// Is `url` a page of this app's own GitHub Releases, in plain characters?
fn is_release_page(url: &str, repo: &str) -> bool {
    let prefix = format!("https://github.com/{repo}/releases");
    let rest = match url.strip_prefix(&prefix) {
        Some(r) => r,
        None => return false,
    };
    (rest.is_empty() || rest.starts_with('/'))
        && rest.chars().all(|c| c.is_ascii_alphanumeric() || "/-_.~%+".contains(c))
}

/// Open the release page in the default browser. Only pages under this app's
/// own github.com/<repo>/releases are allowed; rekit never downloads or installs.
#[tauri::command]
fn open_release(url: String) -> Result<(), String> {
    let repo = update_repo().ok_or("this build has no update repo")?;
    if !is_release_page(&url, repo) {
        return Err("only this app's GitHub Releases page can be opened".into());
    }
    let mut c = if cfg!(windows) {
        Command::new("explorer")
    } else if cfg!(target_os = "macos") {
        Command::new("open")
    } else {
        Command::new("xdg-open")
    };
    c.arg(&url).spawn().map(|_| ()).map_err(|e| e.to_string())
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Runs::default())
        .manage(agent::AgentRuns::default())
        .invoke_handler(tauri::generate_handler![
            rekit,
            rekit_stream,
            rekit_cancel,
            new_run_dir,
            write_report,
            open_folder,
            find_tools,
            ai::ai_explain,
            ai::ai_key_status,
            ai::ai_set_key,
            ai::ai_clear_key,
            ai::providers_get,
            ai::providers_set,
            ai::provider_set_key,
            ai::provider_clear_key,
            ai::provider_test,
            agent::agent_scan,
            agent::agent_start,
            agent::agent_cancel,
            app_info,
            open_release
        ])
        .build(tauri::generate_context!())
        .expect("rekit's window could not start")
        .run(|app, ev| {
            // Closing the window stops any decompile or export still running.
            if let tauri::RunEvent::Exit = ev {
                let pids: Vec<u32> = app.state::<Runs>().pids.lock().unwrap().values().copied().collect();
                for pid in pids {
                    kill_tree(pid);
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::is_release_page;

    #[test]
    fn release_pages_only() {
        let r = "me/rekit";
        assert!(is_release_page("https://github.com/me/rekit/releases", r));
        assert!(is_release_page("https://github.com/me/rekit/releases/tag/v0.10.0", r));
        assert!(is_release_page("https://github.com/me/rekit/releases/latest", r));
        assert!(!is_release_page("https://github.com/me/rekit/releasesX", r));
        assert!(!is_release_page("https://github.com/me/other/releases", r));
        assert!(!is_release_page("http://github.com/me/rekit/releases", r));
        assert!(!is_release_page("https://github.com/me/rekit/releases/tag/v1\" & calc", r));
        assert!(!is_release_page("https://github.com/me/rekit/releases/x?y=1", r));
        assert!(!is_release_page("https://github.com.evil.io/me/rekit/releases", r));
    }
}

#[cfg(test)]
mod window_args_tests {
    use super::check_args;

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn window_command_lines_are_checked() {
        assert!(check_args(&v(&["functions", "a.exe", "--json", "--limit", "50"])).is_ok());
        assert!(check_args(&v(&["comment", "a.exe", "0x1", "--", "--dir"])).is_ok());
        assert!(check_args(&v(&["batch", "run"])).is_err());
        assert!(check_args(&v(&["recover", "a.exe", "--pycdc", "/tmp/evil"])).is_err());
        assert!(check_args(&v(&["export", "a.exe", "--force"])).is_err());
        assert!(check_args(&v(&["decompile", "a.exe", "--ghidra", "/nonexistent"])).is_err());
        assert!(check_args(&v(&["decompile", "a.exe", "--ilspy", "/bin/sh"])).is_err());
        assert!(check_args(&v(&["decompile", "a.exe", "--with", "evil"])).is_err());
        assert!(check_args(&v(&["decompile", "a.exe", "--with", "builtin"])).is_ok());
        assert!(check_args(&v(&["info", "a.exe", "--limit"])).is_err());
    }
}

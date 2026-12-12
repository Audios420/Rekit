//! Running rekit for the page, like the desktop app does, with two server rules:
//! only rekit's own analysis commands, and only on files inside the data folder.

use crate::{ApiError, App, Shared};
use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use tokio::process::Command;

/// rekit commands the page may run: the same list as the desktop window.
pub const ALLOWED: &[&str] = &[
    "version", "info", "sections", "imports", "symbols", "strings", "functions", "disasm", "xrefs",
    "callgraph", "cfg", "hexdump", "decompile", "rename", "comment", "notes", "export", "recover",
];

/// Options that point rekit at a program to run. On a server those are set up
/// once by whoever installed it (environment variables), never from the page.
const TOOL_FLAGS: &[&str] = &[
    "--ghidra",
    "--ilspy",
    "--pycdc",
    "--java-decompiler",
    "--jadx",
    "--apktool",
    "--hermes",
];

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Output {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
    pub cancelled: bool,
}

/// Stop a run and everything it started (rekit-decomp, Java, ILSpy, a C compiler).
pub fn kill_tree(pid: u32) {
    let _ = std::process::Command::new("kill")
        .args(["-KILL", "--", &format!("-{pid}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

pub fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join(name)).find(|p| p.is_file())
}

/// Is `p` (absolute; it may not exist yet) inside `root`, following any links?
pub fn inside(root: &Path, p: &Path) -> bool {
    if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
        return false;
    }
    // The nearest part of the path that exists, with links resolved, must be in root.
    let mut cur = p;
    loop {
        if let Ok(real) = cur.canonicalize() {
            return real.starts_with(root);
        }
        match cur.parent() {
            Some(parent) => cur = parent,
            None => return false,
        }
    }
}

/// Refuse anything but rekit's analysis commands on files in the data folder.
pub fn check_args(root: &Path, args: &[String]) -> Result<(), String> {
    let first = args.first().ok_or("no command given")?;
    if !ALLOWED.contains(&first.as_str()) {
        return Err(format!("'{first}' is not a command the web version may run"));
    }
    for a in args {
        if a.contains('\0') {
            return Err("bad argument".into());
        }
        let flag = a.split('=').next().unwrap_or("");
        if TOOL_FLAGS.contains(&flag) {
            return Err(format!(
                "{flag} is set on the server, not from the page (see server/README.md: Optional tools)"
            ));
        }
        // A path may come as an argument or as the value of --flag=value.
        let value = if a.starts_with("--") { a.split_once('=').map(|(_, v)| v).unwrap_or("") } else { a.as_str() };
        if value.split(['/', '\\']).any(|part| part == "..") {
            return Err("paths with .. aren't allowed".into());
        }
        if value.starts_with('/') && (!inside(root, Path::new(value)) || inside(&root.join("secrets"), Path::new(value))) {
            return Err(format!("{value} is outside rekit's data folder"));
        }
        if value.starts_with('~') || (value.len() > 1 && value.as_bytes()[1] == b':' && value.as_bytes()[0].is_ascii_alphabetic()) {
            return Err(format!("{value} is not a path on the server"));
        }
    }
    Ok(())
}

pub fn command(app: &App, args: &[String]) -> Command {
    let mut c = Command::new(&app.cfg.rekit);
    c.args(args)
        .current_dir(app.cfg.data.join("work"))
        // Caches (~/.cache/rekit) and tool settings stay in the data folder.
        .env("HOME", app.cfg.data.join("home"))
        .env("TMPDIR", app.cfg.data.join("tmp"))
        // rekit and the tools it starts have no business with these.
        .env_remove("REKIT_PASSWORD")
        .env_remove("ANTHROPIC_API_KEY")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    c.process_group(0);
    c
}

/// `rekit <args>`, all at once. If the page goes away, the run stops.
pub async fn run_once(app: &Shared, args: Vec<String>) -> Result<Output, ApiError> {
    check_args(&app.cfg.data, &args)?;
    let _permit = app.jobs.acquire().await.map_err(|e| e.to_string())?;
    let shown = app.cfg.rekit.display().to_string();
    let out = command(app, &args)
        .output()
        .await
        .map_err(|e| format!("could not run {shown}: {e}"))?;
    Ok(Output {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        cancelled: false,
    })
}

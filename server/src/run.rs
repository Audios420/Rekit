//! Running rekit for the page, like the desktop app does, with two server rules:
//! only rekit's own analysis commands, and only on files inside the data folder.

use crate::{ApiError, App, Shared};
use axum::body::Body;
use axum::http::{header, StatusCode};
use axum::response::Response;
use serde::Serialize;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::Command;

/// rekit commands the page may run: the same list as the desktop window.
pub const ALLOWED: &[&str] = &[
    "version", "info", "sections", "imports", "symbols", "strings", "functions", "disasm", "xrefs",
    "callgraph", "cfg", "hexdump", "decompile", "rename", "comment", "notes", "export", "recover",
];

/// Options that point rekit at a program to run. On a server those are set up
/// once by whoever installed it (environment variables), never from the page.
const TOOL_FLAGS: &[&str] = &["--ghidra", "--ilspy", "--pycdc", "--java-decompiler"];

#[derive(Serialize)]
pub struct Output {
    ok: bool,
    stdout: String,
    stderr: String,
    cancelled: bool,
}

#[derive(Default)]
pub struct Runs {
    /// (session, the page's run id) -> process id.
    pids: Mutex<HashMap<(String, u64), u32>>,
    cancelled: Mutex<HashSet<(String, u64)>>,
}

impl Runs {
    pub fn cancel(&self, session: &str, id: u64) -> bool {
        let key = (session.to_string(), id);
        let pid = self.pids.lock().unwrap().get(&key).copied();
        match pid {
            Some(pid) => {
                self.cancelled.lock().unwrap().insert(key);
                kill_tree(pid);
                true
            }
            None => false,
        }
    }

    pub fn kill_all(&self) {
        for pid in self.pids.lock().unwrap().values() {
            kill_tree(*pid);
        }
    }
}

/// Stop a run and everything it started (rekit-decomp, Java, ILSpy, a C compiler).
fn kill_tree(pid: u32) {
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

fn command(app: &App, args: &[String]) -> Command {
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

fn line(v: serde_json::Value) -> Vec<u8> {
    let mut b = serde_json::to_vec(&v).unwrap_or_default();
    b.push(b'\n');
    b
}

/// `rekit <args>` with progress: the reply is one JSON object per line,
/// `{"line": ...}` for each line rekit prints on stderr as it comes, and
/// `{"result": {ok, stdout, stderr, cancelled}}` at the end. Closing the page stops the run.
pub async fn run_stream(app: Shared, session: String, id: u64, args: Vec<String>) -> Result<Response, ApiError> {
    check_args(&app.cfg.data, &args)?;
    let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
    tokio::spawn(async move {
        let key = (session, id);
        let send = |v| {
            let tx = tx.clone();
            async move { tx.send(line(v)).await.is_ok() }
        };
        let permit = match app.jobs.try_acquire() {
            Ok(p) => p,
            Err(_) => {
                send(json!({ "line": "Waiting for another run to finish (REKIT_MAX_JOBS)…" })).await;
                match app.jobs.acquire().await {
                    Ok(p) => p,
                    Err(_) => return,
                }
            }
        };
        let mut c = command(&app, &args);
        c.env("REKIT_PROGRESS", "1");
        let mut child = match c.spawn() {
            Ok(ch) => ch,
            Err(e) => {
                let err = format!("error: could not run {}: {e}\n", app.cfg.rekit.display());
                send(json!({ "result": Output { ok: false, stdout: String::new(), stderr: err, cancelled: false } })).await;
                return;
            }
        };
        if let Some(pid) = child.id() {
            app.runs.pids.lock().unwrap().insert(key.clone(), pid);
        }
        let mut so = child.stdout.take().unwrap();
        let se = child.stderr.take().unwrap();
        let t_out = tokio::spawn(async move {
            let mut v = Vec::new();
            let _ = so.read_to_end(&mut v).await;
            v
        });
        let mut err = String::new();
        let mut lines = BufReader::new(se).lines();
        let mut gone = false;
        let mut beat = tokio::time::interval(Duration::from_secs(20));
        beat.tick().await;
        loop {
            tokio::select! {
                l = lines.next_line() => match l {
                    Ok(Some(text)) => {
                        let text = text.trim_end().to_string();
                        if text.is_empty() { continue; }
                        if !gone && !send(json!({ "line": text })).await { gone = true; }
                        if err.len() > 256 * 1024 { err.drain(..128 * 1024); }
                        err.push_str(&text);
                        err.push('\n');
                    }
                    _ => break,
                },
                // Keeps proxies from closing a quiet connection during a long run.
                _ = beat.tick() => { if !gone && !send(json!({})).await { gone = true; } }
            }
            if gone {
                // Nobody is watching any more: stop the run.
                if let Some(pid) = child.id() {
                    kill_tree(pid);
                }
            }
        }
        let status = child.wait().await;
        let out = t_out.await.unwrap_or_default();
        app.runs.pids.lock().unwrap().remove(&key);
        let cancelled = app.runs.cancelled.lock().unwrap().remove(&key);
        drop(permit);
        let ok = status.map(|s| s.success()).unwrap_or(false) && !cancelled;
        send(json!({ "result": Output {
            ok,
            stdout: String::from_utf8_lossy(&out).into_owned(),
            stderr: err,
            cancelled,
        } }))
        .await;
    });
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|b| (Ok::<_, std::convert::Infallible>(b), rx))
    });
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-ndjson")
        // Tell proxies not to hold lines back.
        .header("x-accel-buffering", "no")
        .body(Body::from_stream(stream))
        .unwrap())
}

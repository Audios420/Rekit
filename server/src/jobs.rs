//! Runs that belong to the server, not to a browser tab.
//!
//! Long rekit commands (decompile, export, recover) and Automatic runs are
//! "jobs": the server starts them, keeps their progress lines and result,
//! and they carry on when the tab that started them is closed. The page can
//! follow a job live, come back to it later (the Runs list), cancel it, and
//! download what it wrote. Finished jobs are kept for 7 days (jobs.json in
//! the data folder), so a restart or an update doesn't lose the list.

use crate::run::{check_args, command, kill_tree, Output};
use crate::{ApiError, Shared};
use axum::body::Body;
use axum::http::{header, StatusCode};
use axum::response::Response;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

/// Commands that can take minutes: always run as jobs.
pub const LONG: &[&str] = &["decompile", "export", "recover"];

/// Is `rekit <args>` a long run (a job)? `recover --detect` only looks at the file.
pub fn is_long(args: &[String]) -> bool {
    args.first().is_some_and(|c| LONG.contains(&c.as_str())) && !args.iter().any(|a| a == "--detect")
}
const MAX_LINES: usize = 3000;
const KEEP_FINISHED: u64 = 7 * 86400;
const MAX_JOBS: usize = 200;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn base(p: &str) -> &str {
    p.rsplit(['/', '\\']).next().unwrap_or(p)
}

#[derive(Serialize, Deserialize, Clone)]
pub struct FileStat {
    pub path: String,
    pub status: String,
    pub detail: String,
    #[serde(default)]
    pub lines: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Job {
    pub id: u64,
    /// "command" or "automatic".
    pub kind: String,
    pub label: String,
    pub args: Vec<String>,
    /// The program it works on (commands).
    pub file: Option<String>,
    /// Where it wrote its results: an export or recover folder, or Automatic's run folder.
    pub out: Option<String>,
    pub started: u64,
    pub ended: Option<u64>,
    /// running, done, failed, cancelled, interrupted (the server restarted).
    pub state: String,
    /// The last MAX_LINES progress lines; `first` is the number of the first one kept.
    pub lines: VecDeque<String>,
    pub first: u64,
    pub result: Option<Output>,
    /// Automatic: each file's progress.
    pub files: Vec<FileStat>,
    /// AI runs (Clean up, Make it build): tokens and money so far.
    #[serde(default)]
    pub usage: Option<crate::agent_core::Usage>,
    #[serde(skip)]
    pid: Option<u32>,
    #[serde(skip)]
    cancel: bool,
}

pub struct Cell {
    pub id: u64,
    job: Mutex<Job>,
    /// Bumped on every change, for anyone following the job.
    tick: tokio::sync::watch::Sender<u64>,
}

impl Cell {
    fn new(job: Job) -> Arc<Cell> {
        Arc::new(Cell { id: job.id, job: Mutex::new(job), tick: tokio::sync::watch::channel(0).0 })
    }
    fn update(&self, f: impl FnOnce(&mut Job)) {
        f(&mut self.job.lock().unwrap());
        self.tick.send_modify(|n| *n += 1);
    }
    fn push_line(&self, text: String) {
        self.update(|j| {
            j.lines.push_back(text);
            while j.lines.len() > MAX_LINES {
                j.lines.pop_front();
                j.first += 1;
            }
        });
    }
    pub fn snapshot(&self) -> Job {
        self.job.lock().unwrap().clone()
    }
    fn cancelled(&self) -> bool {
        self.job.lock().unwrap().cancel
    }
}

#[derive(Default)]
pub struct Jobs {
    next: AtomicU64, // the last id handed out
    list: Mutex<Vec<Arc<Cell>>>,
    /// The page's own run ids (per session) -> job, so its Cancel button works.
    by_client: Mutex<HashMap<(String, u64), u64>>,
    file: Mutex<Option<std::path::PathBuf>>,
}

impl Jobs {
    /// Load the finished jobs kept from before a restart.
    pub fn load(data: &Path) -> Jobs {
        let path = data.join("jobs.json");
        let mut list: Vec<Job> = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        for j in &mut list {
            if j.state == "running" {
                j.state = "interrupted".into();
                j.ended = Some(j.ended.unwrap_or_else(now));
                j.lines.push_back("The server restarted while this was running.".into());
            }
        }
        let next = list.iter().map(|j| j.id).max().unwrap_or(0);
        Jobs {
            next: AtomicU64::new(next),
            list: Mutex::new(list.into_iter().map(Cell::new).collect()),
            by_client: Mutex::default(),
            file: Mutex::new(Some(path)),
        }
    }

    fn save(&self) {
        let Some(path) = self.file.lock().unwrap().clone() else { return };
        let list: Vec<Job> = self.list.lock().unwrap().iter().map(|c| {
            let mut j = c.snapshot();
            // Keep the file small: the end of the log is what matters later.
            while j.lines.len() > 300 {
                j.lines.pop_front();
                j.first += 1;
            }
            j
        }).collect();
        if let Ok(b) = serde_json::to_vec(&list) {
            let tmp = path.with_extension("json.new");
            if std::fs::write(&tmp, b).is_ok() {
                let _ = std::fs::rename(tmp, path);
            }
        }
    }

    fn add(&self, mut job: Job) -> Arc<Cell> {
        job.id = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        let cell = Cell::new(job);
        let mut list = self.list.lock().unwrap();
        let t = now();
        list.retain(|c| {
            let j = c.job.lock().unwrap();
            j.state == "running" || j.ended.is_none_or(|e| e + KEEP_FINISHED > t)
        });
        while list.len() >= MAX_JOBS {
            match list.iter().position(|c| c.job.lock().unwrap().state != "running") {
                Some(i) => {
                    list.remove(i);
                }
                None => break,
            }
        }
        list.push(cell.clone());
        cell
    }

    pub fn get(&self, id: u64) -> Option<Arc<Cell>> {
        self.list.lock().unwrap().iter().find(|c| c.id == id).cloned()
    }

    pub fn cancel(&self, id: u64) -> bool {
        let Some(c) = self.get(id) else { return false };
        let mut pid = None;
        let mut running = false;
        c.update(|j| {
            running = j.state == "running";
            if running {
                j.cancel = true;
                pid = j.pid;
            }
        });
        if let Some(p) = pid {
            kill_tree(p);
        }
        running
    }

    pub fn cancel_client(&self, session: &str, client_id: u64) -> bool {
        let id = self.by_client.lock().unwrap().get(&(session.to_string(), client_id)).copied();
        id.is_some_and(|id| self.cancel(id))
    }

    pub fn kill_all(&self) {
        for c in self.list.lock().unwrap().iter() {
            if let Some(p) = c.job.lock().unwrap().pid {
                kill_tree(p);
            }
        }
        self.save();
    }

    /// Is a running job using something inside `dir`?
    pub fn busy_with(&self, dir: &Path) -> bool {
        let d = dir.display().to_string();
        let inside = |s: &str| s == d || s.starts_with(&format!("{d}/"));
        self.list.lock().unwrap().iter().any(|c| {
            let j = c.job.lock().unwrap();
            j.state == "running"
                && (j.args.iter().any(|a| inside(a))
                    || j.out.as_deref().is_some_and(inside)
                    || j.files.iter().any(|f| inside(&f.path)))
        })
    }

    /// The Runs list: newest first, without the full logs.
    pub fn list(&self) -> Vec<Value> {
        let mut v: Vec<Value> = self.list.lock().unwrap().iter().map(|c| summary(&c.snapshot())).collect();
        v.reverse();
        v
    }
}

fn summary(j: &Job) -> Value {
    json!({
        "id": j.id, "kind": j.kind, "label": j.label, "file": j.file, "out": j.out,
        "started": j.started, "ended": j.ended, "state": j.state,
        "last": j.lines.back(), "lines": j.first + j.lines.len() as u64,
        "files": j.files.iter().map(|f| json!({"path": f.path, "status": f.status, "detail": f.detail})).collect::<Vec<_>>(),
        "error": j.result.as_ref().filter(|r| !r.ok && !r.cancelled).map(error_of),
        "usage": j.usage,
        "agent": (j.kind == "agent").then(|| json!({ "source": j.args.first(), "mode": j.args.get(1), "model": j.args.get(2) })),
    })
}

/// Lines `from` onwards, and the result once it's finished.
pub fn log(cell: &Cell, from: u64) -> Value {
    let j = cell.snapshot();
    let skip = from.saturating_sub(j.first) as usize;
    let lines: Vec<&String> = j.lines.iter().skip(skip).collect();
    json!({
        "job": summary(&j),
        "from": from.max(j.first),
        "lines": lines,
        "next": j.first + j.lines.len() as u64,
        "result": if j.state == "running" { None } else { j.result.clone() },
    })
}

/// rekit's own words for a failure: {"error": ...} with --json, else "error: ..." lines.
pub fn error_of(r: &Output) -> String {
    if r.cancelled {
        return "cancelled".into();
    }
    if let Ok(v) = serde_json::from_str::<Value>(&r.stdout) {
        if let Some(e) = v.get("error").and_then(Value::as_str) {
            return e.to_string();
        }
    }
    let errs: Vec<&str> = r.stderr.lines().filter_map(|l| l.strip_prefix("error:").map(str::trim)).collect();
    if !errs.is_empty() {
        return errs.join("\n");
    }
    r.stderr.trim().lines().last().or_else(|| r.stdout.trim().lines().last()).unwrap_or("rekit failed").to_string()
}

fn label_for(args: &[String]) -> String {
    let file = args.get(1).map(|f| base(f).to_string()).unwrap_or_default();
    let at = args.iter().position(|a| a == "--at").and_then(|i| args.get(i + 1));
    match args.first().map(String::as_str) {
        Some("export") => format!("Exporting {file}"),
        Some("recover") => format!("Recovering source from {file}"),
        Some("decompile") => match at {
            Some(a) => format!("Decompiling {a} in {file}"),
            None => format!("Decompiling {file}"),
        },
        Some(c) => format!("{c} {file}"),
        None => "rekit".into(),
    }
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    let i = args.iter().position(|a| a == flag)?;
    args.get(i + 1).cloned()
}

/// Run one rekit command as part of `cell`: its stderr lines go to the job's
/// log (and to `on_line`), Cancel stops it.
async fn run_proc(app: &Shared, cell: &Arc<Cell>, args: &[String], mut on_line: impl FnMut(&str)) -> Output {
    if cell.cancelled() {
        return Output { cancelled: true, ..Default::default() };
    }
    let mut c = command(app, args);
    c.env("REKIT_PROGRESS", "1").kill_on_drop(false);
    let mut child = match c.spawn() {
        Ok(ch) => ch,
        Err(e) => {
            return Output { stderr: format!("error: could not run {}: {e}\n", app.cfg.rekit.display()), ..Default::default() }
        }
    };
    cell.update(|j| j.pid = child.id());
    let mut so = child.stdout.take().unwrap();
    let se = child.stderr.take().unwrap();
    let t_out = tokio::spawn(async move {
        let mut v = Vec::new();
        let _ = so.read_to_end(&mut v).await;
        v
    });
    let mut err = String::new();
    let mut lines = BufReader::new(se).lines();
    while let Ok(Some(text)) = lines.next_line().await {
        let text = text.trim_end().to_string();
        if text.is_empty() {
            continue;
        }
        on_line(&text);
        if err.len() > 256 * 1024 {
            err.drain(..128 * 1024);
        }
        err.push_str(&text);
        err.push('\n');
        cell.push_line(text);
    }
    let status = child.wait().await;
    let out = t_out.await.unwrap_or_default();
    cell.update(|j| j.pid = None);
    let cancelled = cell.cancelled();
    Output {
        ok: status.map(|s| s.success()).unwrap_or(false) && !cancelled,
        stdout: String::from_utf8_lossy(&out).into_owned(),
        stderr: err,
        cancelled,
    }
}

async fn wait_turn(app: &Shared, cell: &Arc<Cell>) -> Option<tokio::sync::OwnedSemaphorePermit> {
    match app.jobs.clone().try_acquire_owned() {
        Ok(p) => Some(p),
        Err(_) => {
            cell.push_line("Waiting for another run to finish (REKIT_MAX_JOBS)…".into());
            app.jobs.clone().acquire_owned().await.ok()
        }
    }
}

fn finish(app: &Shared, cell: &Arc<Cell>, result: Output) {
    cell.update(|j| {
        j.state = if result.cancelled { "cancelled" } else if result.ok { "done" } else { "failed" }.into();
        j.ended = Some(now());
        j.result = Some(result);
    });
    app.tasks.save();
}

/// Start `rekit <args>` as a job.
pub fn start_command(app: &Shared, args: Vec<String>) -> Result<Arc<Cell>, String> {
    check_args(&app.cfg.data, &args)?;
    let out = if args.first().map(String::as_str) == Some("export") || args.first().map(String::as_str) == Some("recover") {
        flag_value(&args, "--out")
    } else {
        None
    };
    let cell = app.tasks.add(Job {
        id: 0,
        kind: "command".into(),
        label: label_for(&args),
        args: args.clone(),
        file: args.get(1).filter(|a| a.starts_with('/')).cloned(),
        out,
        started: now(),
        ended: None,
        state: "running".into(),
        lines: VecDeque::new(),
        first: 0,
        result: None,
        files: vec![],
        usage: None,
        pid: None,
        cancel: false,
    });
    let (app2, c2) = (app.clone(), cell.clone());
    tokio::spawn(async move {
        let _permit = wait_turn(&app2, &c2).await;
        let r = run_proc(&app2, &c2, &args, |_| {}).await;
        // Recover says where it wrote the source.
        if let Ok(v) = serde_json::from_str::<Value>(&r.stdout) {
            if let Some(d) = v.get("dir").and_then(Value::as_str) {
                let d = d.to_string();
                c2.update(|j| j.out = Some(d));
            }
        }
        finish(&app2, &c2, r);
    });
    Ok(cell)
}

/// Wait for a job to finish and give its result (the page's plain `rekit` call).
pub async fn wait(cell: &Arc<Cell>) -> Output {
    let mut rx = cell.tick.subscribe();
    loop {
        {
            let j = cell.job.lock().unwrap();
            if j.state != "running" {
                return j.result.clone().unwrap_or_default();
            }
        }
        if rx.changed().await.is_err() {
            return Output::default();
        }
    }
}

fn ndjson(v: Value) -> Vec<u8> {
    let mut b = serde_json::to_vec(&v).unwrap_or_default();
    b.push(b'\n');
    b
}

/// Follow a job as one JSON object per line: {"job": id} first, {"line": ...}
/// for each progress line from `from` on, {"result": ...} at the end. Closing
/// the connection only stops the following; the job keeps running.
pub fn follow(cell: Arc<Cell>, from: u64) -> Response {
    let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
    tokio::spawn(async move {
        let mut changes = cell.tick.subscribe();
        let mut next = from;
        if tx.send(ndjson(json!({ "job": cell.id }))).await.is_err() {
            return;
        }
        loop {
            let (new, done, result) = {
                let j = cell.job.lock().unwrap();
                let skip = next.saturating_sub(j.first) as usize;
                let new: Vec<String> = j.lines.iter().skip(skip).cloned().collect();
                next = j.first + j.lines.len() as u64;
                (new, j.state != "running", j.result.clone())
            };
            for l in new {
                if tx.send(ndjson(json!({ "line": l }))).await.is_err() {
                    return;
                }
            }
            if done {
                let _ = tx.send(ndjson(json!({ "result": result.unwrap_or_default() }))).await;
                return;
            }
            // Keeps proxies from closing a quiet connection during a long run.
            match tokio::time::timeout(Duration::from_secs(20), changes.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return,
                Err(_) => {
                    if tx.send(ndjson(json!({}))).await.is_err() {
                        return;
                    }
                }
            }
        }
    });
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|b| (Ok::<_, std::convert::Infallible>(b), rx))
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-ndjson")
        .header("x-accel-buffering", "no")
        .body(Body::from_stream(stream))
        .unwrap()
}

/// The page's streamed run (rekit_stream): a job, followed.
pub fn stream(app: &Shared, session: &str, client_id: u64, args: Vec<String>) -> Result<Response, ApiError> {
    let cell = start_client(app, session, Some(client_id), args)?;
    Ok(follow(cell, 0))
}

/// A job the page started with its own run id (so its Cancel button works).
pub fn start_client(app: &Shared, session: &str, client_id: Option<u64>, args: Vec<String>) -> Result<Arc<Cell>, String> {
    let cell = start_command(app, args)?;
    if let Some(id) = client_id {
        app.tasks.by_client.lock().unwrap().insert((session.to_string(), id), cell.id);
    }
    Ok(cell)
}

// ------------------------------------------------------------ Automatic

#[derive(Deserialize)]
pub struct AutoRequest {
    pub files: Vec<String>,
    /// info, functions, strings, export, report
    pub steps: Vec<String>,
    /// The window's --with / tool options, for native code and for .NET.
    #[serde(default)]
    pub native_args: Vec<String>,
    #[serde(default)]
    pub tool_args: Vec<String>,
}

fn parse_json(r: &Output) -> Result<Value, String> {
    if r.cancelled {
        return Err("stopped".into());
    }
    if !r.ok {
        return Err(error_of(r));
    }
    serde_json::from_str(&r.stdout).map_err(|_| "rekit gave output that is not JSON".to_string())
}

/// Automatic on the server: the same steps and report as the window's
/// Automatic, so it finishes even if nobody is watching.
pub fn start_automatic(app: &Shared, req: AutoRequest) -> Result<Arc<Cell>, String> {
    if req.files.is_empty() || req.files.len() > 500 {
        return Err("add between 1 and 500 files".into());
    }
    for f in &req.files {
        check_args(&app.cfg.data, &["info".to_string(), f.clone()])?;
    }
    for extra in [&req.native_args, &req.tool_args] {
        let mut a = vec!["export".to_string()];
        a.extend(extra.iter().cloned());
        check_args(&app.cfg.data, &a)?;
    }
    let dir = crate::files::new_run_dir_auto(app)?;
    let cell = app.tasks.add(Job {
        id: 0,
        kind: "automatic".into(),
        label: format!("Automatic: {} file{}", req.files.len(), if req.files.len() == 1 { "" } else { "s" }),
        args: vec![],
        file: None,
        out: Some(dir.clone()),
        started: now(),
        ended: None,
        state: "running".into(),
        lines: VecDeque::new(),
        first: 0,
        result: None,
        files: req.files.iter().map(|p| FileStat { path: p.clone(), status: "queued".into(), detail: String::new(), lines: vec![] }).collect(),
        usage: None,
        pid: None,
        cancel: false,
    });
    let (app2, c2) = (app.clone(), cell.clone());
    tokio::spawn(async move {
        let _permit = wait_turn(&app2, &c2).await;
        run_automatic(&app2, &c2, &req, &dir).await;
        let cancelled = c2.cancelled();
        let any_failed = c2.snapshot().files.iter().any(|f| f.status == "failed");
        finish(&app2, &c2, Output { ok: !cancelled && !any_failed, cancelled, ..Default::default() });
    });
    Ok(cell)
}

fn is_zip(path: &str) -> bool {
    path.to_ascii_lowercase().ends_with(".zip")
}

/// Files that may be an installer or archive: rekit looks inside to tell.
fn maybe_archive(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    [".exe", ".7z", ".rar", ".cab", ".msi", ".lzh", ".lha", ".arj"].iter().any(|e| p.ends_with(e))
}

/// Unpack each .zip, installer and archive in the list (`rekit unzip`, into
/// the run folder) and put the programs it holds in the list right after it.
/// Its own row says what came out, or what was inside when there were no
/// programs. Programs that turn out not to be installers stay as they are.
async fn expand_zips(app: &Shared, cell: &Arc<Cell>, dir: &str) {
    let mut i = 0;
    while i < cell.snapshot().files.len() {
        let path = cell.snapshot().files[i].path.clone();
        let zip = is_zip(&path);
        if !(zip || maybe_archive(&path)) || cell.cancelled() {
            i += 1;
            continue;
        }
        cell.update(|j| {
            j.files[i].status = "running".into();
            j.files[i].detail = if zip { "Unzipping…" } else { "Looking inside…" }.into();
        });
        let stem = base(&path).rsplit_once('.').map(|(s, _)| s).filter(|s| !s.is_empty()).unwrap_or("zip");
        let out = format!("{dir}/{stem}-unzipped");
        let mut a: Vec<String> = vec!["unzip".into(), path.clone(), "--out".into(), out, "--json".into()];
        if !zip {
            a.push("--if-archive".into());
        }
        let r = parse_json(&run_proc(app, cell, &a, |_| {}).await);
        if let Ok(v) = &r {
            if v["archive"].as_bool() == Some(false) {
                // An ordinary program: analyze it like any other.
                cell.update(|j| {
                    j.files[i].status = "queued".into();
                    j.files[i].detail = String::new();
                });
                i += 1;
                continue;
            }
        }
        let (status, detail, programs) = match r {
            Ok(v) => {
                let summary = v["summary"].as_str().unwrap_or("").to_string();
                let progs: Vec<String> = v["programs"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|p| p["path"].as_str().map(String::from)).collect())
                    .unwrap_or_default();
                let status = if progs.is_empty() { "failed" } else { "done" };
                (status, if zip { format!("zip: {summary}") } else { summary }, progs)
            }
            Err(e) => ("failed", format!("{}: {e}", if zip { "unzip" } else { "unpack" }), vec![]),
        };
        cell.push_line(format!("{}: {detail}", base(&path)));
        let n = programs.len();
        cell.update(|j| {
            let f = &mut j.files[i];
            f.status = status.into();
            f.detail = detail.clone();
            f.lines = vec![format!("- **{}:** {}", if zip { "Unzipped" } else { "Unpacked" }, detail.trim_start_matches("zip: "))];
            for (k, p) in programs.iter().enumerate() {
                j.files.insert(i + 1 + k, FileStat { path: p.clone(), status: "queued".into(), detail: String::new(), lines: vec![] });
            }
        });
        i += 1 + n;
    }
}

async fn run_automatic(app: &Shared, cell: &Arc<Cell>, req: &AutoRequest, dir: &str) {
    let on = |s: &str| req.steps.iter().any(|x| x == s);
    let set = |i: usize, f: &dyn Fn(&mut FileStat)| cell.update(|j| f(&mut j.files[i]));
    expand_zips(app, cell, dir).await;
    let files: Vec<FileStat> = cell.snapshot().files;
    for (i, path) in files.iter().map(|f| &f.path).enumerate() {
        if files[i].status != "queued" {
            continue;
        }
        if cell.cancelled() {
            set(i, &|f| f.status = "stopped".into());
            continue;
        }
        set(i, &|f| f.status = "running".into());
        cell.push_line(format!("{}: started", base(path)));
        let mut facts: Vec<String> = vec![];
        let mut lines: Vec<String> = vec![];
        let mut failed = false;
        let json_run = |args: Vec<&str>| {
            let mut a: Vec<String> = args.into_iter().map(String::from).collect();
            a.push("--json".into());
            async move { parse_json(&run_proc(app, cell, &a, |_| {}).await) }
        };
        let detail = |i: usize, s: &str| {
            let s = s.to_string();
            cell.update(|j| j.files[i].detail = s);
        };
        // Identify
        let mut info: Option<Value> = None;
        if on("info") {
            detail(i, "Identify…");
            match json_run(vec!["info", path]).await {
                Ok(v) => {
                    let notes: Vec<String> = v["notes"].as_array().map(|a| a.iter().filter_map(|n| n.as_str().map(String::from)).collect()).unwrap_or_default();
                    let kind = if notes.iter().any(|n| n.to_lowercase().contains(".net")) { ".NET" } else { "native" };
                    let (fmt, arch) = (v["format"].as_str().unwrap_or("?"), v["arch"].as_str().unwrap_or("?"));
                    facts.push(format!("{fmt} {arch} {kind}"));
                    lines.push(format!(
                        "- **Identify:** {fmt} {arch}, {kind}; entry {}; {}",
                        v["entry"].as_str().unwrap_or("–"),
                        if notes.is_empty() { "no build hints".to_string() } else { notes.join("; ") }
                    ));
                    info = Some(v);
                }
                Err(e) => {
                    facts.push(format!("info: {e}"));
                    lines.push(format!("- **info** failed: {e}"));
                    failed = true;
                }
            }
        } else {
            info = json_run(vec!["info", path]).await.ok();
        }
        let dotnet = info
            .as_ref()
            .and_then(|v| v["notes"].as_array())
            .is_some_and(|a| a.iter().any(|n| n.as_str().is_some_and(|s| s.to_lowercase().contains(".net"))));
        if on("functions") && !failed && !cell.cancelled() {
            detail(i, "Find functions…");
            if dotnet {
                lines.push("- **Functions:** .NET bytecode, see the C# export.".into());
            } else {
                match json_run(vec!["functions", path, "--limit", "1000000"]).await {
                    Ok(v) => {
                        let fns = v.as_array().cloned().unwrap_or_default();
                        let named = fns
                            .iter()
                            .filter(|f| f["name"].as_str().is_some_and(|n| !n.starts_with("sub_") && !n.starts_with("FUN_")))
                            .count();
                        facts.push(format!("{} functions", fns.len()));
                        lines.push(format!("- **Functions:** {} ({named} with names)", fns.len()));
                    }
                    Err(e) => {
                        facts.push(format!("functions: {e}"));
                        lines.push(format!("- **functions** failed: {e}"));
                    }
                }
            }
        }
        if on("strings") && !failed && !cell.cancelled() {
            detail(i, "Strings and imports…");
            let s = json_run(vec!["strings", path, "--min", "5", "--limit", "1000000"]).await;
            let im = json_run(vec!["imports", path, "--limit", "1000000"]).await;
            match (s, im) {
                (Ok(s), Ok(im)) => {
                    let s = s.as_array().map_or(0, Vec::len);
                    let imports = im.as_array().cloned().unwrap_or_default();
                    let mut libs: Vec<String> = vec![];
                    for x in &imports {
                        if let Some(l) = x["library"].as_str().filter(|l| !l.is_empty()) {
                            if !libs.iter().any(|y| y == l) {
                                libs.push(l.to_string());
                            }
                        }
                    }
                    facts.push(format!("{s} strings"));
                    lines.push(format!(
                        "- **Strings:** {s}; **imports:** {} from {}",
                        imports.len(),
                        if libs.is_empty() { "no libraries".to_string() } else { libs.join(", ") }
                    ));
                }
                (Err(e), _) | (_, Err(e)) => {
                    facts.push(format!("strings: {e}"));
                    lines.push(format!("- **strings** failed: {e}"));
                }
            }
        }
        if on("export") && !failed && !cell.cancelled() {
            let stem = base(path).rsplit_once('.').map(|(s, _)| s).filter(|s| !s.is_empty()).unwrap_or(base(path));
            let out = format!("{dir}/{stem}-src");
            let mut a = vec!["export".to_string(), path.clone(), "--out".into(), out.clone(), "--json".into()];
            a.extend(if dotnet { req.tool_args.clone() } else { req.native_args.clone() });
            detail(i, "Export source…");
            let r = run_proc(app, cell, &a, |t| {
                let t = format!("Export source: {t}");
                cell.update(|j| j.files[i].detail = t);
            })
            .await;
            match parse_json(&r) {
                Ok(j) => {
                    let line = if j["language"] == "csharp" {
                        "C# project".to_string()
                    } else {
                        format!("{} functions, {} compile", j["functions"], j["compile"].as_u64().map_or("?".into(), |c| c.to_string()))
                    };
                    facts.push(line.clone());
                    lines.push(format!("- **Source:** {line} → `{out}`"));
                }
                Err(e) => {
                    facts.push(format!("export: {e}"));
                    lines.push(format!("- **export** failed: {e}"));
                }
            }
        }
        let status = if cell.cancelled() { "stopped" } else if failed { "failed" } else { "done" };
        let d = facts.join(" · ");
        cell.push_line(format!("{}: {status}{}", base(path), if d.is_empty() { String::new() } else { format!(" ({d})") }));
        cell.update(|j| {
            let f = &mut j.files[i];
            f.status = status.into();
            f.detail = d.clone();
            f.lines = lines.clone();
        });
    }
    if on("report") {
        let j = cell.snapshot();
        let stamp = Path::new(dir).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let mut md = format!("# rekit Automatic run {stamp}\n\n| File | Result |\n|---|---|\n");
        for f in &j.files {
            md += &format!("| {} | {}: {} |\n", base(&f.path), f.status, f.detail.replace('|', "/"));
        }
        for f in &j.files {
            let body = if f.lines.is_empty() { "- not run".to_string() } else { f.lines.join("\n") };
            md += &format!("\n## {}\n\n`{}`\n\n{body}\n", base(&f.path), f.path);
        }
        let _ = std::fs::write(Path::new(dir).join("summary.md"), md);
        cell.push_line("Wrote summary.md".into());
    }
}

// ------------------------------------------------------------ AI runs

/// A folder an AI run may work from: inside the data folder, below one of its
/// top folders (the copy goes next to it, so its parent must be ours too).
pub fn agent_dir(app: &Shared, dir: &str) -> Result<std::path::PathBuf, String> {
    let p = Path::new(dir);
    if !crate::run::inside(&app.cfg.data, p) || !p.is_dir() {
        return Err("pick a source folder on this server (an export or a recovered source folder)".into());
    }
    let real = p.canonicalize().map_err(|e| e.to_string())?;
    let depth = real.strip_prefix(&app.cfg.data).map(|r| r.components().count()).unwrap_or(0);
    let top = real.strip_prefix(&app.cfg.data).ok().and_then(|r| r.components().next()).map(|c| c.as_os_str().to_string_lossy().into_owned());
    if depth < 2 || !matches!(top.as_deref(), Some("files" | "runs" | "out")) {
        return Err("pick a source folder inside your files, runs or results".into());
    }
    Ok(real)
}

/// Clean up or Make it build as a job: it keeps going after the tab closes,
/// shows in Runs with what it has cost so far, and Cancel stops it.
pub fn start_agent(app: &Shared, dir: std::path::PathBuf, opts: crate::agent_core::AgentOptions) -> Result<Arc<Cell>, String> {
    let (chain, skipped) = crate::keys::chain(app, &opts.start);
    let first = chain.first().ok_or_else(|| {
        let why = if skipped.is_empty() { String::new() } else { format!(" ({})", skipped.join("; ")) };
        format!("No AI agent is ready. Add an API key or an agent in Settings › AI.{why}")
    })?;
    let what = match (opts.resume, opts.mode.as_str()) {
        (true, _) => "Resume",
        (_, "build") => "Make it build",
        _ => "Clean up",
    };
    let who = first.provider.name.clone();
    let model = first.provider.model.clone();
    let cell = app.tasks.add(Job {
        id: 0,
        kind: "agent".into(),
        label: format!("{what} with {who}: {}", base(&dir.display().to_string())),
        args: vec![dir.display().to_string(), opts.mode.clone(), model],
        file: None,
        out: None,
        started: now(),
        ended: None,
        state: "running".into(),
        lines: VecDeque::new(),
        first: 0,
        result: None,
        files: vec![],
        usage: None,
        pid: None,
        cancel: false,
    });
    let (app2, c2) = (app.clone(), cell.clone());
    tokio::spawn(async move {
        let _permit = wait_turn(&app2, &c2).await;
        let c3 = c2.clone();
        let cancelled = move || c3.cancelled();
        let c4 = c2.clone();
        let event = move |e: crate::agent_core::Event| match e {
            crate::agent_core::Event::Line { text } => {
                // The copy's folder is where the results are: Download in Runs.
                if let Some(d) = text.strip_prefix("Working on a copy: ") {
                    let d = d.to_string();
                    c4.update(|j| j.out = Some(d));
                }
                c4.push_line(text)
            }
            crate::agent_core::Event::Usage { usage } => c4.update(|j| j.usage = Some(usage)),
        };
        let ctl = crate::agent_core::Control { cancelled: &cancelled, event: &event };
        let r = crate::agent_core::run(&chain, &skipped, &dir, &opts, &ctl).await;
        let out = match r {
            Ok(o) => {
                c2.update(|j| {
                    j.out = Some(o.dir.clone());
                    j.usage = Some(o.usage.clone());
                });
                Output {
                    ok: o.error.is_none() && o.stopped != "cancelled",
                    cancelled: o.stopped == "cancelled",
                    stdout: serde_json::to_string(&o).unwrap_or_default(),
                    stderr: o.error.map(|e| format!("error: {e}\n")).unwrap_or_default(),
                }
            }
            Err(e) => {
                c2.push_line(format!("error: {e}"));
                Output { ok: false, cancelled: false, stdout: json!({ "error": e }).to_string(), stderr: String::new() }
            }
        };
        finish(&app2, &c2, out);
    });
    Ok(cell)
}

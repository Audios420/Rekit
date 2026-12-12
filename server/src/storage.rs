//! The Files page: what's kept on the server, and cleaning it up.
//!
//! Everything people make lives in one folder per upload / export / run,
//! directly under <data>/files, <data>/out and <data>/runs. The page lists
//! those folders, and can delete one. Folders nobody has touched for
//! REKIT_KEEP_DAYS days (default 30, 0 = keep forever) are deleted hourly.

use crate::App;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The places that hold people's folders, and what the page calls them.
pub const AREAS: &[(&str, &str)] = &[("files", "upload"), ("out", "export"), ("runs", "automatic")];

#[derive(Serialize)]
pub struct Item {
    /// Full path on the server (what the window uses to open or download it).
    path: String,
    kind: &'static str,
    /// The folder's name, e.g. 20261212-214930-ab12cd.
    folder: String,
    /// What's inside at the top: file names, results first-level folders.
    entries: Vec<Entry>,
    size: u64,
    files: u64,
    /// Last change anywhere inside, Unix seconds.
    modified: u64,
    /// When auto-cleanup will delete it (Unix seconds), if it's on.
    expires: Option<u64>,
}

#[derive(Serialize)]
pub struct Entry {
    name: String,
    path: String,
    dir: bool,
    size: u64,
}

#[derive(Serialize)]
pub struct Listing {
    items: Vec<Item>,
    total: u64,
    keep_days: u64,
}

pub fn keep_days() -> u64 {
    std::env::var("REKIT_KEEP_DAYS").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(30)
}

fn secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// (bytes, files, newest change) for everything under `p`. Links aren't followed.
fn measure(p: &Path) -> (u64, u64, u64) {
    let (mut size, mut files, mut newest) = (0u64, 0u64, 0u64);
    let mut stack = vec![p.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        if let Ok(m) = std::fs::symlink_metadata(&d) {
            newest = newest.max(m.modified().map(secs).unwrap_or(0));
        }
        for e in rd.flatten() {
            let Ok(m) = e.metadata() else { continue };
            newest = newest.max(m.modified().map(secs).unwrap_or(0));
            if m.is_dir() {
                stack.push(e.path());
            } else if m.is_file() {
                size += m.len();
                files += 1;
            }
        }
    }
    (size, files, newest)
}

pub fn list(app: &App) -> Listing {
    let keep = keep_days();
    let mut items = Vec::new();
    for (area, kind) in AREAS {
        let Ok(rd) = std::fs::read_dir(app.cfg.data.join(area)) else { continue };
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            if !ft.is_dir() {
                continue;
            }
            let p = e.path();
            let (size, files, modified) = measure(&p);
            let mut entries: Vec<Entry> = std::fs::read_dir(&p)
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|c| {
                    let m = c.metadata().ok()?;
                    let name = c.file_name().to_string_lossy().into_owned();
                    // Rekit's own notes file travels with its program; not shown on its own.
                    if name.ends_with(".rekit.json") || name.starts_with('.') {
                        return None;
                    }
                    let size = if m.is_dir() { measure(&c.path()).0 } else { m.len() };
                    Some(Entry { name, path: c.path().display().to_string(), dir: m.is_dir(), size })
                })
                .collect();
            entries.sort_by(|a, b| a.dir.cmp(&b.dir).then(a.name.cmp(&b.name)));
            entries.truncate(50);
            items.push(Item {
                path: p.display().to_string(),
                kind,
                folder: e.file_name().to_string_lossy().into_owned(),
                entries,
                size,
                files,
                modified,
                expires: (keep > 0).then(|| modified + keep * 86400),
            });
        }
    }
    items.sort_by_key(|i| std::cmp::Reverse(i.modified));
    let total = items.iter().map(|i| i.size).sum();
    Listing { items, total, keep_days: keep }
}

/// The folder `path` names, if it is one of the people's folders (directly under files/, out/ or runs/).
fn own_folder(app: &App, path: &str) -> Option<PathBuf> {
    let p = PathBuf::from(path);
    let parent = p.parent()?;
    let ok_parent = AREAS.iter().any(|(a, _)| parent == app.cfg.data.join(a));
    let meta = std::fs::symlink_metadata(&p).ok()?;
    (ok_parent && meta.is_dir() && !p.file_name()?.to_string_lossy().starts_with('.')).then_some(p)
}

pub fn delete(app: &App, path: &str) -> Result<(), String> {
    let p = own_folder(app, path).ok_or("That isn't one of the folders on the Files page.")?;
    if app.tasks.busy_with(&p) {
        return Err("Something is still running on this. Cancel it first.".into());
    }
    std::fs::remove_dir_all(&p).map_err(|e| format!("Couldn't delete it: {e}"))
}

/// Delete folders untouched for longer than REKIT_KEEP_DAYS, and old temp files.
pub fn clean(app: &App) -> usize {
    let now = secs(SystemTime::now());
    let mut gone = 0;
    let keep = keep_days();
    if keep > 0 {
        for (area, _) in AREAS {
            let Ok(rd) = std::fs::read_dir(app.cfg.data.join(area)) else { continue };
            for e in rd.flatten() {
                let p = e.path();
                if !e.file_type().map(|t| t.is_dir()).unwrap_or(false) || app.tasks.busy_with(&p) {
                    continue;
                }
                let (_, _, modified) = measure(&p);
                if modified + keep * 86400 < now && std::fs::remove_dir_all(&p).is_ok() {
                    gone += 1;
                }
            }
        }
    }
    // Leftover download zips and rekit's temp files: a day is plenty.
    if let Ok(rd) = std::fs::read_dir(app.cfg.data.join("tmp")) {
        for e in rd.flatten() {
            let old = e.metadata().and_then(|m| m.modified()).map(|t| secs(t) + 86400 < now).unwrap_or(false);
            if old {
                let p = e.path();
                let _ = if p.is_dir() { std::fs::remove_dir_all(&p) } else { std::fs::remove_file(&p) };
            }
        }
    }
    gone
}

/// Run `clean` now and then every hour.
pub fn start_cleaner(app: crate::Shared) {
    tokio::spawn(async move {
        loop {
            let a = app.clone();
            if let Ok(n) = tokio::task::spawn_blocking(move || clean(&a)).await {
                if n > 0 {
                    eprintln!("cleanup: deleted {n} folder(s) older than {} days", keep_days());
                }
            }
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
}

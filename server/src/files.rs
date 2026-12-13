//! Files in and out: uploads go to <data>/files, Automatic's runs to
//! <data>/runs, exports to <data>/out. Downloads are only from the data
//! folder, and a folder downloads as a .zip.

use crate::auth::{random_hex, SignedIn};
use crate::run::inside;
use crate::{ApiError, App, Shared};
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::Response;
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::json;
use std::io::Write;
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;

/// A file name that is safe on the server: no folders, no odd characters.
pub fn safe_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    let mut s: String = base
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || "._-+() ".contains(c) { c } else { '_' })
        .collect();
    s = s.trim().trim_start_matches('.').to_string();
    if s.len() > 120 {
        let ext = Path::new(&s).extension().map(|e| e.to_string_lossy().into_owned()).unwrap_or_default();
        let keep = 120usize.saturating_sub(ext.len() + 1);
        s = format!("{}.{ext}", &s[..keep]);
    }
    if s.is_empty() || s == "." {
        "upload.bin".into()
    } else {
        s
    }
}

fn stamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Days since 1970 to a calendar date (UTC), for folder names people can sort.
    let days = (secs / 86400) as i64;
    let (y, m, d) = civil(days);
    let t = secs % 86400;
    format!("{y:04}{m:02}{d:02}-{:02}{:02}{:02}", t / 3600, t / 60 % 60, t % 60)
}

fn civil(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn new_dir(parent: &Path) -> Result<PathBuf, String> {
    let dir = parent.join(format!("{}-{}", stamp(), random_hex(3)));
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(dir)
}

#[derive(Deserialize)]
pub struct UploadQuery {
    name: String,
    /// Put this file in the same folder as an earlier upload (several files at once).
    dir: Option<String>,
}

/// POST /api/upload?name=game.exe with the file as the body. Answers {"path": ...}.
pub async fn upload(
    State(app): State<Shared>,
    _user: SignedIn,
    Query(q): Query<UploadQuery>,
    body: Body,
) -> Result<Response, ApiError> {
    let files = app.cfg.data.join("files");
    let dir = match q.dir.as_deref().filter(|d| !d.is_empty()) {
        Some(d) => {
            let p = PathBuf::from(d);
            // Only a folder an earlier upload made: directly inside files/.
            if p.parent() != Some(files.as_path()) || !p.is_dir() || !inside(&app.cfg.data, &p) {
                return Err("that upload folder isn't one of rekit's".into());
            }
            p
        }
        None => new_dir(&files)?,
    };
    let path = dir.join(safe_name(&q.name));
    let mut f = tokio::fs::File::create(&path).await.map_err(|e| format!("could not save the upload: {e}"))?;
    let mut size: u64 = 0;
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = match chunk {
            Ok(c) => c,
            Err(e) => {
                drop(f);
                let _ = tokio::fs::remove_file(&path).await;
                return Err(format!("upload stopped: {e}").into());
            }
        };
        size += chunk.len() as u64;
        if size > app.cfg.max_upload {
            drop(f);
            let _ = tokio::fs::remove_file(&path).await;
            return Err(ApiError(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("That file is bigger than the {} MB limit (REKIT_MAX_UPLOAD_MB).", app.cfg.max_upload / 1024 / 1024),
            ));
        }
        f.write_all(&chunk).await.map_err(|e| format!("could not save the upload: {e}"))?;
    }
    f.flush().await.map_err(|e| e.to_string())?;
    Ok(axum::Json(json!({ "path": path.display().to_string(), "size": size })).into_response())
}

use axum::response::IntoResponse;

/// A new folder for one Automatic run: <data>/runs/<stamp>.
pub fn new_run_dir(app: &App, stamp: &str) -> Result<String, String> {
    if stamp.is_empty() || stamp.len() > 80 || !stamp.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err("bad run name".into());
    }
    let dir = app.cfg.data.join("runs").join(stamp);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(dir.display().to_string())
}

/// A new folder for a server-side Automatic run: <data>/runs/<stamp>-<random>.
pub fn new_run_dir_auto(app: &App) -> Result<String, String> {
    Ok(new_dir(&app.cfg.data.join("runs"))?.display().to_string())
}

/// A new folder for an export or a recover the page asked to put somewhere ("Choose folder").
pub fn new_out_dir(app: &App) -> Result<String, String> {
    Ok(new_dir(&app.cfg.data.join("out"))?.display().to_string())
}

/// Write a report file, only inside the runs folder.
pub fn write_report(app: &App, path: &str, text: &str) -> Result<(), String> {
    let p = Path::new(path);
    let root = app.cfg.data.join("runs");
    if !inside(&root, p) || p.extension().and_then(|e| e.to_str()) != Some("md") || !p.parent().is_some_and(Path::is_dir) {
        return Err("reports go in the runs folder, as .md".into());
    }
    // inside() resolves links that point somewhere that exists; a link to a
    // missing file would still be followed by the write and create it outside.
    if std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err("reports go in the runs folder, as .md".into());
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        // And never follow a link put there between the check and the open.
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    use std::io::Write;
    let mut f = opts.open(p).map_err(|e| e.to_string())?;
    f.write_all(text.as_bytes()).map_err(|e| e.to_string())
}

#[derive(Deserialize)]
pub struct DownloadQuery {
    path: String,
}

fn attachment(name: &str) -> String {
    let ascii: String = name.chars().map(|c| if c.is_ascii_graphic() && c != '"' && c != '\\' { c } else { '_' }).collect();
    format!("attachment; filename=\"{ascii}\"")
}

/// Zip a folder (links are skipped) into `dest`.
fn zip_dir(dir: &Path, dest: &Path) -> Result<(), String> {
    let file = std::fs::File::create(dest).map_err(|e| e.to_string())?;
    let mut zip = zip::ZipWriter::new(std::io::BufWriter::new(file));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .large_file(true);
    let top = dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "rekit".into());
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&d).map_err(|e| e.to_string())?.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            let ft = match e.file_type() {
                Ok(t) => t,
                Err(_) => continue,
            };
            let rel = p.strip_prefix(dir).map_err(|e| e.to_string())?.to_string_lossy().replace('\\', "/");
            let name = format!("{top}/{rel}");
            if ft.is_dir() {
                zip.add_directory(name, opts).map_err(|e| e.to_string())?;
                stack.push(p);
            } else if ft.is_file() {
                zip.start_file(name, opts).map_err(|e| e.to_string())?;
                let mut f = std::fs::File::open(&p).map_err(|e| e.to_string())?;
                std::io::copy(&mut f, &mut zip).map_err(|e| e.to_string())?;
            }
        }
    }
    zip.finish().map_err(|e| e.to_string())?.flush().map_err(|e| e.to_string())
}

/// GET /api/download?path=...: a file as it is, a folder as <name>.zip.
pub async fn download(
    State(app): State<Shared>,
    _user: SignedIn,
    Query(q): Query<DownloadQuery>,
) -> Result<Response, ApiError> {
    let p = PathBuf::from(&q.path);
    if !inside(&app.cfg.data, &p) || !p.exists() {
        return Err(ApiError(StatusCode::NOT_FOUND, "no such file in rekit's data folder".into()));
    }
    let real = p.canonicalize().map_err(|e| e.to_string())?;
    // The API key folder is never handed out.
    if real.starts_with(app.cfg.data.join("secrets")) {
        return Err(ApiError(StatusCode::NOT_FOUND, "no such file in rekit's data folder".into()));
    }
    let name = real.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "rekit".into());
    let (file, name) = if real.is_dir() {
        let tmp = app.cfg.data.join("tmp").join(format!("download-{}.zip", random_hex(8)));
        let (src, dest) = (real.clone(), tmp.clone());
        tokio::task::spawn_blocking(move || zip_dir(&src, &dest))
            .await
            .map_err(|e| e.to_string())??;
        let f = tokio::fs::File::open(&tmp).await.map_err(|e| e.to_string())?;
        // Open files stay readable after they're removed, so the temp zip cleans itself up.
        let _ = tokio::fs::remove_file(&tmp).await;
        (f, format!("{name}.zip"))
    } else {
        (tokio::fs::File::open(&real).await.map_err(|e| e.to_string())?, name)
    };
    let len = file.metadata().await.map(|m| m.len()).unwrap_or(0);
    Ok(Response::builder()
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, len)
        .header(header::CONTENT_DISPOSITION, attachment(&name))
        .body(Body::from_stream(tokio_util::io::ReaderStream::new(file)))
        .unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_made_safe() {
        assert_eq!(safe_name("game.exe"), "game.exe");
        assert_eq!(safe_name("../../etc/passwd"), "passwd");
        assert_eq!(safe_name(r"C:\Games\My Game.exe"), "My Game.exe");
        assert_eq!(safe_name(".bashrc"), "bashrc");
        assert_eq!(safe_name(""), "upload.bin");
        assert_eq!(safe_name(".."), "upload.bin");
        assert_eq!(safe_name("a;b|c$d.dll"), "a_b_c_d.dll");
        assert!(safe_name(&format!("{}.exe", "x".repeat(300))).ends_with(".exe"));
        assert!(safe_name(&format!("{}.exe", "x".repeat(300))).len() <= 121);
    }

    #[test]
    fn dates() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(20434), (2025, 12, 12));
    }
}

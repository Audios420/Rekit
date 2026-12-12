//! rekit-web: the rekit window in a web browser, for running rekit on a server (a VPS).
//!
//! It serves the same screens as the desktop window (desktop/ui) plus a small
//! shim (web/web.js) that stands in for the desktop app's Rust side, and an
//! HTTP API that does what the desktop app does: run rekit's own analysis
//! commands, stream their progress, store the Anthropic key, ask Claude.
//!
//! What's different on a server:
//! - A password is required. Nothing but the sign-in page works without it.
//! - Files are uploaded to the server's data folder, and rekit only ever reads
//!   or writes inside that folder. Results are downloaded (a folder as .zip).
//! - HTTPS is done by a reverse proxy in front (Caddy in the Docker setup);
//!   this program listens on localhost or a private Docker network.
//!
//! Settings come from environment variables; see `rekit-web --help`.

#[path = "../../desktop/src/ai_core.rs"]
mod ai_core;
mod auth;
mod files;
mod keys;
mod run;
mod updates;

use axum::body::Body;
use axum::extract::{Path as UrlPath, State};
use axum::http::{header, HeaderMap, HeaderValue, Response, StatusCode};
use axum::response::{IntoResponse, Redirect};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub struct Config {
    /// Everything rekit reads and writes: uploads, results, caches, the API key.
    pub data: PathBuf,
    /// The rekit program.
    pub rekit: PathBuf,
    /// None only with REKIT_NO_AUTH=1 on a localhost address.
    pub password: Option<String>,
    /// Mark the sign-in cookie Secure (HTTPS only). Browsers also accept it on http://localhost.
    pub secure_cookie: bool,
    /// Take the visitor's address from X-Forwarded-For (set when behind Caddy).
    pub trust_proxy: bool,
    pub max_upload: u64,
}

pub struct App {
    pub cfg: Config,
    pub sessions: auth::Sessions,
    pub runs: run::Runs,
    pub jobs: tokio::sync::Semaphore,
    pub index: String,
}

pub type Shared = Arc<App>;

/// An error the page shows as-is (the shim turns it into a rejected invoke).
pub struct ApiError(pub StatusCode, pub String);

impl IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<String> for ApiError {
    fn from(s: String) -> Self {
        ApiError(StatusCode::BAD_REQUEST, s)
    }
}

impl From<&str> for ApiError {
    fn from(s: &str) -> Self {
        ApiError(StatusCode::BAD_REQUEST, s.to_string())
    }
}

// ------------------------------------------------------------ the pages

const UI_INDEX: &str = include_str!("../../desktop/ui/index.html");

/// (path, content type, body): the window's files and the web shim.
const STATIC: &[(&str, &str, &str)] = &[
    ("app.css", "text/css; charset=utf-8", include_str!("../../desktop/ui/app.css")),
    ("app.js", "text/javascript; charset=utf-8", include_str!("../../desktop/ui/app.js")),
    ("graph.js", "text/javascript; charset=utf-8", include_str!("../../desktop/ui/graph.js")),
    ("onboard.js", "text/javascript; charset=utf-8", include_str!("../../desktop/ui/onboard.js")),
    ("web.js", "text/javascript; charset=utf-8", include_str!("../web/web.js")),
    ("web.css", "text/css; charset=utf-8", include_str!("../web/web.css")),
    ("login.js", "text/javascript; charset=utf-8", include_str!("../web/login.js")),
];
const LOGIN: &str = include_str!("../web/login.html");

/// The window's page with the web shim loaded first, so window.__TAURI__ exists when app.js runs.
pub fn web_index() -> String {
    let marker = "<script src=\"graph.js\"></script>";
    assert!(UI_INDEX.contains(marker), "desktop/ui/index.html no longer loads graph.js");
    UI_INDEX.replacen(
        marker,
        &format!("<link rel=\"stylesheet\" href=\"web.css\">\n<script src=\"web.js\"></script>\n{marker}"),
        1,
    )
}

/// Headers every response gets: no framing, no sniffing, scripts only from here.
async fn security_headers(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    let set = |h: &mut HeaderMap, k: &'static str, v: &'static str| {
        h.insert(k, HeaderValue::from_static(v));
    };
    set(
        h,
        "content-security-policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; \
         connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'",
    );
    set(h, "x-content-type-options", "nosniff");
    set(h, "x-frame-options", "DENY");
    set(h, "referrer-policy", "no-referrer");
    if !h.contains_key(header::CACHE_CONTROL) {
        set(h, "cache-control", "no-store");
    }
    res
}

async fn index(State(app): State<Shared>, headers: HeaderMap) -> axum::response::Response {
    if !app.sessions.signed_in(&app, &headers) {
        return Redirect::to("/login").into_response();
    }
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], app.index.clone()).into_response()
}

async fn login_page() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], LOGIN)
}

async fn static_file(UrlPath(name): UrlPath<String>) -> axum::response::Response {
    match STATIC.iter().find(|(n, _, _)| *n == name) {
        Some((_, ctype, body)) => Response::builder()
            .header(header::CONTENT_TYPE, *ctype)
            .body(Body::from(*body))
            .unwrap(),
        None => (StatusCode::NOT_FOUND, "not found\n").into_response(),
    }
}

// ------------------------------------------------------------ invoke

/// The desktop window's commands, over HTTP: POST /api/invoke/<command> with the same arguments.
async fn invoke(
    State(app): State<Shared>,
    user: auth::SignedIn,
    UrlPath(cmd): UrlPath<String>,
    body: Option<Json<Value>>,
) -> Result<axum::response::Response, ApiError> {
    let args = body.map(|Json(v)| v).unwrap_or(Value::Null);
    let field = |k: &str| args.get(k).cloned().unwrap_or(Value::Null);
    let text = |k: &str| field(k).as_str().map(str::to_string);
    let ok = |v: Value| Ok(Json(v).into_response());
    match cmd.as_str() {
        "rekit" => {
            let a: Vec<String> = serde_json::from_value(field("args")).map_err(|_| "args must be a list of strings")?;
            ok(json!(run::run_once(&app, a).await?))
        }
        "rekit_stream" => {
            let a: Vec<String> = serde_json::from_value(field("args")).map_err(|_| "args must be a list of strings")?;
            let id = field("id").as_u64().ok_or("no run id")?;
            Ok(run::run_stream(app.clone(), user.session.clone(), id, a).await?)
        }
        "rekit_cancel" => {
            let id = field("id").as_u64().ok_or("no run id")?;
            ok(json!(app.runs.cancel(&user.session, id)))
        }
        "new_run_dir" => ok(json!(files::new_run_dir(&app, &text("stamp").unwrap_or_default())?)),
        "new_out_dir" => ok(json!(files::new_out_dir(&app)?)),
        "write_report" => {
            files::write_report(&app, &text("path").unwrap_or_default(), &text("text").unwrap_or_default())?;
            ok(Value::Null)
        }
        "find_tools" => ok(json!(find_tools(&app))),
        "app_info" => ok(json!({ "version": env!("CARGO_PKG_VERSION"), "update_repo": null, "web": true })),
        "ai_key_status" => ok(json!(keys::status(&app))),
        "ai_set_key" => {
            keys::set(&app, &text("key").unwrap_or_default())?;
            ok(Value::Null)
        }
        "ai_clear_key" => {
            keys::clear(&app)?;
            ok(Value::Null)
        }
        "update_status" => ok(updates::status(&app)),
        "update_request" => {
            updates::request(&app, &text("action").unwrap_or_default())?;
            ok(json!(updates::status(&app)))
        }
        "ai_explain" => {
            let key = keys::get(&app).ok_or("No API key yet. Add one in Settings › AI.")?;
            let context: ai_core::FnContext =
                serde_json::from_value(field("context")).map_err(|e| format!("bad function context: {e}"))?;
            let options: ai_core::AiOptions =
                serde_json::from_value(field("options")).map_err(|e| format!("bad options: {e}"))?;
            let e = ai_core::explain_with_key(&key, &context, &options).await?;
            ok(json!(e))
        }
        _ => Err(ApiError(StatusCode::NOT_FOUND, format!("'{cmd}' is not something the web version can do"))),
    }
}

#[derive(Serialize)]
struct Tools {
    rekit: String,
    rekit_found: bool,
    engine: bool,
    ghidra: Option<String>,
    ilspy: Option<String>,
    runs: String,
}

/// What's installed on the server (the same answer the desktop window gives).
fn find_tools(app: &App) -> Tools {
    let exe = &app.cfg.rekit;
    let dir = exe.parent().map(Path::to_path_buf).unwrap_or_default();
    let has = |d: &Path, specs: &Path| {
        d.join("rekit-decomp").is_file() && specs.join("Ghidra/Processors/x86/data/languages/x86.ldefs").is_file()
    };
    let engine = std::env::var_os("REKIT_DECOMP").is_some() || has(&dir, &dir.join("specs"));
    let ghidra = std::env::var("GHIDRA_INSTALL_DIR")
        .ok()
        .filter(|g| Path::new(g).join("support/analyzeHeadless").is_file());
    let ilspy = run::which("ilspycmd").map(|p| p.display().to_string());
    Tools {
        rekit: exe.display().to_string(),
        rekit_found: exe.is_file() || run::which("rekit").is_some(),
        engine,
        ghidra,
        ilspy,
        runs: app.cfg.data.join("runs").display().to_string(),
    }
}

// ------------------------------------------------------------ start

const HELP: &str = "rekit-web: the rekit window in a web browser, behind a password.

Settings (environment variables):
  REKIT_PASSWORD        the sign-in password (required; at least 10 characters)
  REKIT_BIND            address to listen on (default 127.0.0.1:8080)
  REKIT_DATA            data folder: uploads, results, caches, the API key (default ./rekit-data)
  REKIT_BIN             the rekit program (default: next to rekit-web, else on PATH)
  REKIT_MAX_UPLOAD_MB   biggest upload (default 2048)
  REKIT_MAX_JOBS        rekit runs at the same time; the rest wait (default 3)
  REKIT_TRUST_PROXY=1   behind a reverse proxy: read the visitor's address from X-Forwarded-For
  REKIT_INSECURE_COOKIE=1  allow sign-in over plain http (testing only)
  REKIT_NO_AUTH=1       no password; only allowed on a 127.0.0.1 address
  ANTHROPIC_API_KEY     Explain's key, if not saved in Settings
  REKIT_UPDATES_DIR     read-only folder with update.sh's status.json (Settings › Updates)
  REKIT_UPDATES_INBOX   folder where the site drops check/update requests for update.sh

Put HTTPS in front of it (the Docker setup uses Caddy): see server/README.md.";

fn env_flag(k: &str) -> bool {
    matches!(std::env::var(k).as_deref(), Ok("1" | "true" | "yes"))
}

fn rekit_exe() -> PathBuf {
    if let Some(p) = std::env::var_os("REKIT_BIN") {
        return p.into();
    }
    if let Some(dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)) {
        for c in [dir.join("rekit"), dir.join("../../../target/release/rekit")] {
            if c.is_file() {
                return c;
            }
        }
    }
    run::which("rekit").unwrap_or_else(|| PathBuf::from("rekit"))
}

fn config(bind: &SocketAddr) -> Result<Config, String> {
    let password = match std::env::var("REKIT_PASSWORD") {
        Ok(p) if p.chars().count() >= 10 => Some(p),
        Ok(p) if !p.is_empty() => return Err("REKIT_PASSWORD is too short: use at least 10 characters".into()),
        _ if env_flag("REKIT_NO_AUTH") => {
            if !bind.ip().is_loopback() {
                return Err("REKIT_NO_AUTH only works on a 127.0.0.1 address".into());
            }
            None
        }
        _ => return Err("set REKIT_PASSWORD (at least 10 characters); see rekit-web --help".into()),
    };
    let data = PathBuf::from(std::env::var("REKIT_DATA").unwrap_or_else(|_| "rekit-data".into()));
    for sub in ["files", "runs", "out", "home", "work", "tmp", "secrets"] {
        std::fs::create_dir_all(data.join(sub)).map_err(|e| format!("{}: {e}", data.join(sub).display()))?;
    }
    let data = data.canonicalize().map_err(|e| e.to_string())?;
    let mb: u64 = std::env::var("REKIT_MAX_UPLOAD_MB").ok().and_then(|v| v.parse().ok()).unwrap_or(2048);
    Ok(Config {
        data,
        rekit: rekit_exe(),
        password,
        secure_cookie: !env_flag("REKIT_INSECURE_COOKIE"),
        trust_proxy: env_flag("REKIT_TRUST_PROXY"),
        max_upload: mb.saturating_mul(1024 * 1024),
    })
}

pub fn router(app: Shared) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/index.html", get(index))
        .route("/login", get(login_page))
        .route("/healthz", get(|| async { "ok\n" }))
        .route("/{file}", get(static_file))
        .route("/api/login", post(auth::login))
        .route("/api/logout", post(auth::logout))
        .route("/api/invoke/{cmd}", post(invoke))
        .route("/api/upload", post(files::upload))
        .route("/api/download", get(files::download))
        // The window's own requests are small; uploads read their body as a stream.
        .layer(axum::extract::DefaultBodyLimit::max(8 * 1024 * 1024))
        .layer(axum::middleware::from_fn(security_headers))
        .with_state(app)
}

#[tokio::main]
async fn main() {
    if std::env::args().any(|a| a == "--help" || a == "-h") {
        println!("{HELP}");
        return;
    }
    if std::env::args().any(|a| a == "--version") {
        println!("rekit-web {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let bind: SocketAddr = match std::env::var("REKIT_BIND").unwrap_or_else(|_| "127.0.0.1:8080".into()).parse() {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: REKIT_BIND: {e}");
            std::process::exit(2);
        }
    };
    let cfg = match config(&bind) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };
    let jobs: usize = std::env::var("REKIT_MAX_JOBS").ok().and_then(|v| v.parse().ok()).filter(|&n| n > 0).unwrap_or(3);
    println!("rekit-web {} on http://{bind}/", env!("CARGO_PKG_VERSION"));
    println!("  rekit:  {}", cfg.rekit.display());
    println!("  data:   {}", cfg.data.display());
    if cfg.password.is_none() {
        println!("  NO PASSWORD (REKIT_NO_AUTH=1): only this computer can reach it.");
    }
    let app = Arc::new(App {
        cfg,
        sessions: auth::Sessions::default(),
        runs: run::Runs::default(),
        jobs: tokio::sync::Semaphore::new(jobs),
        index: web_index(),
    });
    let listener = match tokio::net::TcpListener::bind(bind).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("error: could not listen on {bind}: {e}");
            std::process::exit(1);
        }
    };
    let runs = app.clone();
    let server = axum::serve(listener, router(app).into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async {
            let ctrl_c = tokio::signal::ctrl_c();
            #[cfg(unix)]
            {
                let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
                tokio::select! { _ = ctrl_c => {}, _ = term.recv() => {} }
            }
            #[cfg(not(unix))]
            let _ = ctrl_c.await;
        });
    if let Err(e) = server.await {
        eprintln!("error: {e}");
    }
    // Stopping the server stops any rekit runs still going.
    runs.runs.kill_all();
}

#[cfg(test)]
mod tests;

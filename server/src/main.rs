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

#[path = "../../desktop/src/agent_core.rs"]
mod agent_core;
#[path = "../../desktop/src/ai_core.rs"]
mod ai_core;
#[path = "../../desktop/src/providers.rs"]
mod providers;
mod auth;
mod files;
mod keys;
mod jobs;
mod keepalive;
mod mcp;
mod oauth;
mod run;
mod storage;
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
    /// The site's public address (REKIT_PUBLIC_URL), for the connector's OAuth metadata.
    pub public_url: Option<String>,
    /// The Claude connector (/mcp and its sign-in): on unless REKIT_MCP=0.
    pub mcp: bool,
}

pub struct App {
    pub cfg: Config,
    pub sessions: auth::Sessions,
    /// Connector sign-ins (oauth.rs).
    pub oauth: oauth::OAuth,
    /// Long runs and Automatic runs (jobs.rs).
    pub tasks: jobs::Jobs,
    /// How many rekit runs at once (REKIT_MAX_JOBS).
    pub jobs: Arc<tokio::sync::Semaphore>,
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
    ("web-panels.js", "text/javascript; charset=utf-8", include_str!("../web/web-panels.js")),
    ("login.js", "text/javascript; charset=utf-8", include_str!("../web/login.js")),
];
const LOGIN: &str = include_str!("../web/login.html");

/// The window's page with the web shim loaded first, so window.__TAURI__ exists when app.js runs.
pub fn web_index() -> String {
    let marker = "<script src=\"graph.js\"></script>";
    let last = "<script src=\"onboard.js\"></script>";
    assert!(UI_INDEX.contains(marker) && UI_INDEX.contains(last), "desktop/ui/index.html no longer loads graph.js and onboard.js");
    UI_INDEX
        .replacen(marker, &format!("<link rel=\"stylesheet\" href=\"web.css\">\n<script src=\"web.js\"></script>\n{marker}"), 1)
        // After the window's scripts: it uses their helpers.
        .replacen(last, &format!("{last}\n<script src=\"web-panels.js\"></script>"), 1)
}

/// Headers every response gets: no framing, no sniffing, scripts only from here.
async fn security_headers(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    let set = |h: &mut HeaderMap, k: &'static str, v: &'static str| {
        h.insert(k, HeaderValue::from_static(v));
    };
    // Pages that set their own (the connector's approval page) keep it.
    if !h.contains_key("content-security-policy") {
        set(
        h,
        "content-security-policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; \
         connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'",
        );
    }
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

/// Commands that can take longer than a proxy waits for an answer: see `keepalive`.
const SLOW: &[&str] = &["rekit", "ai_explain", "agent_scan", "files_list"];

/// The desktop window's commands, over HTTP: POST /api/invoke/<command> with the same arguments.
async fn invoke(
    State(app): State<Shared>,
    user: auth::SignedIn,
    headers: HeaderMap,
    UrlPath(cmd): UrlPath<String>,
    body: Option<Json<Value>>,
) -> Result<axum::response::Response, ApiError> {
    let args = body.map(|Json(v)| v).unwrap_or(Value::Null);
    if SLOW.contains(&cmd.as_str()) {
        return Ok(keepalive::answer(slow(app, cmd, args)).await);
    }
    let field = |k: &str| args.get(k).cloned().unwrap_or(Value::Null);
    let text = |k: &str| field(k).as_str().map(str::to_string);
    let ok = |v: Value| Ok(Json(v).into_response());
    match cmd.as_str() {
        "job_start" => {
            // A long run the page follows with job_log: no request stays open while it works.
            let a: Vec<String> = serde_json::from_value(field("args")).map_err(|_| "args must be a list of strings")?;
            if !jobs::is_long(&a) {
                return Err(format!("'{}' isn't a long run", a.first().map(String::as_str).unwrap_or("")).into());
            }
            let cell = jobs::start_client(&app, &user.session, field("id").as_u64(), a)?;
            ok(jobs::log(&cell, 0))
        }
        "rekit_stream" => {
            let a: Vec<String> = serde_json::from_value(field("args")).map_err(|_| "args must be a list of strings")?;
            let id = field("id").as_u64().ok_or("no run id")?;
            Ok(jobs::stream(&app, &user.session, id, a)?)
        }
        "rekit_cancel" => {
            let id = field("id").as_u64().ok_or("no run id")?;
            ok(json!(app.tasks.cancel_client(&user.session, id)))
        }
        "jobs_list" => ok(json!(app.tasks.list())),
        "job_log" => {
            let cell = app.tasks.get(field("id").as_u64().ok_or("no job id")?).ok_or("That run is no longer kept.")?;
            ok(jobs::log(&cell, field("from").as_u64().unwrap_or(0)))
        }
        "job_follow" => {
            let cell = app.tasks.get(field("id").as_u64().ok_or("no job id")?).ok_or("That run is no longer kept.")?;
            Ok(jobs::follow(cell, field("from").as_u64().unwrap_or(0)))
        }
        "job_cancel" => ok(json!(app.tasks.cancel(field("id").as_u64().ok_or("no job id")?))),
        "auto_start" => {
            let req: jobs::AutoRequest = serde_json::from_value(args.clone()).map_err(|e| format!("bad Automatic request: {e}"))?;
            let cell = jobs::start_automatic(&app, req)?;
            ok(jobs::log(&cell, 0))
        }
        "files_delete" => {
            storage::delete(&app, &text("path").unwrap_or_default())?;
            ok(Value::Null)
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
        "mcp_info" => ok(json!({
            "enabled": app.cfg.mcp,
            "url": format!("{}/mcp", oauth::base_url(&app, &headers)),
            "public_url_set": app.cfg.public_url.is_some(),
            "clients": app.oauth.clients(),
        })),
        "mcp_revoke" => {
            app.oauth.revoke(&text("id").unwrap_or_default());
            ok(json!(app.oauth.clients()))
        }
        "update_status" => ok(updates::status(&app)),
        "update_request" => {
            updates::request(&app, &text("action").unwrap_or_default())?;
            ok(json!(updates::status(&app)))
        }
        "providers_get" => ok(keys::providers_view(&app)),
        "providers_set" => {
            let list: Vec<providers::Provider> =
                serde_json::from_value(field("list")).map_err(|e| format!("bad agent list: {e}"))?;
            keys::set_providers(&app, list)?;
            ok(keys::providers_view(&app))
        }
        "provider_set_key" => {
            keys::set_key_for(&app, &text("id").unwrap_or_default(), &text("key").unwrap_or_default())?;
            ok(keys::providers_view(&app))
        }
        "provider_clear_key" => {
            keys::clear_key_for(&app, &text("id").unwrap_or_default())?;
            ok(keys::providers_view(&app))
        }
        "provider_test" => {
            let id = text("id").unwrap_or_default();
            let (chain, skipped) = keys::chain(&app, &id);
            let r = chain.into_iter().find(|r| r.provider.id == id).ok_or_else(|| skipped.join("; ").to_string())
                .map_err(|e| if e.is_empty() { "That agent is turned off.".to_string() } else { e })?;
            ok(json!(providers::test(&r).await?))
        }
        "agent_start" => {
            let dir = jobs::agent_dir(&app, &text("dir").unwrap_or_default())?;
            let options: agent_core::AgentOptions =
                serde_json::from_value(field("options")).map_err(|e| format!("bad options: {e}"))?;
            let cell = jobs::start_agent(&app, dir, options)?;
            ok(jobs::log(&cell, 0))
        }
        _ => Err(ApiError(StatusCode::NOT_FOUND, format!("'{cmd}' is not something the web version can do"))),
    }
}

/// The commands in SLOW. Each can run for minutes on a big file, so the answer
/// goes through `keepalive`.
async fn slow(app: Shared, cmd: String, args: Value) -> Result<Value, ApiError> {
    let field = |k: &str| args.get(k).cloned().unwrap_or(Value::Null);
    let text = |k: &str| field(k).as_str().map(str::to_string);
    match cmd.as_str() {
        "rekit" => {
            let a: Vec<String> = serde_json::from_value(field("args")).map_err(|_| "args must be a list of strings")?;
            if jobs::is_long(&a) {
                // A job: if this request goes away, it keeps running (see the Runs list).
                let cell = jobs::start_command(&app, a)?;
                return Ok(json!(jobs::wait(&cell).await));
            }
            Ok(json!(run::run_once(&app, a).await?))
        }
        "files_list" => {
            let a = app.clone();
            Ok(json!(tokio::task::spawn_blocking(move || storage::list(&a)).await.map_err(|e| e.to_string())?))
        }
        "ai_explain" => {
            let context: ai_core::FnContext =
                serde_json::from_value(field("context")).map_err(|e| format!("bad function context: {e}"))?;
            let options: ai_core::AiOptions =
                serde_json::from_value(field("options")).map_err(|e| format!("bad options: {e}"))?;
            let (chain, skipped) = keys::chain(&app, "");
            let e = ai_core::explain_chain(&chain, &skipped, &context, &options).await?;
            Ok(json!(e))
        }
        "agent_scan" => {
            let dir = jobs::agent_dir(&app, &text("dir").unwrap_or_default())?;
            let effort = text("effort").unwrap_or_else(|| "medium".into());
            let list = keys::providers(&app);
            let s = tokio::task::spawn_blocking(move || {
                agent_core::scan(&dir, &effort).map(|mut s| {
                    agent_core::add_provider_estimates(&mut s, &list, &effort);
                    s
                })
            })
            .await
            .map_err(|e| e.to_string())??;
            Ok(json!(s))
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
  REKIT_KEEP_DAYS       delete uploads and results untouched this many days (default 30, 0 = never)
  REKIT_TRUST_PROXY=1   behind a reverse proxy: read the visitor's address from X-Forwarded-For
  REKIT_INSECURE_COOKIE=1  allow sign-in over plain http (testing only)
  REKIT_NO_AUTH=1       no password; only allowed on a 127.0.0.1 address
  ANTHROPIC_API_KEY     the key for Explain, Clean up and Make it build, if not saved in Settings
  REKIT_PUBLIC_URL      the site's address, e.g. https://rekit.example.com (for the Claude connector)
  REKIT_MCP=0           turn off the Claude connector (/mcp and its sign-in pages)
  REKIT_MCP_REDIRECTS   extra OAuth redirect addresses to allow, comma-separated (Claude's are built in)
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
        public_url: std::env::var("REKIT_PUBLIC_URL")
            .ok()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| (u.starts_with("https://") || u.starts_with("http://")) && !u.contains(char::is_whitespace)),
        mcp: !matches!(std::env::var("REKIT_MCP").as_deref(), Ok("0" | "false" | "no")),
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
        // The Claude connector: MCP at /mcp, and the OAuth sign-in Claude uses for it.
        .route("/mcp", post(mcp::post).get(mcp::other).delete(mcp::other))
        .route("/.well-known/oauth-protected-resource", get(oauth::protected_resource))
        .route("/.well-known/oauth-protected-resource/mcp", get(oauth::protected_resource))
        .route("/.well-known/oauth-authorization-server", get(oauth::authorization_server))
        .route("/oauth/register", post(oauth::register))
        .route("/oauth/authorize", get(oauth::authorize_page).post(oauth::authorize_submit))
        .route("/oauth/token", post(oauth::token))
        .route("/oauth/revoke", post(oauth::revoke))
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
    let data = cfg.data.clone();
    let sessions = auth::Sessions::load(&data, cfg.password.as_deref());
    let oauth = oauth::OAuth::load(&data, cfg.password.as_deref());
    if cfg.mcp {
        match &cfg.public_url {
            Some(u) => println!("  Claude connector: {u}/mcp"),
            None => println!("  Claude connector: /mcp (set REKIT_PUBLIC_URL to the site's https address)"),
        }
    }
    let app = Arc::new(App {
        cfg,
        sessions,
        oauth,
        tasks: jobs::Jobs::load(&data),
        jobs: Arc::new(tokio::sync::Semaphore::new(jobs)),
        index: web_index(),
    });
    let listener = match tokio::net::TcpListener::bind(bind).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("error: could not listen on {bind}: {e}");
            std::process::exit(1);
        }
    };
    storage::start_cleaner(app.clone());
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
    runs.tasks.kill_all();
}

#[cfg(test)]
mod tests;

//! Signing Claude in to rekit as a connector: a small OAuth 2.1 authorization
//! server, so rekit-web can be added in Claude (Settings › Connectors › Add
//! custom connector) and Claude can use rekit's tools at /mcp (mcp.rs).
//!
//! What Claude's connector client needs, and what this does:
//! - /mcp answers 401 with a pointer to the protected resource metadata
//!   (RFC 9728), which names this server as its authorization server (RFC 8414).
//! - Claude registers itself (Dynamic Client Registration, RFC 7591) as a
//!   public client. Only Claude's own redirect addresses are accepted:
//!   https://claude.ai/api/mcp/auth_callback (and claude.com's), loopback
//!   addresses on any port (Claude Code), plus any in REKIT_MCP_REDIRECTS.
//! - The person approves on a page here by typing rekit's password; the page
//!   shows where the approval goes. Wrong passwords count toward the same
//!   lockout as the sign-in page.
//! - Authorization code with PKCE (S256 only), access tokens for an hour,
//!   refresh tokens for 30 days, rotated on every use.
//!
//! Only hashes of tokens are kept, in <data>/secrets/oauth.json, so a restart
//! or an update doesn't disconnect Claude. Changing REKIT_PASSWORD disconnects
//! every connector, like it signs out every browser. Settings › Connector on
//! the site lists what's connected and can disconnect it.

use crate::auth::{random_hex, visitor};
use crate::{ApiError, App, Shared};
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Form, Json};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Mutex;

const ACCESS_LIFE: u64 = 3600;
const REFRESH_LIFE: u64 = 30 * 86400;
const CODE_LIFE: u64 = 600;
const MAX_CLIENTS: usize = 50;
pub const SCOPE: &str = "rekit";

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn sha(s: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// base64url without padding (PKCE's S256).
fn b64url(bytes: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        let chars = [n >> 18, n >> 12, n >> 6, n].map(|x| A[(x & 63) as usize] as char);
        out.extend(&chars[..c.len() + 1]);
    }
    out
}

fn s256(verifier: &str) -> String {
    use sha2::Digest;
    b64url(&sha2::Sha256::digest(verifier.as_bytes()))
}

/// Percent-encode a query value.
fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn html(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Client {
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub created: u64,
    /// Last time it got or refreshed a token (0: never approved).
    #[serde(default)]
    pub last_used: u64,
}

#[derive(Serialize, Deserialize, Clone)]
struct Token {
    client: String,
    expires: u64,
}

#[derive(Serialize, Deserialize, Default)]
struct Store {
    /// Fingerprint of the password the tokens were made under.
    #[serde(default)]
    salt: String,
    #[serde(default)]
    fp: String,
    clients: HashMap<String, Client>,
    /// sha256(token) -> token.
    access: HashMap<String, Token>,
    refresh: HashMap<String, Token>,
}

struct Code {
    client: String,
    redirect_uri: String,
    challenge: String,
    expires: u64,
}

pub struct OAuth {
    store: Mutex<Store>,
    codes: Mutex<HashMap<String, Code>>,
    path: PathBuf,
    /// Extra redirect addresses allowed (REKIT_MCP_REDIRECTS, comma-separated, exact).
    extra_redirects: Vec<String>,
}

impl OAuth {
    pub fn load(data: &std::path::Path, password: Option<&str>) -> OAuth {
        let path = data.join("secrets").join("oauth.json");
        let mut st: Store = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        if st.salt.len() != 32 {
            st.salt = random_hex(16);
        }
        let fp = sha(&format!("{}{}", st.salt, password.unwrap_or("")));
        if st.fp != fp {
            // A new password: every connector has to be approved again.
            st.clients.clear();
            st.access.clear();
            st.refresh.clear();
            st.fp = fp;
        }
        let extra_redirects = std::env::var("REKIT_MCP_REDIRECTS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
            .collect();
        let o = OAuth { store: Mutex::new(st), codes: Mutex::default(), path, extra_redirects };
        o.save();
        o
    }

    fn save(&self) {
        let st = self.store.lock().unwrap();
        let Ok(b) = serde_json::to_vec(&*st) else { return };
        drop(st);
        let tmp = self.path.with_extension("json.new");
        #[cfg(unix)]
        let w = {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::remove_file(&tmp);
            std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).and_then(|mut f| std::io::Write::write_all(&mut f, &b))
        };
        #[cfg(not(unix))]
        let w = std::fs::write(&tmp, &b);
        if w.is_ok() {
            let _ = std::fs::rename(&tmp, &self.path);
        }
    }

    /// Is this redirect address one Claude uses (or one the owner allowed)?
    fn redirect_allowed(&self, uri: &str) -> bool {
        const HOSTED: &[&str] = &["https://claude.ai/api/mcp/auth_callback", "https://claude.com/api/mcp/auth_callback"];
        if HOSTED.contains(&uri) || self.extra_redirects.iter().any(|e| e == uri) {
            return true;
        }
        loopback(uri).is_some()
    }

    /// The client id an access token belongs to, if it's valid.
    pub fn check(&self, token: &str) -> Option<String> {
        let st = self.store.lock().unwrap();
        st.access.get(&sha(token)).filter(|t| t.expires > now()).map(|t| t.client.clone())
    }

    fn issue(&self, client: &str) -> Value {
        let (access, refresh) = (random_hex(32), random_hex(32));
        let t = now();
        {
            let mut st = self.store.lock().unwrap();
            st.access.retain(|_, x| x.expires > t);
            st.refresh.retain(|_, x| x.expires > t);
            st.access.insert(sha(&access), Token { client: client.into(), expires: t + ACCESS_LIFE });
            st.refresh.insert(sha(&refresh), Token { client: client.into(), expires: t + REFRESH_LIFE });
            if let Some(c) = st.clients.get_mut(client) {
                c.last_used = t;
            }
        }
        self.save();
        json!({ "access_token": access, "token_type": "Bearer", "expires_in": ACCESS_LIFE, "refresh_token": refresh, "scope": SCOPE })
    }

    /// Connected clients, for Settings › Connector.
    pub fn clients(&self) -> Value {
        let st = self.store.lock().unwrap();
        let t = now();
        let mut v: Vec<Value> = st
            .clients
            .iter()
            .filter(|(id, c)| c.last_used > 0 && st.refresh.values().any(|r| &r.client == *id && r.expires > t))
            .map(|(id, c)| json!({ "id": id, "name": c.name, "redirect": c.redirect_uris.first().map(|u| host_of(u)), "created": c.created, "last_used": c.last_used }))
            .collect();
        v.sort_by_key(|c| std::cmp::Reverse(c["last_used"].as_u64().unwrap_or(0)));
        Value::Array(v)
    }

    /// Disconnect one client (or all, with "all"): its tokens stop working at once.
    pub fn revoke(&self, client: &str) {
        {
            let mut st = self.store.lock().unwrap();
            if client == "all" {
                st.clients.clear();
                st.access.clear();
                st.refresh.clear();
            } else {
                st.clients.remove(client);
                st.access.retain(|_, t| t.client != client);
                st.refresh.retain(|_, t| t.client != client);
            }
        }
        self.save();
    }
}

/// http://localhost:PORT/path or http://127.0.0.1:PORT/path (any port): (host, path).
fn loopback(uri: &str) -> Option<(String, String)> {
    let rest = uri.strip_prefix("http://")?;
    let (hostport, path) = rest.split_once('/').map(|(h, p)| (h, format!("/{p}"))).unwrap_or((rest, "/".into()));
    let host = match hostport.rsplit_once(':') {
        Some((h, port)) if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() => h,
        Some(_) => return None,
        None => hostport,
    };
    matches!(host, "localhost" | "127.0.0.1" | "[::1]").then(|| (host.to_string(), path))
}

/// Does `got` match a registered redirect? Loopback ones match on any port.
fn redirect_matches(registered: &[String], got: &str) -> bool {
    registered.iter().any(|r| {
        r == got
            || match (loopback(r), loopback(got)) {
                (Some(a), Some(b)) => a == b,
                _ => false,
            }
    })
}

fn host_of(uri: &str) -> String {
    uri.split("://").nth(1).unwrap_or(uri).split(['/', '?', '#']).next().unwrap_or("").to_string()
}

/// This site's own address as Claude sees it: REKIT_PUBLIC_URL, else from the request.
pub fn base_url(app: &App, headers: &HeaderMap) -> String {
    if let Some(u) = &app.cfg.public_url {
        return u.clone();
    }
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("localhost");
    let host: String = host.chars().filter(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(*c)).collect();
    let local = host.starts_with("localhost") || host.starts_with("127.0.0.1") || host.starts_with("[::1]");
    let forwarded = headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok());
    let scheme = match forwarded {
        Some(p) if app.cfg.trust_proxy && (p == "http" || p == "https") => p,
        _ if local => "http",
        _ => "https",
    };
    format!("{scheme}://{host}")
}

fn oauth_error(status: StatusCode, error: &str, desc: &str) -> Response {
    (status, Json(json!({ "error": error, "error_description": desc }))).into_response()
}

fn enabled(app: &App) -> Result<(), Response> {
    if app.cfg.mcp {
        Ok(())
    } else {
        Err((StatusCode::NOT_FOUND, "the Claude connector is turned off on this server (REKIT_MCP=0)\n").into_response())
    }
}

// ------------------------------------------------------------ discovery

pub async fn protected_resource(State(app): State<Shared>, headers: HeaderMap) -> Response {
    if let Err(r) = enabled(&app) {
        return r;
    }
    let base = base_url(&app, &headers);
    Json(json!({
        "resource": format!("{base}/mcp"),
        "authorization_servers": [base],
        "scopes_supported": [SCOPE],
        "bearer_methods_supported": ["header"],
        "resource_name": "rekit",
    }))
    .into_response()
}

pub async fn authorization_server(State(app): State<Shared>, headers: HeaderMap) -> Response {
    if let Err(r) = enabled(&app) {
        return r;
    }
    let base = base_url(&app, &headers);
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "registration_endpoint": format!("{base}/oauth/register"),
        "revocation_endpoint": format!("{base}/oauth/revoke"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": [SCOPE],
        "authorization_response_iss_parameter_supported": true,
    }))
    .into_response()
}

/// The 401 that starts Claude's sign-in.
pub fn unauthorized(app: &App, headers: &HeaderMap, bad_token: bool) -> Response {
    let base = base_url(app, headers);
    let mut v = format!("Bearer resource_metadata=\"{base}/.well-known/oauth-protected-resource\", scope=\"{SCOPE}\"");
    if bad_token {
        v.push_str(", error=\"invalid_token\"");
    }
    let mut r = (StatusCode::UNAUTHORIZED, Json(json!({ "error": "sign in to rekit first" }))).into_response();
    if let Ok(h) = HeaderValue::from_str(&v) {
        r.headers_mut().insert(header::WWW_AUTHENTICATE, h);
    }
    r
}

// ------------------------------------------------------------ registration

pub async fn register(State(app): State<Shared>, Json(body): Json<Value>) -> Response {
    if let Err(r) = enabled(&app) {
        return r;
    }
    let uris: Vec<String> = body["redirect_uris"].as_array().map(|a| a.iter().filter_map(|u| u.as_str().map(str::to_string)).collect()).unwrap_or_default();
    if uris.is_empty() || uris.len() > 5 {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri", "give one to five redirect_uris");
    }
    if let Some(bad) = uris.iter().find(|u| u.len() > 300 || !app.oauth.redirect_allowed(u)) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            &format!("{bad} isn't one of Claude's redirect addresses (add it to REKIT_MCP_REDIRECTS on the server to allow it)"),
        );
    }
    if let Some(m) = body["token_endpoint_auth_method"].as_str() {
        if m != "none" {
            return oauth_error(StatusCode::BAD_REQUEST, "invalid_client_metadata", "rekit only registers public clients (token_endpoint_auth_method none)");
        }
    }
    let name: String = body["client_name"].as_str().unwrap_or("An MCP client").chars().filter(|c| !c.is_control()).take(80).collect();
    let id = format!("rk_{}", random_hex(16));
    let t = now();
    {
        let mut st = app.oauth.store.lock().unwrap();
        // Keep the list small: drop registrations that were never approved, oldest first.
        while st.clients.len() >= MAX_CLIENTS {
            let oldest = st.clients.iter().min_by_key(|(_, c)| (c.last_used, c.created)).map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    st.clients.remove(&k);
                }
                None => break,
            }
        }
        st.clients.insert(id.clone(), Client { name: name.clone(), redirect_uris: uris.clone(), created: t, last_used: 0 });
    }
    app.oauth.save();
    (
        StatusCode::CREATED,
        Json(json!({
            "client_id": id,
            "client_id_issued_at": t,
            "client_name": name,
            "redirect_uris": uris,
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": SCOPE,
        })),
    )
        .into_response()
}

// ------------------------------------------------------------ approval page

#[derive(Deserialize, Default)]
pub struct AuthRequest {
    #[serde(default)]
    response_type: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    code_challenge: String,
    #[serde(default)]
    code_challenge_method: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    resource: String,
    // From the approval form:
    #[serde(default)]
    password: String,
    #[serde(default)]
    decision: String,
}

fn page(status: StatusCode, title: &str, body: &str, form_to: Option<&str>) -> Response {
    let doc = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <meta name=\"robots\" content=\"noindex, nofollow\"><title>{} · rekit</title><link rel=\"stylesheet\" href=\"/app.css\"><link rel=\"stylesheet\" href=\"/web.css\"></head>\
         <body><div class=\"overlay login-wrap\"><div class=\"dialog web-card\"><div class=\"dialog-body column\">\
         <div class=\"brand\"><span class=\"brand-name\">rekit</span></div><h2>{}</h2>{body}</div></div></div></body></html>",
        html(title),
        html(title)
    );
    let mut r = (status, [(header::CONTENT_TYPE, "text/html; charset=utf-8")], doc).into_response();
    // The approval form posts here and is then sent on to Claude: allow that one address.
    let extra = form_to.map(|u| format!(" {}", origin_of(u))).unwrap_or_default();
    let csp = format!(
        "default-src 'self'; script-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'{extra}; object-src 'none'"
    );
    if let Ok(h) = HeaderValue::from_str(&csp) {
        r.headers_mut().insert("content-security-policy", h);
    }
    r
}

fn origin_of(uri: &str) -> String {
    let scheme = uri.split("://").next().unwrap_or("https");
    let host = host_of(uri);
    // CSP sources can't carry characters outside a host and port.
    let host: String = host.chars().filter(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(*c)).collect();
    format!("{scheme}://{host}")
}

/// Check a request; Err is a page to show (never a redirect to an unchecked address).
fn validate(app: &App, q: &AuthRequest) -> Result<Client, Response> {
    let bad = |m: &str| Err(page(StatusCode::BAD_REQUEST, "Can't connect", &format!("<p>{}</p>", html(m)), None));
    let client = app.oauth.store.lock().unwrap().clients.get(&q.client_id).cloned();
    let Some(client) = client else {
        return bad("This connection request isn't from a client rekit knows. Start again from Claude's Connectors settings.");
    };
    if !redirect_matches(&client.redirect_uris, &q.redirect_uri) {
        return bad("The address to send the approval to doesn't match the one the client registered.");
    }
    if q.response_type != "code" {
        return bad("Only the authorization code flow is supported.");
    }
    if q.code_challenge_method != "S256" || q.code_challenge.len() < 43 || q.code_challenge.len() > 128 {
        return bad("The request has no PKCE code challenge (S256), which rekit requires.");
    }
    Ok(client)
}

fn hidden(name: &str, value: &str) -> String {
    format!("<input type=\"hidden\" name=\"{name}\" value=\"{}\">", html(value))
}

pub async fn authorize_page(State(app): State<Shared>, Query(q): Query<AuthRequest>) -> Response {
    if let Err(r) = enabled(&app) {
        return r;
    }
    let client = match validate(&app, &q) {
        Ok(c) => c,
        Err(r) => return r,
    };
    approval_form(&app, &q, &client, "")
}

fn approval_form(app: &App, q: &AuthRequest, client: &Client, msg: &str) -> Response {
    let host = host_of(&q.redirect_uri);
    let local = loopback(&q.redirect_uri).is_some();
    let fields = [
        ("response_type", &q.response_type),
        ("client_id", &q.client_id),
        ("redirect_uri", &q.redirect_uri),
        ("code_challenge", &q.code_challenge),
        ("code_challenge_method", &q.code_challenge_method),
        ("state", &q.state),
        ("scope", &q.scope),
        ("resource", &q.resource),
    ]
    .iter()
    .map(|(k, v)| hidden(k, v))
    .collect::<String>();
    let pw = if app.cfg.password.is_some() {
        "<label class=\"field\">rekit password<input name=\"password\" type=\"password\" class=\"mono\" autocomplete=\"current-password\" required autofocus></label>"
    } else {
        ""
    };
    let body = format!(
        "<p><b>{}</b> wants to use rekit on this server for you.</p>\
         <p class=\"small\">The approval goes to <b class=\"mono\">{}</b>.{}</p>\
         <p class=\"small muted\">It will be able to see your uploaded files and results, run rekit's analysis on them, recover and export source, \
         rename and comment functions, edit recovered source folders, and start AI runs that spend from the API keys saved in Settings › AI. \
         It can't reach anything outside rekit's data folder. You can disconnect it any time in Settings › Connector.</p>\
         <form method=\"post\" action=\"/oauth/authorize\" class=\"column\">{fields}{pw}\
         <div class=\"row2\"><button class=\"primary\" type=\"submit\" name=\"decision\" value=\"allow\">Allow</button>\
         <button class=\"secondary\" type=\"submit\" name=\"decision\" value=\"deny\" formnovalidate>Deny</button></div>\
         <p class=\"small bad\" role=\"alert\">{}</p></form>",
        html(&client.name),
        html(&host),
        if local { " That's a program on your own computer (such as Claude Code). Only allow it if you just started connecting from there." } else { "" },
        html(msg)
    );
    page(StatusCode::OK, "Connect to rekit?", &body, Some(&q.redirect_uri))
}

fn redirect_to(uri: &str, params: &[(&str, &str)]) -> Response {
    let sep = if uri.contains('?') { '&' } else { '?' };
    let q = params.iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| format!("{k}={}", enc(v))).collect::<Vec<_>>().join("&");
    let to = format!("{uri}{sep}{q}");
    let mut r = StatusCode::FOUND.into_response();
    if let Ok(h) = HeaderValue::from_str(&to) {
        r.headers_mut().insert(header::LOCATION, h);
    }
    // Keep the form-action allowance, since browsers check it on this redirect too.
    let csp = format!("default-src 'none'; form-action 'self' {}; frame-ancestors 'none'", origin_of(uri));
    if let Ok(h) = HeaderValue::from_str(&csp) {
        r.headers_mut().insert("content-security-policy", h);
    }
    r
}

pub async fn authorize_submit(
    State(app): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(q): Form<AuthRequest>,
) -> Response {
    if let Err(r) = enabled(&app) {
        return r;
    }
    let client = match validate(&app, &q) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let base = base_url(&app, &headers);
    if q.decision != "allow" {
        return redirect_to(&q.redirect_uri, &[("error", "access_denied"), ("state", &q.state), ("iss", &base)]);
    }
    if app.cfg.password.is_some() {
        let who = visitor(&app, &headers, peer);
        if let Err(ApiError(_, msg)) = crate::auth::check_password(&app, &who, &q.password).await {
            return approval_form(&app, &q, &client, &msg);
        }
    }
    let code = random_hex(32);
    {
        let mut codes = app.oauth.codes.lock().unwrap();
        let t = now();
        codes.retain(|_, c| c.expires > t);
        if codes.len() > 100 {
            return page(StatusCode::TOO_MANY_REQUESTS, "Too many requests", "<p>Too many connection attempts at once. Try again in a few minutes.</p>", None);
        }
        codes.insert(sha(&code), Code { client: q.client_id.clone(), redirect_uri: q.redirect_uri.clone(), challenge: q.code_challenge.clone(), expires: t + CODE_LIFE });
    }
    eprintln!("connector: approved {} ({})", client.name, host_of(&q.redirect_uri));
    redirect_to(&q.redirect_uri, &[("code", &code), ("state", &q.state), ("iss", &base)])
}

// ------------------------------------------------------------ tokens

#[derive(Deserialize, Default)]
pub struct TokenRequest {
    #[serde(default)]
    grant_type: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    code_verifier: String,
    #[serde(default)]
    refresh_token: String,
}

pub async fn token(State(app): State<Shared>, Form(t): Form<TokenRequest>) -> Response {
    if let Err(r) = enabled(&app) {
        return r;
    }
    let bad = |e: &str, d: &str| oauth_error(StatusCode::BAD_REQUEST, e, d);
    match t.grant_type.as_str() {
        "authorization_code" => {
            let code = app.oauth.codes.lock().unwrap().remove(&sha(&t.code));
            let Some(code) = code.filter(|c| c.expires > now()) else {
                return bad("invalid_grant", "that code is unknown, used or expired");
            };
            if code.client != t.client_id || code.redirect_uri != t.redirect_uri {
                return bad("invalid_grant", "the code was issued to another client or redirect address");
            }
            if t.code_verifier.len() < 43 || t.code_verifier.len() > 128 || s256(&t.code_verifier) != code.challenge {
                return bad("invalid_grant", "PKCE check failed");
            }
            if !app.oauth.store.lock().unwrap().clients.contains_key(&code.client) {
                return bad("invalid_client", "that client was disconnected");
            }
            Json(app.oauth.issue(&code.client)).into_response()
        }
        "refresh_token" => {
            let old = app.oauth.store.lock().unwrap().refresh.remove(&sha(&t.refresh_token));
            let Some(old) = old.filter(|r| r.expires > now()) else {
                app.oauth.save();
                return bad("invalid_grant", "that refresh token is unknown, used or expired");
            };
            if !t.client_id.is_empty() && t.client_id != old.client {
                app.oauth.save();
                return bad("invalid_grant", "that refresh token belongs to another client");
            }
            if !app.oauth.store.lock().unwrap().clients.contains_key(&old.client) {
                app.oauth.save();
                return bad("invalid_grant", "that client was disconnected");
            }
            Json(app.oauth.issue(&old.client)).into_response()
        }
        _ => bad("unsupported_grant_type", "use authorization_code or refresh_token"),
    }
}

/// RFC 7009: forget a token (Claude calls this when the connector is removed).
pub async fn revoke(State(app): State<Shared>, Form(t): Form<HashMap<String, String>>) -> Response {
    if let Some(tok) = t.get("token") {
        let h = sha(tok);
        {
            let mut st = app.oauth.store.lock().unwrap();
            st.access.remove(&h);
            st.refresh.remove(&h);
        }
        app.oauth.save();
    }
    StatusCode::OK.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_and_base64url() {
        // RFC 7636 appendix B.
        assert_eq!(s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        assert_eq!(b64url(b"f"), "Zg");
        assert_eq!(b64url(b"foob"), "Zm9vYg");
    }

    #[test]
    fn loopback_redirects_match_on_any_port() {
        let reg = vec!["http://localhost/callback".to_string(), "https://claude.ai/api/mcp/auth_callback".to_string()];
        assert!(redirect_matches(&reg, "http://localhost:3118/callback"));
        assert!(redirect_matches(&reg, "https://claude.ai/api/mcp/auth_callback"));
        assert!(!redirect_matches(&reg, "http://localhost:3118/other"));
        assert!(!redirect_matches(&reg, "http://evil.example:3118/callback"));
        assert!(loopback("http://localhost.evil.com/callback").is_none());
        assert!(loopback("http://127.0.0.1:8/cb").is_some());
    }
}

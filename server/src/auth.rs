//! Signing in: one password, a random session cookie, and a lockout after
//! repeated wrong passwords from the same address.

use crate::{ApiError, App, Shared};
use axum::extract::{ConnectInfo, FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const COOKIE: &str = "rekit_session";
const SESSION_LIFE: Duration = Duration::from_secs(7 * 24 * 3600);
const MAX_FAILS: u32 = 5;
const LOCKOUT: Duration = Duration::from_secs(15 * 60);

/// Signed-in browsers. Kept in <data>/secrets/sessions.json (only a hash of
/// each cookie, and when it expires), so restarts and updates don't sign you
/// out. Changing REKIT_PASSWORD signs everyone out.
#[derive(Default)]
pub struct Sessions {
    /// sha256(cookie) -> expiry, Unix seconds.
    live: Mutex<HashMap<String, u64>>,
    store: Option<(std::path::PathBuf, String)>,
    /// Wrong passwords by visitor address: (count, when the count started or the lockout ends).
    fails: Mutex<HashMap<String, (u32, Instant)>>,
}

pub fn random_hex(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    getrandom::fill(&mut b).expect("no system random source");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Same time whatever matches, so the password can't be guessed by timing.
fn same(a: &[u8], b: &[u8]) -> bool {
    let mut d = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        d |= (a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0xff)) as usize;
    }
    d == 0
}

pub fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

fn sha(s: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[derive(serde::Serialize, Deserialize, Default)]
struct Stored {
    salt: String,
    /// sha256(salt + password): a different password means old sessions don't count.
    password: String,
    sessions: HashMap<String, u64>,
}

impl Sessions {
    /// Sessions saved by an earlier run, if they were made with the same password.
    pub fn load(data: &std::path::Path, password: Option<&str>) -> Sessions {
        let Some(pw) = password else { return Sessions::default() };
        let path = data.join("secrets").join("sessions.json");
        let old: Stored = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let salt = if old.salt.len() == 32 { old.salt.clone() } else { random_hex(16) };
        let fp = sha(&format!("{salt}{pw}"));
        let now = unix_now();
        let live = if old.password == fp { old.sessions.into_iter().filter(|(_, e)| *e > now).collect() } else { HashMap::new() };
        let s = Sessions { live: Mutex::new(live), fails: Mutex::default(), store: Some((path, format!("{salt}:{fp}"))) };
        s.save();
        s
    }

    fn save(&self) {
        let Some((path, salt_fp)) = &self.store else { return };
        let (salt, fp) = salt_fp.split_once(':').unwrap_or_default();
        let st = Stored { salt: salt.into(), password: fp.into(), sessions: self.live.lock().unwrap().clone() };
        let Ok(b) = serde_json::to_vec(&st) else { return };
        let tmp = path.with_extension("json.new");
        #[cfg(unix)]
        let w = {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::remove_file(&tmp);
            std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)
                .and_then(|mut f| std::io::Write::write_all(&mut f, &b))
        };
        #[cfg(not(unix))]
        let w = std::fs::write(&tmp, &b);
        if w.is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }

    fn token(&self, headers: &HeaderMap) -> Option<String> {
        let t = cookie_value(headers, COOKIE)?;
        let key = sha(t);
        let mut live = self.live.lock().unwrap();
        match live.get(&key) {
            Some(&exp) if exp > unix_now() => Some(key),
            Some(_) => {
                live.remove(&key);
                None
            }
            None => None,
        }
    }

    pub fn signed_in(&self, app: &App, headers: &HeaderMap) -> bool {
        app.cfg.password.is_none() || self.token(headers).is_some()
    }
}

/// A signed-in request. Requests that change something must also carry the
/// `X-Rekit: 1` header, which a page on another site can't add without the
/// browser asking this server first (and it says no): no cross-site forgery.
pub struct SignedIn {
    pub session: String,
}

impl FromRequestParts<Shared> for SignedIn {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &Shared) -> Result<Self, ApiError> {
        if parts.method != Method::GET && parts.method != Method::HEAD && parts.headers.get("x-rekit").map(|v| v.as_bytes()) != Some(b"1") {
            return Err(ApiError(StatusCode::FORBIDDEN, "missing X-Rekit header".into()));
        }
        if app.cfg.password.is_none() {
            return Ok(SignedIn { session: "local".into() });
        }
        match app.sessions.token(&parts.headers) {
            Some(session) => Ok(SignedIn { session }),
            None => Err(ApiError(StatusCode::UNAUTHORIZED, "Signed out. Reload the page to sign in again.".into())),
        }
    }
}

pub fn visitor(app: &App, headers: &HeaderMap, peer: SocketAddr) -> String {
    if app.cfg.trust_proxy {
        // The proxy appends the address it saw, so the last entry is the one to trust.
        if let Some(last) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return last.to_string();
        }
    }
    peer.ip().to_string()
}

#[derive(Deserialize)]
pub struct LoginBody {
    password: String,
}

fn set_cookie(app: &App, value: &str, max_age: u64) -> String {
    format!(
        "{COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{}",
        if app.cfg.secure_cookie { "; Secure" } else { "" }
    )
}

pub async fn login(
    State(app): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<LoginBody>,
) -> Response {
    if headers.get("x-rekit").map(|v| v.as_bytes()) != Some(b"1") {
        return ApiError(StatusCode::FORBIDDEN, "missing X-Rekit header".into()).into_response();
    }
    if app.cfg.password.is_none() {
        return Json(json!({ "ok": true })).into_response();
    }
    let who = visitor(&app, &headers, peer);
    if let Err(e) = check_password(&app, &who, &body.password).await {
        return e.into_response();
    }
    let token = random_hex(32);
    {
        let mut live = app.sessions.live.lock().unwrap();
        let t = unix_now();
        live.retain(|_, exp| *exp > t);
        live.insert(sha(&token), t + SESSION_LIFE.as_secs());
    }
    app.sessions.save();
    (
        [(header::SET_COOKIE, set_cookie(&app, &token, SESSION_LIFE.as_secs()))],
        Json(json!({ "ok": true })),
    )
        .into_response()
}

pub async fn logout(State(app): State<Shared>, headers: HeaderMap) -> Response {
    if let Some(t) = cookie_value(&headers, COOKIE) {
        app.sessions.live.lock().unwrap().remove(&sha(t));
        app.sessions.save();
    }
    ([(header::SET_COOKIE, set_cookie(&app, "", 0))], Json(json!({ "ok": true }))).into_response()
}

/// Check the password for `who` (a visitor address), with the lockout after
/// repeated wrong guesses. Used by the sign-in page and the connector's approval page.
pub async fn check_password(app: &App, who: &str, given: &str) -> Result<(), ApiError> {
    let Some(password) = app.cfg.password.as_deref() else { return Ok(()) };
    let who = who.to_string();
    let now = Instant::now();
    {
        let mut fails = app.sessions.fails.lock().unwrap();
        fails.retain(|_, (_, t)| now.duration_since(*t) < LOCKOUT || *t > now);
        if let Some(&(n, until)) = fails.get(&who) {
            if n >= MAX_FAILS && until > now {
                let mins = (until - now).as_secs() / 60 + 1;
                return Err(ApiError(
                    StatusCode::TOO_MANY_REQUESTS,
                    format!("Too many wrong passwords. Try again in {mins} minute{}.", if mins == 1 { "" } else { "s" }),
                ));
            }
        }
    }
    if !same(given.as_bytes(), password.as_bytes()) {
        {
            let mut fails = app.sessions.fails.lock().unwrap();
            let e = fails.entry(who.clone()).or_insert((0, now));
            e.0 += 1;
            if e.0 >= MAX_FAILS {
                e.1 = now + LOCKOUT;
                eprintln!("sign-in: {who} locked out for 15 minutes after {MAX_FAILS} wrong passwords");
            }
        }
        // Slow down guessing.
        tokio::time::sleep(Duration::from_millis(800)).await;
        return Err(ApiError(StatusCode::UNAUTHORIZED, "Wrong password.".into()));
    }
    app.sessions.fails.lock().unwrap().remove(&who);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::same;

    #[test]
    fn password_compare() {
        assert!(same(b"correct horse", b"correct horse"));
        assert!(!same(b"correct horse", b"correct hors"));
        assert!(!same(b"correct horse", b"correct horsf"));
        assert!(!same(b"", b"x"));
        assert!(same(b"", b""));
    }
}

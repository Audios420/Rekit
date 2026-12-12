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

#[derive(Default)]
pub struct Sessions {
    live: Mutex<HashMap<String, Instant>>,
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

impl Sessions {
    fn token(&self, headers: &HeaderMap) -> Option<String> {
        let t = cookie_value(headers, COOKIE)?;
        let mut live = self.live.lock().unwrap();
        match live.get(t) {
            Some(&exp) if exp > Instant::now() => Some(t.to_string()),
            Some(_) => {
                live.remove(t);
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

fn visitor(app: &App, headers: &HeaderMap, peer: SocketAddr) -> String {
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
    let Some(password) = app.cfg.password.as_deref() else {
        return Json(json!({ "ok": true })).into_response();
    };
    let who = visitor(&app, &headers, peer);
    let now = Instant::now();
    {
        let mut fails = app.sessions.fails.lock().unwrap();
        fails.retain(|_, (_, t)| now.duration_since(*t) < LOCKOUT || *t > now);
        if let Some(&(n, until)) = fails.get(&who) {
            if n >= MAX_FAILS && until > now {
                let mins = (until - now).as_secs() / 60 + 1;
                return ApiError(
                    StatusCode::TOO_MANY_REQUESTS,
                    format!("Too many wrong passwords. Try again in {mins} minute{}.", if mins == 1 { "" } else { "s" }),
                )
                .into_response();
            }
        }
    }
    if !same(body.password.as_bytes(), password.as_bytes()) {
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
        return ApiError(StatusCode::UNAUTHORIZED, "Wrong password.".into()).into_response();
    }
    app.sessions.fails.lock().unwrap().remove(&who);
    let token = random_hex(32);
    {
        let mut live = app.sessions.live.lock().unwrap();
        live.retain(|_, exp| *exp > now);
        live.insert(token.clone(), now + SESSION_LIFE);
    }
    (
        [(header::SET_COOKIE, set_cookie(&app, &token, SESSION_LIFE.as_secs()))],
        Json(json!({ "ok": true })),
    )
        .into_response()
}

pub async fn logout(State(app): State<Shared>, headers: HeaderMap) -> Response {
    if let Some(t) = cookie_value(&headers, COOKIE) {
        app.sessions.live.lock().unwrap().remove(t);
    }
    ([(header::SET_COOKIE, set_cookie(&app, "", 0))], Json(json!({ "ok": true }))).into_response()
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

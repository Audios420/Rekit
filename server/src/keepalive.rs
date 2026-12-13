//! Answers that may take minutes, through a proxy that won't wait that long.
//!
//! Cloudflare (in front of many servers) gives up on a request when no answer
//! has started after 100 seconds, and the page sees "HTTP 524". So when an
//! answer isn't ready after a few seconds, the headers go out at once with a
//! space, then another space every 15 seconds, then the JSON. JSON allows
//! leading spaces, so the page reads it like any other answer. A failure that
//! late can't change the status any more: it comes as {"__rekit_error": ...},
//! marked with the x-rekit-slow header so the page knows to look.
//!
//! If the page goes away, the work stops, the same as before (a job started
//! along the way keeps going: it belongs to the server).

use crate::ApiError;
use axum::body::Body;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::future::Future;
use std::time::Duration;
use tokio::task::JoinHandle;

/// How long to wait before starting the answer with spaces.
const QUICK: Duration = Duration::from_secs(5);
/// Spaces this often after that: well under any proxy's idle limit.
const EVERY: Duration = Duration::from_secs(15);

/// Stops the work when the answer is dropped (the page went away).
struct AbortOnDrop<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

type Answer = Result<Value, ApiError>;

fn joined(r: Result<Answer, tokio::task::JoinError>) -> Answer {
    r.unwrap_or_else(|e| Err(ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("the server hit a problem: {e}"))))
}

fn late_bytes(a: Answer) -> Vec<u8> {
    let v = match a {
        Ok(v) => v,
        Err(ApiError(_, e)) => json!({ "__rekit_error": e }),
    };
    serde_json::to_vec(&v).unwrap_or_default()
}

pub async fn answer<F>(work: F) -> Response
where
    F: Future<Output = Answer> + Send + 'static,
{
    answer_after(work, QUICK, EVERY).await
}

pub async fn answer_after<F>(work: F, quick: Duration, every: Duration) -> Response
where
    F: Future<Output = Answer> + Send + 'static,
{
    let mut task = AbortOnDrop(tokio::spawn(work));
    if let Ok(r) = tokio::time::timeout(quick, &mut task.0).await {
        return match joined(r) {
            Ok(v) => Json(v).into_response(),
            Err(e) => e.into_response(),
        };
    }
    let first = futures_util::stream::once(async { Ok::<_, std::convert::Infallible>(b" ".to_vec()) });
    let rest = futures_util::stream::unfold(Some(task), move |state| async move {
        let mut task = state?;
        tokio::select! {
            r = &mut task.0 => Some((Ok(late_bytes(joined(r))), None)),
            _ = tokio::time::sleep(every) => Some((Ok(b" ".to_vec()), Some(task))),
        }
    });
    use futures_util::StreamExt;
    let mut res = Response::new(Body::from_stream(first.chain(rest)));
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    h.insert("x-rekit-slow", HeaderValue::from_static("1"));
    // Caddy and nginx: pass each space on as it comes.
    h.insert("x-accel-buffering", HeaderValue::from_static("no"));
    res
}

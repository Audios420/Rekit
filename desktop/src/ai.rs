//! Explain: ask Claude what a function does, and for a name and comments.
//!
//! Only runs when you click Explain. The window gathers what rekit already
//! shows for the function (decompiled C, disassembly, callers, callees, your
//! names) and this module sends it to the Anthropic API, then hands back a
//! summary, a suggested name and suggested comments. Nothing is saved here:
//! the window applies only what you tick, through `rekit rename` / `rekit comment`.
//!
//! The API key lives in the operating system's credential store (Windows
//! Credential Manager), never in localStorage or the .rekit.json project file,
//! and never goes back to the page.
//!
//! The request itself is in ai_core.rs, shared with the web server.

pub use crate::ai_core::{AiOptions, Explanation, FnContext};
use serde::Serialize;

const KEYRING_SERVICE: &str = "rekit";
const KEYRING_USER: &str = "anthropic-api-key";

// ------------------------------------------------------------ the key

fn entry() -> Result<keyring::Entry, String> {
    keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER).map_err(|e| format!("credential store: {e}"))
}

fn stored_key() -> Option<String> {
    entry().ok()?.get_password().ok().filter(|k| !k.trim().is_empty())
}

/// The key to use: the one saved in Settings, else $ANTHROPIC_API_KEY.
pub fn api_key() -> Option<String> {
    stored_key().or_else(|| std::env::var("ANTHROPIC_API_KEY").ok().filter(|k| !k.trim().is_empty()))
}

#[derive(Serialize)]
pub struct KeyStatus {
    /// "saved", "environment" or "none".
    source: &'static str,
    /// Last 4 characters, so you can tell which key it is.
    hint: Option<String>,
}

#[tauri::command]
pub fn ai_key_status() -> KeyStatus {
    let tail = |k: &str| k.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect::<String>();
    if let Some(k) = stored_key() {
        return KeyStatus { source: "saved", hint: Some(tail(&k)) };
    }
    match std::env::var("ANTHROPIC_API_KEY") {
        Ok(k) if !k.trim().is_empty() => KeyStatus { source: "environment", hint: Some(tail(&k)) },
        _ => KeyStatus { source: "none", hint: None },
    }
}

#[tauri::command]
pub fn ai_set_key(key: String) -> Result<(), String> {
    let key = key.trim();
    if key.is_empty() {
        return Err("paste a key first".into());
    }
    if key.len() > 400 || key.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("that doesn't look like an API key".into());
    }
    entry()?.set_password(key).map_err(|e| format!("could not save the key: {e}"))
}

#[tauri::command]
pub fn ai_clear_key() -> Result<(), String> {
    match entry()?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(format!("could not remove the key: {e}")),
    }
}

// ------------------------------------------------------------ agents (Settings › AI › Agents)
//
// The list is a JSON file in the app's config folder; each agent's key is in
// the credential store under "provider-key:<id>". The first, built-in agent
// uses the key above, so a key saved before agents existed keeps working.

use crate::providers::{self, Provider};
use tauri::Manager;

fn list_file(app: &tauri::AppHandle) -> Result<std::path::PathBuf, String> {
    Ok(app.path().app_config_dir().map_err(|e| e.to_string())?.join("providers.json"))
}

fn provider_entry(id: &str) -> Result<keyring::Entry, String> {
    keyring::Entry::new(KEYRING_SERVICE, &format!("provider-key:{id}")).map_err(|e| format!("credential store: {e}"))
}

pub fn key_for(id: &str) -> Option<String> {
    if id == providers::DEFAULT_ID {
        return api_key();
    }
    provider_entry(id).ok()?.get_password().ok().filter(|k| !k.trim().is_empty())
}

pub fn provider_list(app: &tauri::AppHandle) -> Vec<Provider> {
    list_file(app).map(|f| providers::load(&f)).unwrap_or_else(|_| providers::default_list())
}

/// The agents to use now, in order (and the ones left out, with why).
pub fn chain(app: &tauri::AppHandle, start: &str) -> (Vec<providers::Ready>, Vec<String>) {
    providers::chain(&provider_list(app), &key_for, start)
}

fn view(app: &tauri::AppHandle) -> serde_json::Value {
    let st = ai_key_status();
    let tail = |k: &str| k.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect::<String>();
    serde_json::Value::Array(
        provider_list(app)
            .into_iter()
            .map(|p| {
                let k = key_for(&p.id);
                let mut v = serde_json::to_value(&p).unwrap_or_default();
                v["has_key"] = serde_json::json!(k.is_some());
                v["key_hint"] = serde_json::json!(k.as_deref().map(tail));
                v["key_source"] = serde_json::json!(if p.id == providers::DEFAULT_ID { st.source } else if k.is_some() { "saved" } else { "none" });
                v["local"] = serde_json::json!(providers::is_local(&p));
                v
            })
            .collect(),
    )
}

#[tauri::command]
pub fn providers_get(app: tauri::AppHandle) -> serde_json::Value {
    view(&app)
}

#[tauri::command]
pub fn providers_set(app: tauri::AppHandle, list: Vec<Provider>) -> Result<serde_json::Value, String> {
    let old = provider_list(&app);
    let list = providers::validate(list)?;
    providers::save(&list_file(&app)?, &list)?;
    for p in old.iter().filter(|o| o.id != providers::DEFAULT_ID && !list.iter().any(|n| n.id == o.id)) {
        if let Ok(e) = provider_entry(&p.id) {
            let _ = e.delete_credential();
        }
    }
    Ok(view(&app))
}

#[tauri::command]
pub fn provider_set_key(app: tauri::AppHandle, id: String, key: String) -> Result<serde_json::Value, String> {
    if id == providers::DEFAULT_ID {
        ai_set_key(key)?;
        return Ok(view(&app));
    }
    if !provider_list(&app).iter().any(|p| p.id == id) {
        return Err("save the agent first, then its key".into());
    }
    let key = key.trim();
    if key.is_empty() || key.len() > 400 || key.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("that doesn't look like an API key".into());
    }
    provider_entry(&id)?.set_password(key).map_err(|e| format!("could not save the key: {e}"))?;
    Ok(view(&app))
}

#[tauri::command]
pub fn provider_clear_key(app: tauri::AppHandle, id: String) -> Result<serde_json::Value, String> {
    if id == providers::DEFAULT_ID {
        ai_clear_key()?;
    } else {
        match provider_entry(&id)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => {}
            Err(e) => return Err(format!("could not remove the key: {e}")),
        }
    }
    Ok(view(&app))
}

#[tauri::command]
pub async fn provider_test(app: tauri::AppHandle, id: String) -> Result<serde_json::Value, String> {
    let (chain, skipped) = chain(&app, &id);
    let r = chain.into_iter().find(|r| r.provider.id == id).ok_or_else(|| {
        if skipped.is_empty() { "That agent is turned off.".to_string() } else { skipped.join("; ") }
    })?;
    providers::test(&r).await
}

/// Ask about one function, trying the agents in order. Runs off the UI thread (async command).
#[tauri::command]
pub async fn ai_explain(app: tauri::AppHandle, context: FnContext, options: AiOptions) -> Result<Explanation, String> {
    let (chain, skipped) = chain(&app, "");
    crate::ai_core::explain_chain(&chain, &skipped, &context, &options).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ai_core::tests::{ctx, reply};
    use serde_json::json;

    /// The whole path through a fake Anthropic server: headers, body, answer.
    #[test]
    fn explain_against_a_fake_server() {
        let _turn = crate::ai_core::tests::FAKE_API.lock().unwrap_or_else(|e| e.into_inner());
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let answer = reply(json!({
            "summary": "s", "name": "lose_life", "name_reason": "r", "function_comment": "c",
            "comments": [{ "address": "0x401005", "text": "t" }], "confidence": "medium"
        }));
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 65536];
            loop {
                let n = sock.read(&mut chunk).unwrap();
                buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buf).to_string();
                if let Some(h) = text.find("\r\n\r\n") {
                    let len = text[..h]
                        .lines()
                        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                        .unwrap_or(0);
                    if buf.len() >= h + 4 + len {
                        break;
                    }
                }
            }
            write!(sock, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}", answer.len(), answer).unwrap();
            String::from_utf8_lossy(&buf).to_string()
        });
        std::env::set_var("REKIT_ANTHROPIC_URL", format!("http://127.0.0.1:{port}/v1/messages"));
        std::env::set_var("ANTHROPIC_API_KEY", "sk-test-key");
        let opts = AiOptions { model: String::new(), effort: "high".into() };
        let (chain, skipped) = providers::chain(&providers::default_list(), &key_for, "");
        let got = tauri::async_runtime::block_on(crate::ai_core::explain_chain(&chain, &skipped, &ctx(), &opts));
        let request = server.join().unwrap().to_ascii_lowercase();
        if stored_key().is_none() {
            assert!(request.contains("x-api-key: sk-test-key"));
        }
        assert!(request.contains("anthropic-version: 2026-10-21"));
        assert!(request.contains("anthropic-beta: server-side-fallback-2026-07-01"));
        assert!(request.contains("\"effort\":\"high\""));
        let e = got.unwrap();
        assert_eq!(e.name, "lose_life");
        assert_eq!(e.comments.len(), 1);
    }
}

//! Explain's Anthropic API key on the server: saved from Settings into
//! <data>/secrets/anthropic-key (readable only by rekit-web's user), or
//! ANTHROPIC_API_KEY. It is never sent back to the page; only its last 4
//! characters are shown.

use crate::App;
use serde::Serialize;
use std::path::PathBuf;

#[derive(Serialize)]
pub struct KeyStatus {
    source: &'static str,
    hint: Option<String>,
}

fn key_file(app: &App) -> PathBuf {
    app.cfg.data.join("secrets").join("anthropic-key")
}

fn saved(app: &App) -> Option<String> {
    std::fs::read_to_string(key_file(app)).ok().map(|k| k.trim().to_string()).filter(|k| !k.is_empty())
}

fn from_env() -> Option<String> {
    std::env::var("ANTHROPIC_API_KEY").ok().map(|k| k.trim().to_string()).filter(|k| !k.is_empty())
}

pub fn get(app: &App) -> Option<String> {
    saved(app).or_else(from_env)
}

fn tail(k: &str) -> String {
    let n = k.chars().count();
    k.chars().skip(n.saturating_sub(4)).collect()
}

pub fn status(app: &App) -> KeyStatus {
    if let Some(k) = saved(app) {
        return KeyStatus { source: "saved", hint: Some(tail(&k)) };
    }
    match from_env() {
        Some(k) => KeyStatus { source: "environment", hint: Some(tail(&k)) },
        None => KeyStatus { source: "none", hint: None },
    }
}

pub fn set(app: &App, key: &str) -> Result<(), String> {
    let key = key.trim();
    if key.is_empty() {
        return Err("paste a key first".into());
    }
    if key.len() > 400 || key.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("that doesn't look like an API key".into());
    }
    let file = key_file(app);
    let dir = file.parent().unwrap();
    std::fs::create_dir_all(dir).map_err(|e| format!("could not save the key: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        let tmp = dir.join(".anthropic-key.new");
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("could not save the key: {e}"))?;
        std::io::Write::write_all(&mut f, key.as_bytes()).map_err(|e| format!("could not save the key: {e}"))?;
        std::fs::rename(&tmp, &file).map_err(|e| format!("could not save the key: {e}"))
    }
    #[cfg(not(unix))]
    std::fs::write(&file, key).map_err(|e| format!("could not save the key: {e}"))
}

pub fn clear(app: &App) -> Result<(), String> {
    match std::fs::remove_file(key_file(app)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("could not remove the key: {e}")),
    }
}

// ------------------------------------------------------------ agents (Settings › AI › Agents)
//
// The list of agents is kept in <data>/secrets/providers.json and their keys
// in <data>/secrets/provider-keys.json (0600). The first, built-in agent
// ("anthropic") uses the key above, so a key saved before agents existed
// keeps working.

use crate::providers::{self, Provider};
use std::collections::BTreeMap;

fn list_file(app: &App) -> PathBuf {
    app.cfg.data.join("secrets").join("providers.json")
}

fn keys_file(app: &App) -> PathBuf {
    app.cfg.data.join("secrets").join("provider-keys.json")
}

pub fn providers(app: &App) -> Vec<Provider> {
    providers::load(&list_file(app))
}

fn other_keys(app: &App) -> BTreeMap<String, String> {
    std::fs::read(keys_file(app)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn write_private(file: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    let dir = file.parent().unwrap();
    std::fs::create_dir_all(dir).map_err(|e| format!("could not save: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let tmp = file.with_extension("new");
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).map_err(|e| format!("could not save: {e}"))?;
        std::io::Write::write_all(&mut f, bytes).map_err(|e| format!("could not save: {e}"))?;
        std::fs::rename(&tmp, file).map_err(|e| format!("could not save: {e}"))
    }
    #[cfg(not(unix))]
    std::fs::write(file, bytes).map_err(|e| format!("could not save: {e}"))
}

/// An agent's key: the original Anthropic key for the built-in agent.
pub fn key_for(app: &App, id: &str) -> Option<String> {
    if id == providers::DEFAULT_ID {
        return get(app);
    }
    other_keys(app).get(id).cloned().filter(|k| !k.is_empty())
}

pub fn set_key_for(app: &App, id: &str, key: &str) -> Result<(), String> {
    if id == providers::DEFAULT_ID {
        return set(app, key);
    }
    if !providers(app).iter().any(|p| p.id == id) {
        return Err("save the agent first, then its key".into());
    }
    let key = key.trim();
    if key.is_empty() {
        return Err("paste a key first".into());
    }
    if key.len() > 400 || key.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("that doesn't look like an API key".into());
    }
    let mut all = other_keys(app);
    all.insert(id.to_string(), key.to_string());
    write_private(&keys_file(app), &serde_json::to_vec(&all).unwrap_or_default())
}

pub fn clear_key_for(app: &App, id: &str) -> Result<(), String> {
    if id == providers::DEFAULT_ID {
        return clear(app);
    }
    let mut all = other_keys(app);
    if all.remove(id).is_some() {
        write_private(&keys_file(app), &serde_json::to_vec(&all).unwrap_or_default())?;
    }
    Ok(())
}

/// The list for the page: each agent with whether it has a key and its last 4 characters.
pub fn providers_view(app: &App) -> serde_json::Value {
    let list = providers(app);
    let st = status(app);
    serde_json::Value::Array(
        list.into_iter()
            .map(|p| {
                let k = key_for(app, &p.id);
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

pub fn set_providers(app: &App, list: Vec<Provider>) -> Result<(), String> {
    let list = providers::validate(list)?;
    providers::save(&list_file(app), &list)?;
    // Forget the keys of agents that were removed.
    let mut all = other_keys(app);
    let before = all.len();
    all.retain(|id, _| list.iter().any(|p| &p.id == id));
    if all.len() != before {
        write_private(&keys_file(app), &serde_json::to_vec(&all).unwrap_or_default())?;
    }
    Ok(())
}

/// The agents to use now, in order (and the ones left out, with why).
pub fn chain(app: &App, start: &str) -> (Vec<providers::Ready>, Vec<String>) {
    providers::chain(&providers(app), &|id| key_for(app, id), start)
}

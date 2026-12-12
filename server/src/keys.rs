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

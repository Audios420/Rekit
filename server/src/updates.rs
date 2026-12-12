//! Updates, seen from the website. The updating itself is done by update.sh,
//! run by systemd on the server (outside this container), so the site never
//! controls Docker. The site can only:
//! - read the updater's status file (<REKIT_UPDATES_DIR>/status.json, mounted read-only), and
//! - drop a request, "check" or "update", in <REKIT_UPDATES_INBOX>/request.

use crate::App;
use serde_json::{json, Value};
use std::path::PathBuf;

fn dirs() -> (Option<PathBuf>, Option<PathBuf>) {
    let get = |k| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    (get("REKIT_UPDATES_DIR"), get("REKIT_UPDATES_INBOX"))
}

/// What the Settings › Updates section shows.
pub fn status(_app: &App) -> Value {
    status_in(dirs())
}

pub fn status_in((dir, inbox): (Option<PathBuf>, Option<PathBuf>)) -> Value {
    let (Some(dir), Some(inbox)) = (dir, inbox) else {
        return json!({ "set_up": false, "web_version": env!("CARGO_PKG_VERSION") });
    };
    let mut s: Value = std::fs::read(dir.join("status.json"))
        .ok()
        .filter(|b| b.len() < 64 * 1024)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({ "state": "unknown" }));
    let pending = inbox.join("request").is_file();
    // The updater runs as root and makes the inbox ours; if it never ran, the site can't ask it anything.
    let set_up = dir.join("status.json").is_file() || writable(&inbox);
    if let Some(o) = s.as_object_mut() {
        o.insert("set_up".into(), json!(set_up));
        o.insert("pending".into(), json!(pending));
        o.insert("web_version".into(), json!(env!("CARGO_PKG_VERSION")));
    }
    s
}

fn writable(dir: &std::path::Path) -> bool {
    let probe = dir.join(".probe");
    let ok = std::fs::write(&probe, b"").is_ok();
    let _ = std::fs::remove_file(&probe);
    ok
}

/// Ask the updater to check GitHub ("check") or to update now ("update").
pub fn request(_app: &App, action: &str) -> Result<(), String> {
    request_in(dirs().1, action)
}

pub fn request_in(inbox: Option<PathBuf>, action: &str) -> Result<(), String> {
    if action != "check" && action != "update" {
        return Err("unknown update action".into());
    }
    let inbox = inbox.ok_or("Updates aren't set up on this server (see server/README-FOR-AI-AGENT.md: Updates).")?;
    let tmp = inbox.join(".request.new");
    std::fs::write(&tmp, action)
        .and_then(|_| std::fs::rename(&tmp, inbox.join("request")))
        .map_err(|e| format!("Couldn't ask the updater ({e}). Run server/deploy.sh once to set updates up."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_and_status() {
        let d = std::env::temp_dir().join(format!("rekit-upd-{}", crate::auth::random_hex(4)));
        let inbox = d.join("inbox");
        std::fs::create_dir_all(&inbox).unwrap();
        let both = || (Some(d.clone()), Some(inbox.clone()));

        assert_eq!(status_in((None, None))["set_up"], false);
        assert!(request_in(None, "update").is_err());
        assert!(request_in(Some(inbox.clone()), "rm -rf /").is_err());

        let s = status_in(both());
        assert_eq!((s["set_up"].clone(), s["pending"].clone(), s["state"].clone()), (json!(true), json!(false), json!("unknown")));

        request_in(Some(inbox.clone()), "update").unwrap();
        assert_eq!(std::fs::read_to_string(inbox.join("request")).unwrap(), "update");
        assert_eq!(status_in(both())["pending"], true);

        std::fs::write(d.join("status.json"), r#"{"state":"available","latest":"abc123","auto":true}"#).unwrap();
        let s = status_in(both());
        assert_eq!((s["state"].clone(), s["latest"].clone()), (json!("available"), json!("abc123")));

        // A broken status file is not passed through.
        std::fs::write(d.join("status.json"), "not json").unwrap();
        assert_eq!(status_in(both())["state"], "unknown");
        let _ = std::fs::remove_dir_all(d);
    }
}

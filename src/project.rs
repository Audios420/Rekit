//! Your work on a binary: function names and comments, saved beside it as
//! `<file>.rekit.json` and applied every time rekit analyzes that file.

use crate::analysis::Analysis;
use crate::json::{self, hex, Json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const VERSION: u64 = 1;

#[derive(Debug, Clone, Default)]
pub struct Project {
    pub path: PathBuf,
    /// FNV-1a 64 of the binary the project was made for.
    pub file_hash: u64,
    pub names: BTreeMap<u64, String>,
    pub comments: BTreeMap<u64, String>,
    /// The binary on disk no longer matches the hash in the project file.
    pub stale: bool,
}

pub fn fnv1a64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// `game.exe` -> `game.exe.rekit.json`
pub fn path_for(binary: &Path) -> PathBuf {
    let mut p = binary.as_os_str().to_owned();
    p.push(".rekit.json");
    PathBuf::from(p)
}

/// A name is safe to show and to feed back into `--at`: identifier-like, no spaces.
pub fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && name.len() <= 200
        && chars.all(|c| c.is_ascii_alphanumeric() || "_.$@:<>~".contains(c))
        && !name.starts_with("sub_")
}

fn parse_addr(s: &str) -> Option<u64> {
    u64::from_str_radix(s.strip_prefix("0x")?, 16).ok()
}

impl Project {
    /// Load the project for `binary` if one exists, else an empty one.
    pub fn load(binary: &Path, data: &[u8]) -> Result<Project, String> {
        let path = path_for(binary);
        let hash = fnv1a64(data);
        let mut p = Project {
            path: path.clone(),
            file_hash: hash,
            ..Default::default()
        };
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(p),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let j = json::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        if j.get("version").and_then(Json::as_u64) != Some(VERSION) {
            return Err(format!("{}: unsupported project version", path.display()));
        }
        let saved = j
            .get("file_hash")
            .and_then(Json::as_str)
            .and_then(parse_addr);
        p.stale = saved.is_some_and(|h| h != hash);
        for (k, v) in j.get("names").map(Json::fields).unwrap_or_default() {
            if let (Some(a), Some(n)) = (parse_addr(k), v.as_str()) {
                if valid_name(n) {
                    p.names.insert(a, n.to_string());
                }
            }
        }
        for (k, v) in j.get("comments").map(Json::fields).unwrap_or_default() {
            if let (Some(a), Some(c)) = (parse_addr(k), v.as_str()) {
                p.comments.insert(a, c.chars().take(2000).collect());
            }
        }
        Ok(p)
    }

    pub fn to_json(&self) -> Json {
        let names = self
            .names
            .iter()
            .map(|(a, n)| (format!("{a:#x}"), Json::from(n.clone())))
            .collect();
        let comments = self
            .comments
            .iter()
            .map(|(a, c)| (format!("{a:#x}"), Json::from(c.clone())))
            .collect();
        Json::obj()
            .field("version", VERSION)
            .field("file_hash", hex(self.file_hash))
            .field("names", Json::Obj(names))
            .field("comments", Json::Obj(comments))
            .build()
    }

    /// Write atomically: a crash mid-save never leaves a half-written project.
    pub fn save(&self) -> Result<(), String> {
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, self.to_json().pretty() + "\n")
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| format!("{}: {e}", self.path.display()))
    }

    /// Apply names to an analysis: functions get renamed, other addresses get labels.
    pub fn apply(&self, an: &mut Analysis) {
        for (&addr, name) in &self.names {
            match an.functions.get_mut(&addr) {
                Some(f) => f.name = name.clone(),
                None => {
                    an.labels.insert(addr, name.clone());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_validated() {
        assert!(valid_name("player_update"));
        assert!(valid_name("Game::Tick"));
        assert!(!valid_name("1abc"));
        assert!(!valid_name("has space"));
        assert!(!valid_name("sub_401000"), "reserved for auto names");
        assert!(!valid_name(""));
    }

    #[test]
    fn save_load_round_trip_and_staleness() {
        let dir = std::env::temp_dir().join(format!("rekit-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("game.exe");
        let data = b"MZ fake game".to_vec();
        let mut p = Project::load(&bin, &data).unwrap();
        assert!(p.names.is_empty() && !p.stale);
        p.names.insert(0x401000, "update_player".into());
        p.comments
            .insert(0x401010, "checks \"lives\"\nthen jumps".into());
        p.save().unwrap();

        let q = Project::load(&bin, &data).unwrap();
        assert_eq!(
            q.names.get(&0x401000).map(String::as_str),
            Some("update_player")
        );
        assert_eq!(
            q.comments.get(&0x401010).map(String::as_str),
            Some("checks \"lives\"\nthen jumps")
        );
        assert!(!q.stale);
        assert!(Project::load(&bin, b"different bytes").unwrap().stale);

        std::fs::write(path_for(&bin), "{ not json").unwrap();
        assert!(Project::load(&bin, &data).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}

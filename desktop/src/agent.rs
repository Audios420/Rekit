//! Clean up and Make it build, in the window: Claude works through a whole
//! recovered source folder (agent_core.rs), on a copy, with your API key.
//!
//! `agent_scan` looks at a folder and estimates the cost; `agent_start` runs
//! and sends progress to the window as "agent-event" events (log lines and
//! the money spent so far); `agent_cancel` stops it.

use crate::agent_core::{self, AgentOptions, Control, Event, Outcome, Scan};
use serde::Serialize;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Mutex;
use tauri::{Emitter, Manager};

/// Runs in progress, by the id the window gave them, and the ones asked to stop.
#[derive(Default)]
pub struct AgentRuns {
    live: Mutex<HashSet<u64>>,
    stop: Mutex<HashSet<u64>>,
}

#[derive(Clone, Serialize)]
struct AgentEvent {
    id: u64,
    #[serde(flatten)]
    event: Event,
}

#[tauri::command]
pub async fn agent_scan(app: tauri::AppHandle, dir: String, effort: Option<String>) -> Result<Scan, String> {
    let effort = effort.unwrap_or_else(|| "medium".into());
    let list = crate::ai::provider_list(&app);
    tauri::async_runtime::spawn_blocking(move || {
        agent_core::scan(&PathBuf::from(dir), &effort).map(|mut s| {
            agent_core::add_provider_estimates(&mut s, &list, &effort);
            s
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn agent_start(app: tauri::AppHandle, id: u64, dir: String, options: AgentOptions) -> Result<Outcome, String> {
    let (chain, skipped) = crate::ai::chain(&app, &options.start);
    {
        let runs = app.state::<AgentRuns>();
        if !runs.live.lock().unwrap().insert(id) {
            return Err("that run is already going".into());
        }
    }
    let app2 = app.clone();
    let cancelled = move || app2.state::<AgentRuns>().stop.lock().unwrap().contains(&id);
    let app3 = app.clone();
    let event = move |e: Event| {
        let _ = app3.emit("agent-event", AgentEvent { id, event: e });
    };
    let ctl = Control { cancelled: &cancelled, event: &event };
    let r = agent_core::run(&chain, &skipped, &PathBuf::from(dir), &options, &ctl).await;
    let runs = app.state::<AgentRuns>();
    runs.live.lock().unwrap().remove(&id);
    runs.stop.lock().unwrap().remove(&id);
    r
}

/// Stop a run. False if it wasn't running.
#[tauri::command]
pub fn agent_cancel(runs: tauri::State<'_, AgentRuns>, id: u64) -> bool {
    if !runs.live.lock().unwrap().contains(&id) {
        return false;
    }
    runs.stop.lock().unwrap().insert(id);
    true
}

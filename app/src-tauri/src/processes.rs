//! Agents → Running on this computer: Keylo's own processes (agents' MCP servers, keylo commands,
//! sandboxes, other copies of the app), and stopping them. The rules and the safety checks live in
//! keylo_platform::processes; this is the window's side.

use keylo_core::diag;
use keylo_platform::processes::{self, KeyloProcess, Role, StopError};
use serde::{Deserialize, Serialize};
use tauri::State;

use crate::commands::Res;
use crate::AppState;

/// A process the user chose to stop, as the list showed it: its id and when it started.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Target {
    pid: u32,
    started_ms: i64,
}

/// What stopping did: how many stopped, and why the others didn't.
#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct StopReport {
    stopped: usize,
    failed: Vec<String>,
}

fn log_stop(pid: u32, what: &str) {
    diag::info("processes", format!("stopped Keylo process {pid} ({what})"));
}

/// Keylo's processes running as you, except this window.
#[tauri::command]
pub async fn keylo_processes() -> Res<Vec<ProcessDto>> {
    tauri::async_runtime::spawn_blocking(|| {
        let dir = keylo_core::paths::data_dir();
        let list = processes::list(processes::system(), std::process::id());
        keylo_core::mcp_notes::tidy(&dir, &list.iter().map(|p| p.pid).collect::<Vec<_>>());
        list.into_iter()
            .map(|process| {
                let note = matches!(process.role, processes::Role::Mcp).then(|| keylo_core::mcp_notes::read(&dir, process.pid, process.started_ms)).flatten();
                ProcessDto { process, note }
            })
            .collect()
    })
    .await
    .map_err(|e| e.to_string())
}

/// A process, with what an MCP server says about itself (none for one from before Keylo kept that).
#[derive(Serialize)]
pub struct ProcessDto {
    #[serde(flatten)]
    process: KeyloProcess,
    note: Option<keylo_core::mcp_notes::Note>,
}

/// Stops the processes the user confirmed. Each is checked again right before it's stopped: still a
/// keylo or keylow program, still yours, still the one that started then.
#[tauri::command]
pub async fn stop_keylo_processes(targets: Vec<Target>) -> Res<StopReport> {
    tauri::async_runtime::spawn_blocking(move || {
        let me = std::process::id();
        let mut report = StopReport::default();
        for t in targets {
            match processes::stop(processes::system(), me, t.pid, t.started_ms) {
                Ok(()) => {
                    log_stop(t.pid, "from the Agents page");
                    report.stopped += 1;
                }
                // Ended on its own meanwhile: that's what was wanted.
                Err(StopError::Gone) => {}
                Err(e) => report.failed.push(format!("Process {}: {e}", t.pid)),
            }
        }
        report
    })
    .await
    .map_err(|e| e.to_string())
}

/// Locks Keylo, then stops every agent's MCP server, so no agent can use a secret until it's
/// restarted and you unlock again.
#[tauri::command]
pub async fn lock_and_disconnect_agents(state: State<'_, AppState>) -> Res<StopReport> {
    crate::commands::lock_now(&state);
    tauri::async_runtime::spawn_blocking(|| {
        let (stopped, failed) = processes::stop_where(processes::system(), std::process::id(), |r| *r == Role::Mcp);
        diag::info("processes", format!("locked and stopped {stopped} MCP server(s)"));
        StopReport { stopped, failed: failed.into_iter().map(|(p, e)| format!("Process {}: {e}", p.pid)).collect() }
    })
    .await
    .map_err(|e| e.to_string())
}

//! Settings → Diagnostics: Keylo's diagnostic log (keylo_core::diag) for the window. Holds no secret
//! values, so reading it needs no unlock (it helps most when something keeps Keylo from unlocking).

use keylo_core::diag::{self, Entry, Level};

use crate::commands::Res;

/// The newest `lines` entries (at most 2000) at `level` ("error", "warn", "info") or above, newest first.
#[tauri::command]
pub async fn diag_read(lines: Option<usize>, level: Option<String>) -> Res<Vec<Entry>> {
    let lines = lines.unwrap_or(200).clamp(1, 2000);
    let level = match level {
        Some(l) => Level::parse(&l).ok_or_else(|| format!("Unknown level '{l}'."))?,
        None => Level::Info,
    };
    tauri::async_runtime::spawn_blocking(move || diag::read(lines, level)).await.map_err(|e| e.to_string())
}

/// Deletes the log files; returns how many were removed.
#[tauri::command]
pub fn diag_clear() -> usize {
    diag::clear().len()
}

/// The current log file's path.
#[tauri::command]
pub fn diag_path() -> String {
    diag::path().display().to_string()
}

/// Opens the log folder in the file manager.
#[tauri::command]
pub fn diag_open_folder() -> Res<()> {
    let dir = diag::dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("Couldn't create {}: {e}", dir.display()))?;
    let mut shown = dir.display().to_string();
    if cfg!(windows) {
        shown = shown.replace('/', "\\");
    }
    crate::updates::open_with_shell(&shown)
}

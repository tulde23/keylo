//! The app's side of syncing (see keylo_core::sync): Settings → Sync, and syncing in the background
//! while Keylo is unlocked: every 30 seconds, and within a few seconds of another device's file
//! changing in the folder. While the mass-deletion guard holds a sync back, the background sync
//! backs off to every few minutes until you act (review and delete everywhere, or restore).

use std::path::PathBuf;
use std::time::{Duration, Instant};

use keylo_core::sync::{self, Device, FsStore, LastSync, PendingDeletions, Report, Status, SyncOptions};
use tauri::{AppHandle, Emitter, Manager, State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;

use crate::commands::{confirm, ensure, err, require_unlocked, Res};
use crate::AppState;

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> keylo_core::Result<T> + Send + 'static) -> Res<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| e.to_string())?.map_err(err)
}

/// After a sync: the window reloads what changed, and Settings → Sync shows the result.
/// The event carries the report, so the footer can say what came and went; a failed sync sends
/// `null` (its result is in [`sync_last`]).
fn announce(app: &AppHandle, report: &Report) {
    if report.received > 0 || !report.conflicts.is_empty() {
        let _ = app.emit("keylo://data-changed", ());
    }
    let _ = app.emit("keylo://synced", report);
}

/// A sync is starting: the footer shows it (after a moment, so a quick one doesn't flicker).
fn starting(app: &AppHandle) {
    let _ = app.emit("keylo://syncing", ());
}

/// The last sync's result, for the footer: read from this device's sync settings alone, so it's
/// cheap to ask after every sync (unlike [`sync_status`], which reads every device's file).
/// `None` when this device doesn't sync.
#[tauri::command]
pub async fn sync_last() -> Res<Option<SyncLast>> {
    blocking(|| {
        let Some(c) = sync::config(&Device::local())? else { return Ok(None) };
        let held = keylo_core::policy::held_by_sync(&keylo_core::paths::data_dir());
        Ok(Some(SyncLast { last: c.last, held: held.documents.len() + held.secrets.len() }))
    })
    .await
}

/// This device syncs; `last` is its most recent sync, if it has had one. `held`: rule changes from
/// other devices waiting for your review here.
#[derive(serde::Serialize)]
pub struct SyncLast {
    last: Option<LastSync>,
    held: usize,
}

#[tauri::command]
pub async fn sync_status() -> Res<Option<Status>> {
    blocking(|| sync::status(&Device::local())).await
}

#[tauri::command]
pub async fn sync_device_name() -> Res<String> {
    Ok(sync::default_device_name())
}

#[tauri::command]
pub async fn pick_sync_folder(window: WebviewWindow) -> Res<Option<String>> {
    Ok(window
        .dialog()
        .file()
        .set_parent(&window)
        .set_title("Choose the folder to sync through")
        .blocking_pick_folder()
        .and_then(|p| p.into_path().ok())
        .map(|p| p.display().to_string()))
}

#[tauri::command]
pub async fn sync_create(window: WebviewWindow, app: AppHandle, state: State<'_, AppState>, folder: String, name: String) -> Res<Report> {
    ensure(&window, &state, "Unlock Keylo", false).await?;
    let report = blocking(move || sync::create(&Device::local(), &PathBuf::from(folder), &name)).await?;
    announce(&app, &report);
    Ok(report)
}

#[tauri::command]
pub async fn sync_join(window: WebviewWindow, app: AppHandle, state: State<'_, AppState>, folder: String, name: String, code: String) -> Res<Report> {
    ensure(&window, &state, "Unlock Keylo", false).await?;
    let report = blocking(move || sync::join(&Device::local(), &PathBuf::from(folder), &name, &code)).await?;
    announce(&app, &report);
    Ok(report)
}

/// A one-time code for one more device (good for a day): an identity check every time, even
/// during a session. The device that joins with it waits until you approve it.
#[tauri::command]
pub async fn sync_code(window: WebviewWindow) -> Res<String> {
    confirm(&window, "Keylo: show the sync join code").await?;
    blocking(|| sync::join_code(&Device::local())).await
}

/// The password of the backups sync makes before it deletes secrets (`sync-backups/`): an
/// identity check every time, like the join code.
#[tauri::command]
pub async fn sync_backup_password(window: WebviewWindow) -> Res<String> {
    confirm(&window, "Keylo: show the sync backup password").await?;
    blocking(|| sync::backup_password(&Device::local())).await
}

/// A device's name in the sync folder, for the identity check's message (its id if it isn't listed).
async fn device_name(id: &str) -> String {
    let id = id.to_string();
    let found = {
        let id = id.clone();
        blocking(move || Ok(sync::status(&Device::local())?.and_then(|s| s.devices.into_iter().find(|d| d.id == id)).map(|d| d.name)))
            .await
            .ok()
            .flatten()
    };
    found.unwrap_or(id)
}

/// Approves a device that asked to join: it gets the vault key on its next sync. An identity check
/// every time, then a sync.
#[tauri::command]
pub async fn sync_approve(window: WebviewWindow, app: AppHandle, state: State<'_, AppState>, id: String) -> Res<Report> {
    require_unlocked(&state)?;
    let name = device_name(&id).await;
    confirm(&window, &format!("Keylo: approve {name} for sync")).await?;
    let report = blocking(move || sync::approve(&Device::local(), &id)).await?;
    announce(&app, &report);
    Ok(report)
}

#[tauri::command]
pub async fn sync_now(app: AppHandle, state: State<'_, AppState>) -> Res<Report> {
    require_unlocked(&state)?;
    starting(&app);
    let report = match blocking(|| sync::sync(&Device::local())).await {
        Ok(report) => report,
        Err(e) => {
            let _ = app.emit("keylo://synced", ());
            return Err(e);
        }
    };
    announce(&app, &report);
    Ok(report)
}

/// The secrets deleted here that a sync would delete everywhere (names only), for review.
#[tauri::command]
pub async fn sync_pending_deletions(state: State<'_, AppState>) -> Res<PendingDeletions> {
    require_unlocked(&state)?;
    blocking(|| sync::pending_deletions(&Device::local())).await
}

/// Publishes the deletions you reviewed: exactly `count` of them (a different count now refuses),
/// after the identity check, every time.
#[tauri::command]
pub async fn sync_delete_missing(window: WebviewWindow, app: AppHandle, state: State<'_, AppState>, count: usize) -> Res<Report> {
    require_unlocked(&state)?;
    let what = if count == 1 { "1 secret".to_string() } else { format!("{count} secrets") };
    confirm(&window, &format!("Keylo: delete {what} on every device")).await?;
    let opts = SyncOptions { allow_deletions: Some(count), via: Some("you (app)".into()) };
    let report = blocking(move || sync::sync_with(&Device::local(), &opts)).await?;
    announce(&app, &report);
    let _ = app.emit("keylo://data-changed", ());
    Ok(report)
}

/// Brings back the secrets deleted here that aren't synced, from the sync folder, then syncs.
/// Returns how many came back.
#[tauri::command]
pub async fn sync_restore_missing(window: WebviewWindow, app: AppHandle, state: State<'_, AppState>) -> Res<usize> {
    ensure(&window, &state, "Unlock Keylo", false).await?;
    let restored = blocking(|| sync::restore_missing(&Device::local())).await?;
    let _ = app.emit("keylo://data-changed", ());
    match blocking(|| sync::sync(&Device::local())).await {
        Ok(report) => announce(&app, &report),
        Err(_) => {
            let _ = app.emit("keylo://synced", ());
        }
    }
    Ok(restored)
}

#[tauri::command]
pub async fn sync_rename(name: String) -> Res<()> {
    blocking(move || sync::rename_device(&Device::local(), &name)).await
}

/// Removes another device (or turns down one waiting to join): a new vault key that only the
/// devices left get, so an identity check every time, then a sync.
#[tauri::command]
pub async fn sync_forget(window: WebviewWindow, app: AppHandle, state: State<'_, AppState>, id: String) -> Res<Report> {
    require_unlocked(&state)?;
    let name = device_name(&id).await;
    confirm(&window, &format!("Keylo: remove {name} from sync")).await?;
    let report = blocking(move || {
        let dev = Device::local();
        let config = sync::config(&dev)?.ok_or_else(|| keylo_core::Error::msg("This device doesn't sync yet."))?;
        sync::remove_device_in(&dev, &FsStore::new(config.folder), &id)
    })
    .await?;
    announce(&app, &report);
    Ok(report)
}

#[tauri::command]
pub async fn sync_leave() -> Res<()> {
    blocking(|| sync::leave(&Device::local())).await
}

/// How often the background sync retries while the mass-deletion guard holds it back. Acting on it
/// (Sync now, Review and delete everywhere, Restore them) clears the hold and the usual cadence resumes.
const BLOCKED_RETRY: Duration = Duration::from_secs(5 * 60);

/// Syncs in the background while Keylo is unlocked (a sync reads every value, so never while it's
/// locked): every 30 seconds, and soon after another device's file changes in the folder. While
/// the mass-deletion guard holds it back, only every few minutes (a retry can't succeed until you
/// act, and each one would read every value); keylo_core::sync logs the hold once per count.
pub fn watch(app: AppHandle) {
    std::thread::spawn(move || {
        let mut last_sync: Option<Instant> = None;
        let mut last_stamp = None;
        loop {
            std::thread::sleep(Duration::from_secs(5));
            let dev = Device::local();
            let Ok(Some(config)) = sync::config(&dev) else {
                last_sync = None;
                continue;
            };
            let unlocked = app.state::<AppState>().gate.lock().map(|g| g.is_unlocked()).unwrap_or(false);
            if !unlocked {
                continue;
            }
            let stamp = sync::folder_stamp(&config);
            let blocked = config.last.as_ref().is_some_and(|l| !l.ok && l.pending_deletions.is_some());
            let every = if blocked { BLOCKED_RETRY } else { Duration::from_secs(30) };
            let due = last_sync.is_none_or(|t| t.elapsed() >= every);
            if !due && (blocked || stamp == last_stamp) {
                continue;
            }
            last_stamp = stamp;
            last_sync = Some(Instant::now());
            starting(&app);
            match sync::sync(&dev) {
                Ok(report) => announce(&app, &report),
                // Recorded as the last result; Settings → Sync shows it (and the diagnostic log has
                // it: keylo_core::sync logs failures).
                Err(_) => {
                    let _ = app.emit("keylo://synced", ());
                }
            }
        }
    });
}

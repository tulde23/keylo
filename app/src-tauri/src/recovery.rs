//! The recovery screen: what to do when the vault is missing, damaged, changed outside Keylo, or its
//! key is gone. Keylo never makes a new vault in its place by itself (see keylo_core::vault_marker):
//! these commands are the explicit ways back. Each one that replaces the vault keeps the old file
//! aside (keylo.db.damaged-<time>) and asks for the identity check first.

use std::path::PathBuf;

use keylo_core::backup::{self, RestoreResult};
use keylo_core::categories::CategoryCatalog;
use keylo_core::store::SecretStore;
use keylo_core::sync::{self, Device};
use keylo_core::types::SecretTypeCatalog;
use keylo_core::vault_marker::Problem;
use keylo_core::paths;
use serde::Serialize;
use tauri::{State, WebviewWindow};
use zeroize::Zeroizing;

use crate::commands::{confirm, err, Res};
use crate::AppState;

/// What's wrong with the vault, for the recovery screen.
#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct VaultProblem {
    /// "missing", "damaged", "untrusted" or "keyMissing".
    kind: Problem,
    /// Keylo's own words for it (the error opening gave).
    message: String,
    /// The vault file.
    file: Option<String>,
    /// Sync is set up here and can bring the secrets back.
    can_restore_from_sync: bool,
}

/// The vault's problem, if it has one; None when it's fine, new, or waiting for its passphrase.
pub fn problem() -> Option<VaultProblem> {
    let (kind, message) = keylo_platform::vault_health()?;
    Some(VaultProblem {
        kind,
        message,
        file: keylo_platform::vault_path().map(|p| p.display().to_string()),
        can_restore_from_sync: sync::can_restore(&Device::local()),
    })
}

/// A message (an unlock error, say) as a vault problem, when it's one; for VaultUnlock.
#[tauri::command]
pub async fn vault_problem(message: Option<String>) -> Res<Option<VaultProblem>> {
    if let Some(p) = problem() {
        return Ok(Some(p));
    }
    let Some(m) = message else { return Ok(None) };
    Ok(keylo_core::vault_marker::classify(&m).map(|kind| VaultProblem {
        kind,
        message: m,
        file: keylo_platform::vault_path().map(|p| p.display().to_string()),
        can_restore_from_sync: sync::can_restore(&Device::local()),
    }))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartedOver {
    /// Where the old vault file was kept.
    kept_as: Option<String>,
    /// Secrets brought back (from sync or a backup).
    restored: usize,
    /// A sync that brought them back, in words (or why it couldn't).
    summary: Option<String>,
}

/// Moves the old vault aside and opens a new, empty one in its place.
fn start_over(state: &State<'_, AppState>) -> Res<Option<PathBuf>> {
    let kept = keylo_platform::start_new_vault().map_err(err)?;
    // Make the new vault now (and fail here, not on the next screen, if it can't be).
    keylo_platform::unlock_vault(None).map_err(err)?;
    SecretStore::default().list().map_err(err)?;
    // The identity check just passed: the app opens on the new vault without asking again.
    state.gate.lock().unwrap().mark_verified().map_err(err)?;
    Ok(kept)
}

/// "Start a new vault": the old file is kept aside, never deleted.
#[tauri::command]
pub async fn start_new_vault(window: WebviewWindow, state: State<'_, AppState>) -> Res<StartedOver> {
    confirm(&window, "Keylo: start a new vault (the old one is kept aside)").await?;
    let kept = start_over(&state)?;
    Ok(StartedOver { kept_as: kept.map(|p| p.display().to_string()), restored: 0, summary: None })
}

/// "Restore from sync": a new vault that rejoins sync and brings back everything this device had,
/// from the copies in the sync folder. It publishes no deletions.
#[tauri::command]
pub async fn recover_from_sync(window: WebviewWindow, state: State<'_, AppState>) -> Res<StartedOver> {
    if !sync::can_restore(&Device::local()) {
        return Err("Sync isn't set up on this computer, or its sync keys are gone too. Restore from a backup file, or start a new vault and join sync again with a code.".into());
    }
    confirm(&window, "Keylo: restore your vault from sync").await?;
    let kept = start_over(&state)?;
    let kept_as = kept.map(|p| p.display().to_string());
    let report = tauri::async_runtime::spawn_blocking(|| sync::sync(&Device::local())).await.map_err(|e| e.to_string())?;
    Ok(match report {
        Ok(r) => StartedOver { kept_as, restored: r.restored, summary: Some(r.summary()) },
        // The new vault is in place and still marked to rejoin: the next sync tries again.
        Err(e) => StartedOver { kept_as, restored: 0, summary: Some(format!("The new vault is ready, but the sync didn't finish: {e} Keylo tries again on the next sync.")) },
    })
}

/// "Restore from a backup file": opens the backup first (a wrong password changes nothing), then
/// puts a new vault in place of the old one and restores everything into it.
#[tauri::command]
pub async fn recover_from_backup(window: WebviewWindow, state: State<'_, AppState>, path: String, password: String) -> Res<RestoreResult> {
    let password = Zeroizing::new(password);
    let contents = backup::read(&PathBuf::from(&path), &password).map_err(err)?;
    confirm(&window, "Keylo: restore your vault from a backup").await?;
    start_over(&state)?;
    let dir = paths::data_dir();
    let mut catalog = CategoryCatalog::in_dir(&dir);
    backup::restore(&SecretStore::default(), &mut catalog, &SecretTypeCatalog::default(), &dir, &contents, true).map_err(err)
}

/// "Show the vault folder": opens Keylo's data folder in the file manager.
#[tauri::command]
pub async fn show_vault_folder() -> Res<()> {
    let dir = keylo_platform::vault_path().and_then(|p| p.parent().map(|d| d.to_path_buf())).unwrap_or_else(paths::data_dir);
    let mut shown = dir.display().to_string();
    if cfg!(windows) {
        shown = shown.replace('/', "\\");
    }
    crate::updates::open_with_shell(&shown)
}

//! The app's side of headless provisioning (see keylo_core::headless and
//! keylo_platform::publish_headless): Settings → Headless access. Choose a subset of secrets to
//! publish into the headless vault file (`headless-vault.json`) for use over SSH, and publish them.
//!
//! The chosen set lives in `headless.json` (intent only, no values). Publishing reads the chosen
//! secrets from the main vault and writes them into the separate headless vault, encrypted under a
//! passphrase the SSH session supplies — least privilege: the headless box only ever holds the
//! secrets you pick. Publishing itself is a macOS/Linux feature (the headless vault is unix-only);
//! the chosen set can be managed anywhere.

use std::time::Duration;

use keylo_core::headless::{classify, content_hash, HeadlessPlan, HeadlessState};
use keylo_core::store::SecretStore;
use keylo_core::{paths, platform::RawCredential};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State, WebviewWindow};

use crate::commands::{ensure, err, Res};
use crate::AppState;

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> keylo_core::Result<T> + Send + 'static) -> Res<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| e.to_string())?.map_err(err)
}

/// Publishing to a headless vault file is a macOS/Linux feature.
const SUPPORTED: bool = cfg!(any(target_os = "linux", target_os = "macos"));

fn headless_file_exists() -> bool {
    paths::data_dir().join("headless-vault.json").exists()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeadlessEntryDto {
    name: String,
    keep_in_sync: bool,
    /// "pending" | "inSync" | "drifted" | "missing" | "fileBacked" | "unknown".
    state: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeadlessStatusDto {
    /// Whether a publish can run on this platform (macOS/Linux).
    supported: bool,
    /// The headless vault file already exists, so a publish unlocks it rather than creating it.
    exists: bool,
    /// Drift was computed against the live values (the vault is open and readable without a prompt);
    /// when false, each entry's state is only what the plan recorded at its last publish.
    live: bool,
    /// Auto-sync is armed: the headless passphrase is held for this session, so keep-in-sync secrets
    /// re-publish on their own when they change. Set by a manual publish; cleared on lock/quit.
    armed: bool,
    entries: Vec<HeadlessEntryDto>,
}

fn state_name(s: HeadlessState) -> &'static str {
    match s {
        HeadlessState::Pending => "pending",
        HeadlessState::InSync => "inSync",
        HeadlessState::Drifted => "drifted",
        HeadlessState::Missing => "missing",
    }
}

/// Settings → Headless access: the chosen set and, when the vault is open, how each secret stands
/// against what was last published. Computing drift reads the values, so it's only done when a value
/// can be read right now without an identity prompt (unlocked, and not in always-ask); otherwise the
/// plan's recorded state is shown and the UI can offer to check after an unlock.
#[tauri::command]
pub async fn headless_status(state: State<'_, AppState>) -> Res<HeadlessStatusDto> {
    let live = !state.gate.lock().unwrap().needs_verification(true);
    let armed = SUPPORTED && state.headless_pass.lock().unwrap().is_some();
    blocking(move || {
        let plan = HeadlessPlan::default();
        let store = SecretStore::default();
        let mut entries = Vec::new();
        for e in plan.entries() {
            let st = if live {
                match store.raw_for_publish(&e.name)? {
                    Some((_, false)) => "fileBacked".to_string(),
                    Some((cred, true)) => state_name(classify(e, Some(&cred))).to_string(),
                    None => "missing".to_string(),
                }
            } else if e.published_hash.is_empty() {
                "pending".to_string()
            } else {
                "unknown".to_string()
            };
            entries.push(HeadlessEntryDto { name: e.name.clone(), keep_in_sync: e.keep_in_sync, state: st });
        }
        Ok(HeadlessStatusDto { supported: SUPPORTED, exists: headless_file_exists(), live, armed, entries })
    })
    .await
}

/// Adds one or more secrets to the chosen set (no values read; no identity check). Idempotent.
#[tauri::command]
pub async fn headless_add(names: Vec<String>, keep_in_sync: bool) -> Res<()> {
    blocking(move || {
        let mut plan = HeadlessPlan::default();
        for n in &names {
            plan.add(n, keep_in_sync)?;
        }
        Ok(())
    })
    .await
}

/// Removes a secret from the chosen set. Does not remove a value already in the headless vault — the
/// next publish reconciles that.
#[tauri::command]
pub async fn headless_remove(name: String) -> Res<()> {
    blocking(move || {
        HeadlessPlan::default().remove(&name)?;
        Ok(())
    })
    .await
}

/// Turns keep-in-sync on or off for a chosen secret.
#[tauri::command]
pub async fn headless_set_sync(name: String, keep: bool) -> Res<()> {
    blocking(move || {
        HeadlessPlan::default().set_keep_in_sync(&name, keep)?;
        Ok(())
    })
    .await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeadlessPublishDto {
    written: usize,
    removed: usize,
    skipped_missing: Vec<String>,
    skipped_file_backed: Vec<String>,
}

/// Publishes the chosen set into the headless vault, encrypted under `passphrase` (the one the SSH
/// session will enter). Reads the chosen values, so it runs an identity check first. Missing and
/// file-backed secrets are skipped and reported. macOS/Linux only.
#[tauri::command]
pub async fn headless_publish(window: WebviewWindow, state: State<'_, AppState>, passphrase: String) -> Res<HeadlessPublishDto> {
    if !SUPPORTED {
        return Err("Publishing to a headless vault is a macOS or Linux feature.".into());
    }
    ensure(&window, &state, "Keylo: publish secrets for headless access", true).await?;
    // Kept for this session so keep-in-sync secrets can auto-republish (dropped on lock/quit).
    let session_pass = passphrase.clone();
    let result = blocking(move || {
        let plan = HeadlessPlan::default();
        if plan.entries().is_empty() {
            keylo_core::bail!("No secrets are chosen for headless access yet.");
        }
        let store = SecretStore::default();
        let mut creds: Vec<RawCredential> = Vec::new();
        let mut hashes: Vec<(String, String)> = Vec::new();
        let mut missing = Vec::new();
        let mut file_backed = Vec::new();
        for e in plan.entries() {
            match store.raw_for_publish(&e.name)? {
                None => missing.push(e.name.clone()),
                Some((_, false)) => file_backed.push(e.name.clone()),
                Some((cred, true)) => {
                    hashes.push((e.name.clone(), content_hash(&cred)));
                    creds.push(cred);
                }
            }
        }
        if creds.is_empty() {
            keylo_core::bail!("None of the chosen secrets can be published yet (they're missing from the vault or file-backed).");
        }
        let dir = paths::data_dir();
        let result = keylo_platform::publish_headless(&dir, &passphrase, &paths::credential_prefix(), &creds)?;
        // Record what each secret was published with, so later drift is measured from here.
        let mut plan = HeadlessPlan::default();
        for (name, hash) in &hashes {
            plan.mark_published(name, hash)?;
        }
        Ok(HeadlessPublishDto { written: result.written, removed: result.removed, skipped_missing: missing, skipped_file_backed: file_backed })
    })
    .await?;
    *state.headless_pass.lock().unwrap() = Some(zeroize::Zeroizing::new(session_pass));
    Ok(result)
}

/// One auto-sync pass: re-publishes every keep-in-sync secret whose value has drifted since its last
/// publish, writing only those (no reconcile — other published secrets are untouched). Returns how
/// many were rewritten. Pending (never-published) secrets are left for a manual publish.
fn auto_sync_once(passphrase: &str) -> keylo_core::Result<usize> {
    let mut plan = HeadlessPlan::default();
    let store = SecretStore::default();
    let mut creds: Vec<RawCredential> = Vec::new();
    let mut hashes: Vec<(String, String)> = Vec::new();
    for e in plan.entries() {
        if !e.keep_in_sync {
            continue;
        }
        if let Some((cred, true)) = store.raw_for_publish(&e.name)? {
            if classify(e, Some(&cred)) == HeadlessState::Drifted {
                hashes.push((e.name.clone(), content_hash(&cred)));
                creds.push(cred);
            }
        }
    }
    if creds.is_empty() {
        return Ok(0);
    }
    let n = keylo_platform::headless_update(&paths::data_dir(), passphrase, &creds)?;
    for (name, hash) in &hashes {
        plan.mark_published(name, hash)?;
    }
    Ok(n)
}

/// Auto-sync (Phase 2, session-held): while Keylo is unlocked and a manual publish has armed it (the
/// headless passphrase is held in memory), re-publish keep-in-sync secrets when they change. Checked
/// every few seconds; only reads values when they're readable without a prompt, and only writes when
/// something actually drifted. Pauses the moment the session locks or ends.
pub fn watch(app: AppHandle) {
    // The last failure logged, so one that persists is logged once, not every few seconds.
    let mut last_error: Option<String> = None;
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(6));
        let state = app.state::<AppState>();
        let pass = state.headless_pass.lock().unwrap().clone();
        let Some(pass) = pass else { continue };
        if state.gate.lock().unwrap().needs_verification(true) {
            continue;
        }
        match auto_sync_once(&pass) {
            Ok(n) => {
                last_error = None;
                if n > 0 {
                    let _ = app.emit("keylo://headless-synced", n);
                    let _ = app.emit("keylo://data-changed", ());
                }
            }
            Err(e) => {
                let text = e.to_string();
                if last_error.as_deref() != Some(text.as_str()) {
                    keylo_core::diag::warn("headless", format!("keeping the headless vault in sync failed: {text}"));
                    last_error = Some(text);
                }
            }
        }
    });
}

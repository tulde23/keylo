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

use keylo_core::headless_ssh::SshTarget;
use keylo_core::headless::{classify, content_hash, is_folder, HeadlessPlan, HeadlessState, VaultScope};
use keylo_core::store::SecretStore;
use keylo_core::{paths, platform::RawCredential};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State, WebviewWindow};

use crate::commands::{ensure, err, Res};
use crate::AppState;

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> keylo_core::Result<T> + Send + 'static) -> Res<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| e.to_string())?.map_err(err)
}

/// Whether this machine can be its own publish target: an SSH session here reads the headless vault
/// (macOS, Linux). Windows publishes only to a folder another machine reads (WSL, a container).
const LOCAL_TARGET: bool = cfg!(any(target_os = "linux", target_os = "macos"));

/// Where a publish goes now, or None when there's nowhere yet (Windows with no folder chosen).
fn destination(plan: &HeadlessPlan) -> Option<std::path::PathBuf> {
    (LOCAL_TARGET || plan.target().is_some() || plan.ssh().is_some()).then(|| plan.destination())
}

fn headless_file_exists(plan: &HeadlessPlan) -> bool {
    destination(plan).is_some_and(|d| d.join("headless-vault.json").exists())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeadlessEntryDto {
    name: String,
    keep_in_sync: bool,
    /// "pending" | "inSync" | "drifted" | "missing" | "fileBacked" | "unknown".
    state: String,
    /// The folder entry it's published through, when it wasn't chosen by name.
    folder: Option<String>,
}

/// A chosen folder (`work/dev/`): every secret in it is published.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeadlessFolderDto {
    name: String,
    keep_in_sync: bool,
    /// How many secrets are in it now.
    count: usize,
}

/// Every secret's name in the main vault (no values), to expand folder entries.
/// What the headless vault may hold: app-only secrets never leave the Keylo app.
fn scope(store: &SecretStore) -> VaultScope {
    let config = keylo_core::config::KeyloConfig::load().unwrap_or_default();
    VaultScope::load(store, &config).unwrap_or_default()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeadlessStatusDto {
    /// Whether a publish can run now: on macOS/Linux always; on Windows once a folder is chosen.
    supported: bool,
    /// The folder publishing writes to, when it isn't this machine's own (WSL, a container's mount).
    target: Option<String>,
    /// The server publishing sends to over SSH, instead of a folder.
    ssh: Option<SshTarget>,
    /// This machine can be its own target (macOS/Linux), so "This machine" is offered.
    local_target: bool,
    /// The headless vault file already exists, so a publish unlocks it rather than creating it.
    exists: bool,
    /// Drift was computed against the live values (the vault is open and readable without a prompt);
    /// when false, each entry's state is only what the plan recorded at its last publish.
    live: bool,
    /// Auto-sync is armed: the headless passphrase is held for this session, so keep-in-sync secrets
    /// re-publish on their own when they change. Set by a manual publish; cleared on lock/quit.
    armed: bool,
    /// The secrets a publish writes: chosen by name, then those in chosen folders.
    entries: Vec<HeadlessEntryDto>,
    /// The chosen folders.
    folders: Vec<HeadlessFolderDto>,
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
    let armed = state.headless_pass.lock().unwrap().is_some();
    blocking(move || {
        let plan = HeadlessPlan::default();
        let store = SecretStore::default();
        let scope = scope(&store);
        let members = plan.publishable(&scope);
        let folders = plan
            .entries()
            .iter()
            .filter(|e| is_folder(&e.name))
            .map(|f| HeadlessFolderDto {
                name: f.name.clone(),
                keep_in_sync: f.keep_in_sync,
                count: members.iter().filter(|m| m.folder.as_deref() == Some(f.name.as_str())).count(),
            })
            .collect();
        let mut entries = Vec::new();
        for e in plan.entries().iter().filter(|e| !is_folder(&e.name) && scope.is_app_only(&e.name)) {
            entries.push(HeadlessEntryDto { name: e.name.clone(), keep_in_sync: e.keep_in_sync, state: "appOnly".into(), folder: None });
        }
        for m in &members {
            let e = &m.entry;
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
            entries.push(HeadlessEntryDto { name: e.name.clone(), keep_in_sync: e.keep_in_sync, state: st, folder: m.folder.clone() });
        }
        Ok(HeadlessStatusDto {
            supported: destination(&plan).is_some(),
            target: plan.target().map(|t| t.display().to_string()),
            ssh: plan.ssh().cloned(),
            local_target: LOCAL_TARGET,
            exists: headless_file_exists(&plan),
            live,
            armed,
            entries,
            folders,
        })
    })
    .await
}

/// Adds one or more secrets to the chosen set (no values read; no identity check). Idempotent.
#[tauri::command]
pub async fn headless_add(names: Vec<String>, keep_in_sync: bool) -> Res<()> {
    blocking(move || {
        let mut plan = HeadlessPlan::default();
        let store = SecretStore::default();
        let scope = scope(&store);
        for n in &names {
            let resolved = store.resolve(n.trim()).ok().flatten().map(|s| s.name);
            let name = resolved.as_deref().unwrap_or(n);
            if scope.is_app_only(name) {
                keylo_core::bail!("{}", keylo_core::visibility::refusal(name));
            }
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
    if destination(&HeadlessPlan::default()).is_none() {
        return Err("Choose the folder to publish to first (WSL's Keylo folder, or one a container mounts).".into());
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
        for m in plan.publishable(&scope(&store)) {
            let e = &m.entry;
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
        let dir = destination(&plan).ok_or_else(|| keylo_core::Error::msg("Choose the folder to publish to first."))?;
        // A server's copy comes down first: its passphrase is the one to match.
        if let Some(ssh) = plan.ssh() {
            ssh.fetch(&dir)?;
        }
        let result = keylo_platform::publish_headless(&dir, &passphrase, &paths::credential_prefix(), &creds)?;
        if let Some(ssh) = plan.ssh() {
            ssh.upload(&dir)?;
        }
        // Record what each secret was published with, so later drift is measured from here.
        HeadlessPlan::default().record_publish(&hashes)?;
        Ok(HeadlessPublishDto { written: result.written, removed: result.removed, skipped_missing: missing, skipped_file_backed: file_backed })
    })
    .await?;
    *state.headless_pass.lock().unwrap() = Some(zeroize::Zeroizing::new(session_pass));
    Ok(result)
}

/// Publishes to `target` from now on: a folder another machine reads (WSL's
/// `~/.local/share/Keylo`, a folder a container mounts), or None for this machine. A different place
/// is a different vault, maybe under a different passphrase, so auto-sync waits for the next publish.
#[tauri::command]
pub async fn headless_set_target(state: State<'_, AppState>, target: Option<String>) -> Res<()> {
    let target = target.map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).map(std::path::PathBuf::from);
    if target.is_none() && !LOCAL_TARGET {
        return Err("On Windows, publish to a folder another machine reads.".into());
    }
    let changed = blocking(move || {
        if let Some(t) = &target {
            if t.is_file() {
                keylo_core::bail!("Choose a folder: Keylo writes headless-vault.json inside it.");
            }
            std::fs::create_dir_all(t).map_err(|e| keylo_core::Error::msg(format!("Couldn't use {}: {e}", t.display())))?;
        }
        HeadlessPlan::default().set_target(target)
    })
    .await?;
    if changed {
        *state.headless_pass.lock().unwrap() = None;
    }
    Ok(())
}

/// Publishes to a server over SSH from now on. Checks the connection first, so a typo or a missing
/// key shows here rather than at the first publish.
#[tauri::command]
pub async fn headless_set_ssh(state: State<'_, AppState>, host: String, port: Option<u16>, dir: String) -> Res<()> {
    let changed = blocking(move || {
        let target = SshTarget::new(&host, port, &dir)?;
        target.test()?;
        // Bring down the server's copy, if it has one, so Publish knows to ask for its passphrase.
        target.fetch(&target.staging_dir(&paths::data_dir()))?;
        HeadlessPlan::default().set_ssh(Some(target))
    })
    .await?;
    if changed {
        *state.headless_pass.lock().unwrap() = None;
    }
    Ok(())
}

/// Checks that Keylo can reach a server and write to the folder, without changing anything.
#[tauri::command]
pub async fn headless_test_ssh(host: String, port: Option<u16>, dir: String) -> Res<()> {
    blocking(move || SshTarget::new(&host, port, &dir)?.test()).await
}

/// The folder picker for [`headless_set_target`].
#[tauri::command]
pub async fn headless_pick_folder(window: WebviewWindow) -> Res<Option<String>> {
    use tauri_plugin_dialog::DialogExt;
    Ok(window
        .dialog()
        .file()
        .set_parent(&window)
        .set_title("Choose the folder to publish the headless vault to")
        .blocking_pick_folder()
        .and_then(|p| p.into_path().ok())
        .map(|p| p.display().to_string()))
}

/// One auto-sync pass: re-publishes every keep-in-sync secret whose value has drifted since its last
/// publish, writing only those (no reconcile — other published secrets are untouched). Returns how
/// many were rewritten. Pending (never-published) secrets are left for a manual publish.
fn auto_sync_once(passphrase: &str) -> keylo_core::Result<usize> {
    let mut plan = HeadlessPlan::default();
    let store = SecretStore::default();
    let mut creds: Vec<RawCredential> = Vec::new();
    let mut hashes: Vec<(String, String)> = Vec::new();
    for m in plan.publishable(&scope(&store)) {
        let e = &m.entry;
        if !e.keep_in_sync {
            continue;
        }
        if let Some((cred, true)) = store.raw_for_publish(&e.name)? {
            // A changed secret, or a new one in a kept-in-sync folder.
            let state = classify(e, Some(&cred));
            if state == HeadlessState::Drifted || (m.folder.is_some() && state == HeadlessState::Pending) {
                hashes.push((e.name.clone(), content_hash(&cred)));
                creds.push(cred);
            }
        }
    }
    if creds.is_empty() {
        return Ok(0);
    }
    let Some(dir) = destination(&plan) else { return Ok(0) };
    let n = keylo_platform::headless_update(&dir, passphrase, &creds)?;
    if let Some(ssh) = plan.ssh() {
        ssh.upload(&dir)?;
    }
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

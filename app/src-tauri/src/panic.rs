//! Security → Panic button: cut off access, remove other devices, replace the vault key when you
//! lock, and the ranked list of passwords to change (see keylo_core::panic and ::panic_plan).

use std::collections::BTreeMap;

use chrono::Utc;
use keylo_core::account_kind::{AccountKind, AccountSettings};
use keylo_core::config::KeyloConfig;
use keylo_core::panic_plan::{self, Exposure, Inputs, Plan};
use keylo_core::store::SecretStore;
use keylo_core::types::SecretTypeCatalog;
use keylo_core::panic::{self, PanicState};
use keylo_core::sync::{self, Device, FsStore};
use keylo_platform::processes::{self, Role};
use serde::Serialize;
use serde_json::Value;
use tauri::{AppHandle, Emitter, State, WebviewWindow};
use zeroize::Zeroizing;

use crate::commands::{confirm_always, ensure, err, require_unlocked, Res};
use crate::AppState;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CutoffReport {
    state: PanicState,
    /// Agents' MCP servers and sandboxes stopped.
    stopped: usize,
    problems: Vec<String>,
}

#[tauri::command]
pub async fn panic_status() -> Res<PanicState> {
    Ok(panic::load())
}

/// Step 1: every access key goes, sandboxes and apps started here lose access, agents' MCP servers
/// and sandboxes stop, and syncing to servers (headless) pauses. This window stays unlocked so you
/// can carry on; the vault key is replaced when you lock. Always asks, even with the check off.
#[tauri::command]
pub async fn panic_cutoff(window: WebviewWindow, state: State<'_, AppState>, exposure: Value) -> Res<CutoffReport> {
    require_unlocked(&state)?;
    confirm_always(&window, "Keylo: cut off every agent, app and sandbox now").await?;
    crate::sandboxes::stop_all();
    crate::desktop_runs::end_all();
    // Auto-publish to servers waits for your next manual publish.
    *state.headless_pass.lock().unwrap() = None;
    // The change window, shared with the keylo command, ends: the next change there asks again.
    state.gate.lock().unwrap().close_change_window();
    let (panic_state, stopped, problems) = tauri::async_runtime::spawn_blocking(move || {
        let mut config = KeyloConfig::load().map_err(err)?;
        let s = panic::cut_off_in(&keylo_core::paths::data_dir(), &mut config, exposure).map_err(err)?;
        let (stopped, failed) = processes::stop_where(processes::system(), std::process::id(), |r| matches!(r, Role::Mcp | Role::Sandbox | Role::Approval));
        let problems: Vec<String> = failed.into_iter().map(|(p, e)| format!("Process {}: {e}", p.pid)).collect();
        Ok::<_, String>((s, stopped, problems))
    })
    .await
    .map_err(|e| e.to_string())??;
    Ok(CutoffReport { state: panic_state, stopped, problems })
}

/// Step 2: removes these devices from sync. Each removal gives the devices left a new vault key,
/// so a removed device can't read anything written after. One approval covers them all.
#[tauri::command]
pub async fn panic_remove_devices(window: WebviewWindow, app: AppHandle, state: State<'_, AppState>, ids: Vec<String>) -> Res<Vec<String>> {
    require_unlocked(&state)?;
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let what = if ids.len() == 1 { "a device".to_string() } else { format!("{} devices", ids.len()) };
    confirm_always(&window, &format!("Keylo: remove {what} from sync and replace the sync key")).await?;
    let (removed, report) = tauri::async_runtime::spawn_blocking(move || {
        let dev = Device::local();
        let config = sync::config(&dev).map_err(err)?.ok_or("This device doesn't sync.")?;
        let status = sync::status(&dev).map_err(err)?;
        let name_of = |id: &str| status.as_ref().and_then(|s| s.devices.iter().find(|d| d.id == id)).map(|d| d.name.clone()).unwrap_or_else(|| id.to_string());
        let store = FsStore::new(config.folder.clone());
        let mut removed = Vec::new();
        let mut last = None;
        for id in &ids {
            let name = name_of(id);
            let report = sync::remove_device_in(&dev, &store, id).map_err(|e| format!("{name}: {e}"))?;
            let _ = panic::device_removed_in(&keylo_core::paths::data_dir(), &name);
            removed.push(name);
            last = Some(report);
        }
        Ok::<_, String>((removed, last))
    })
    .await
    .map_err(|e| e.to_string())??;
    if let Some(r) = report {
        let _ = app.emit("keylo://synced", &r);
    }
    Ok(removed)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RekeyReport {
    /// Windows Hello / Touch ID unlock was turned off (it unlocked the old key): set it up again.
    hello_removed: bool,
    /// How many security keys were removed (they unlocked the old key): add them again.
    security_keys_removed: usize,
}

/// Step 3, at lock: a new vault key under a new passphrase, every secret re-encrypted, then Keylo
/// locks. Your current passphrase (if any) already proved it's you when you unlocked; this asks again.
#[tauri::command]
pub async fn panic_rekey(window: WebviewWindow, state: State<'_, AppState>, passphrase: String) -> Res<RekeyReport> {
    require_unlocked(&state)?;
    let passphrase = Zeroizing::new(passphrase);
    if passphrase.chars().count() < 12 {
        return Err("Use at least 12 characters. A few random words work well.".into());
    }
    confirm_always(&window, "Keylo: replace the vault key and set a new passphrase").await?;
    let report = tauri::async_runtime::spawn_blocking(move || {
        let r = keylo_platform::rotate_vault_key(&passphrase).map_err(err)?;
        panic::rekeyed_in(&keylo_core::paths::data_dir()).map_err(err)?;
        Ok::<_, String>(RekeyReport { hello_removed: r.hello_removed, security_keys_removed: r.security_keys_removed })
    })
    .await
    .map_err(|e| e.to_string())??;
    crate::commands::lock_now(&state);
    Ok(report)
}

/// You're done: forgets the panic (the plan's progress goes with it).
#[tauri::command]
pub async fn panic_finish(state: State<'_, AppState>) -> Res<()> {
    require_unlocked(&state)?;
    if panic::load().rekey_pending {
        return Err("Lock Keylo first: its vault key still has to be replaced.".into());
    }
    panic::clear();
    let _ = keylo_core::panic_plan::clear(&keylo_core::paths::data_dir());
    Ok(())
}

// ---------------------------------------------------------------------------- the plan

/// The ranked list of passwords to change. With `exposure`, a new plan starts (forgetting the
/// done marks of an earlier one); without, the saved plan is rebuilt with its marks. Passwords are
/// compared in memory to find ones shared with what was exposed; none leaves this function.
#[tauri::command]
pub async fn panic_plan(state: State<'_, AppState>, exposure: Option<Exposure>) -> Res<Option<Value>> {
    require_unlocked(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let dir = keylo_core::paths::data_dir();
        let progress = match exposure {
            Some(e) => Some(panic_plan::start(&dir, e).map_err(err)?),
            None => panic_plan::load(&dir),
        };
        let Some(progress) = progress else { return Ok(None) };
        rank(&progress.exposure, Some(&progress)).map(Some)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// What the plan would be for `exposure`, without cutting anything off or saving anything. It
/// compares every password (in memory), so it asks for the identity check, like Doctor.
#[tauri::command]
pub async fn panic_preview(window: WebviewWindow, state: State<'_, AppState>, exposure: Exposure) -> Res<Value> {
    ensure(&window, &state, "Keylo: preview the panic plan", true).await?;
    tauri::async_runtime::spawn_blocking(move || rank(&exposure, None)).await.map_err(|e| e.to_string())?
}

/// Builds the ranked plan from the vault as it is now; `progress` supplies the done marks.
fn rank(exposure: &Exposure, progress: Option<&panic_plan::Progress>) -> Res<Value> {
    let dir = keylo_core::paths::data_dir();
    let store = SecretStore::default();
    let secrets = store.list().map_err(err)?;
    let types = SecretTypeCatalog::default().all().map_err(err)?;
    let settings = AccountSettings::load(&dir);
    let changed = BTreeMap::new();
    let inputs = Inputs { secrets: &secrets, settings: &settings, types: &types, password_changed: &changed, progress, now: Utc::now() };
    let mut read = panic_plan::store_passwords(&store, &types);
    let plan = panic_plan::build(exposure, &inputs, &mut read).map_err(err)?;
    Ok(with_words(&plan))
}

/// The plan for the window, each row's reasons also as sentences (`why`), and each kind's label.
fn with_words(plan: &Plan) -> Value {
    let mut v = serde_json::to_value(plan).unwrap_or(Value::Null);
    let words = |reasons: &[panic_plan::Reason]| Value::from(reasons.iter().map(|r| r.describe()).collect::<Vec<_>>());
    for (i, a) in plan.accounts.iter().enumerate() {
        v["accounts"][i]["why"] = words(&a.reasons);
        v["accounts"][i]["kindLabel"] = Value::from(a.kind.label());
    }
    for (i, k) in plan.keys.iter().enumerate() {
        v["keys"][i]["why"] = words(&k.reasons);
        v["keys"][i]["kindLabel"] = Value::from(k.kind.label());
    }
    let (done, total) = plan.progress();
    v["done"] = Value::from(done);
    v["total"] = Value::from(total);
    v
}

/// Opens a secret's change-password page in your browser. The address is worked out here from the
/// secret (never taken from the window), and only https is opened.
#[tauri::command]
pub async fn panic_open_change(state: State<'_, AppState>, name: String) -> Res<()> {
    require_unlocked(&state)?;
    let url = tauri::async_runtime::spawn_blocking(move || {
        let info = SecretStore::default().resolve(&name).map_err(err)?.ok_or("That secret isn't there any more.")?;
        let settings = AccountSettings::load(&keylo_core::paths::data_dir());
        keylo_core::account_kind::change_password_url(&info, &settings).ok_or_else(|| "Keylo doesn't know this account's website.".to_string())
    })
    .await
    .map_err(|e| e.to_string())??;
    if !url.starts_with("https://") {
        return Err("Keylo only opens https addresses.".into());
    }
    crate::updates::open_with_shell(&url)
}

/// Every account kind, in picker order, for the kind menu.
#[tauri::command]
pub async fn panic_kinds() -> Vec<Value> {
    AccountKind::ALL.iter().map(|k| serde_json::json!({ "id": k.id(), "label": k.label() })).collect()
}

/// Marks one row done or not done.
#[tauri::command]
pub async fn panic_mark(state: State<'_, AppState>, name: String, done: bool) -> Res<()> {
    require_unlocked(&state)?;
    panic_plan::set_done(&keylo_core::paths::data_dir(), &name, done).map(|_| ()).map_err(err)
}

/// A secret's account kind; None: Keylo works it out. Not a rule, so no identity check.
#[tauri::command]
pub async fn panic_set_kind(state: State<'_, AppState>, name: String, kind: Option<AccountKind>) -> Res<()> {
    require_unlocked(&state)?;
    AccountSettings::load(&keylo_core::paths::data_dir()).set_kind(&name, kind).map_err(err)
}

/// A secret's own change-password link (https only); None or blank: the usual one.
#[tauri::command]
pub async fn account_set_change_url(state: State<'_, AppState>, name: String, change_url: Option<String>) -> Res<()> {
    require_unlocked(&state)?;
    AccountSettings::load(&keylo_core::paths::data_dir()).set_change_url(&name, change_url.as_deref()).map_err(err)
}

/// What the secret's page shows: its account kind and where it came from, what Keylo would pick
/// on its own, and the change-password link (yours, and the one Keylo would use without it).
#[tauri::command]
pub async fn account_kind(state: State<'_, AppState>, name: String) -> Res<Value> {
    require_unlocked(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let info = SecretStore::default().resolve(&name).map_err(err)?.ok_or("That secret isn't there any more.")?;
        let settings = AccountSettings::load(&keylo_core::paths::data_dir());
        let now = keylo_core::account_kind::kind_of(&info, &settings);
        let auto = keylo_core::account_kind::detect(&info);
        let own = settings.get(&info.name).and_then(|s| s.change_url.clone());
        let usual = keylo_core::account_kind::change_password_url(&info, &AccountSettings::empty());
        Ok(serde_json::json!({
            "kind": now.kind.id(),
            "kindLabel": now.kind.label(),
            "source": now.source,
            "autoKind": auto.kind.id(),
            "autoLabel": auto.kind.label(),
            "autoSource": auto.source,
            "changeUrl": own,
            "usualChangeUrl": usual,
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

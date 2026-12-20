//! Security → Doctor: duplicates and stale copies (see `keylo_core::doctor`). Scanning reads every
//! value to compare them, so it asks for the identity check; values never leave core. Combining
//! asks for the approval signed changes need when grants or allowlists name the secrets it removes.

use keylo_core::doctor::{self, Group, MergeOutcome, MergePreview, Report};
use keylo_core::history::EarlierValue;
use keylo_core::paths;
use keylo_core::relocate;
use keylo_core::store::SecretStore;
use keylo_core::types::SecretTypeCatalog;
use tauri::{State, WebviewWindow};

use crate::commands::{confirm, ensure, err, require_unlocked, Res};
use crate::AppState;

/// Every duplicate group, newest scan. Reads every value (in memory, to compare), so it asks for
/// the identity check (or uses the session).
#[tauri::command]
pub async fn doctor_scan(window: WebviewWindow, state: State<'_, AppState>) -> Res<Report> {
    ensure(&window, &state, "Keylo: check for duplicates", true).await?;
    tauri::async_runtime::spawn_blocking(|| doctor::scan(&SecretStore::default(), &SecretTypeCatalog::default(), &paths::data_dir()))
        .await
        .map_err(|e| e.to_string())?
        .map_err(err)
}

/// Secrets the person picked in a list, compared side by side like a duplicate group, so they can
/// be combined. Reads their values (in memory, to compare), so it asks for the identity check.
#[tauri::command]
pub async fn doctor_group_of(window: WebviewWindow, state: State<'_, AppState>, names: Vec<String>) -> Res<Group> {
    ensure(&window, &state, "Keylo: compare secrets to combine", true).await?;
    tauri::async_runtime::spawn_blocking(move || doctor::group_of(&SecretStore::default(), &SecretTypeCatalog::default(), &paths::data_dir(), &names))
        .await
        .map_err(|e| e.to_string())?
        .map_err(err)
}

/// What combining `others` into `keeper` would leave, without changing anything. Secret fields are
/// only named, never shown.
#[tauri::command]
pub async fn doctor_merge_preview(window: WebviewWindow, state: State<'_, AppState>, keeper: String, others: Vec<String>, choices: Option<doctor::Choices>) -> Res<MergePreview> {
    ensure(&window, &state, "Keylo: preview combining duplicates", true).await?;
    tauri::async_runtime::spawn_blocking(move || {
        doctor::merge_preview(&SecretStore::default(), &SecretTypeCatalog::default(), &paths::data_dir(), &keeper, &others, &choices.unwrap_or_default())
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(err)
}

/// Combines `others` into `keeper`: fields only they have are copied, differing passwords kept in
/// the keeper's earlier values, every rule repointed, and the others deleted.
#[tauri::command]
pub async fn doctor_merge(window: WebviewWindow, state: State<'_, AppState>, keeper: String, others: Vec<String>, choices: Option<doctor::Choices>) -> Res<MergeOutcome> {
    let dir = paths::data_dir();
    if doctor::merge_needs_approval(&dir, &others) {
        let n = others.len() + 1;
        confirm(&window, &format!("Keylo: combine {n} secrets into '{keeper}' and move their rules")).await?;
    } else {
        ensure(&window, &state, "Keylo: combine duplicates", true).await?;
    }
    tauri::async_runtime::spawn_blocking(move || {
        let _acting = keylo_core::changes::acting_as("you (app)");
        let outcome = doctor::merge(&SecretStore::default(), &SecretTypeCatalog::default(), &dir, &keeper, &others, &choices.unwrap_or_default())?;
        for w in &outcome.warnings {
            keylo_core::diag::warn("doctor", w.clone());
        }
        Ok(outcome)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(err)
}

/// "Remove the code from Keylo": after the person has set the account up in an authenticator app.
/// A change to a secret's data, approved like any edit.
#[tauri::command]
pub async fn doctor_remove_code(window: WebviewWindow, state: State<'_, AppState>, name: String) -> Res<()> {
    ensure(&window, &state, &format!("Keylo: remove the one-time code from '{name}'"), true).await?;
    tauri::async_runtime::spawn_blocking(move || {
        let _acting = keylo_core::changes::acting_as("you (app)");
        keylo_core::two_factor::remove_code(&SecretStore::default(), &SecretTypeCatalog::default(), &name).map(|_| ())
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(err)
}

/// "Not duplicates" / "Leave as is": remembered for this set of secrets.
#[tauri::command]
pub async fn doctor_dismiss(state: State<'_, AppState>, names: Vec<String>) -> Res<()> {
    require_unlocked(&state)?;
    doctor::dismiss(&paths::data_dir(), &names).map_err(err)
}

/// "Rename both": the suggested clearer names, as one move (grants, pins, the headless set and
/// sandbox profiles follow). The renamed set is then remembered as different accounts.
#[tauri::command]
pub async fn doctor_rename(window: WebviewWindow, state: State<'_, AppState>, renames: Vec<(String, String)>) -> Res<Vec<(String, String)>> {
    require_unlocked(&state)?;
    let store = SecretStore::default();
    let dir = paths::data_dir();
    let relocator = relocate::Relocator::new(&store, &dir).audited("you (app)");
    let request = relocate::Request { secrets: renames.clone(), ..Default::default() };
    let plan = relocator.plan(&request).map_err(err)?;
    if plan.needs_approval {
        confirm(&window, &format!("Keylo: rename {} secrets", plan.renames.len())).await?;
    } else {
        ensure(&window, &state, "Unlock Keylo", false).await?;
    }
    let outcome = relocator.apply(&plan).map_err(err)?;
    for w in &outcome.warnings {
        keylo_core::diag::warn("move", w.clone());
    }
    let outcome = outcome.into_result().map_err(err)?;
    let new_names: Vec<String> = outcome.moved.iter().map(|(_, to)| to.clone()).collect();
    if new_names.len() > 1 {
        let _ = doctor::dismiss(&dir, &new_names);
    }
    Ok(outcome.moved)
}

/// "Add websites": each (login, website) Doctor suggested and you confirmed, in one pass. Reads and
/// saves each login again with only its website changed. Returns the names that got one.
#[tauri::command]
pub async fn doctor_add_websites(window: WebviewWindow, state: State<'_, AppState>, websites: Vec<(String, String)>) -> Res<Vec<String>> {
    let n = websites.len();
    ensure(&window, &state, &format!("Keylo: add websites to {n} login{}", if n == 1 { "" } else { "s" }), false).await?;
    tauri::async_runtime::spawn_blocking(move || {
        let _acting = keylo_core::changes::acting_as("you (app)");
        doctor::add_websites(&SecretStore::default(), &SecretTypeCatalog::default(), &websites)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(err)
}

/// A secret's earlier values (kept when duplicates were combined or an import updated it): which
/// field, when and from where. No values.
#[tauri::command]
pub async fn secret_history(window: WebviewWindow, state: State<'_, AppState>, name: String) -> Res<Vec<EarlierValue>> {
    ensure(&window, &state, &format!("Keylo: show earlier passwords of '{name}'"), true).await?;
    tauri::async_runtime::spawn_blocking(move || keylo_core::history::list(&SecretStore::default(), &name))
        .await
        .map_err(|e| e.to_string())?
        .map_err(err)
}

/// Copies one earlier value (cleared from the clipboard after the usual time). Returns the seconds.
#[tauri::command]
pub async fn copy_earlier_value(window: WebviewWindow, state: State<'_, AppState>, name: String, index: usize) -> Res<i64> {
    ensure(&window, &state, &format!("Keylo: copy an earlier password of '{name}'"), true).await?;
    let text = tauri::async_runtime::spawn_blocking({
        let name = name.clone();
        move || keylo_core::history::value(&SecretStore::default(), &name, index)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(err)?;
    let token = keylo_core::platform::current().clipboard().set_text(&text).map_err(err)?;
    let seconds = keylo_core::config::KeyloConfig::load().map(|c| c.clipboard_seconds).unwrap_or(30);
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(seconds as u64));
        keylo_core::platform::current().clipboard().clear_if_unchanged(token);
    });
    let _ = keylo_core::activity::Activity::default().record_use(&name, "copied");
    let _ = keylo_core::access::audit("get", std::slice::from_ref(&name), None, "you (app)");
    Ok(seconds)
}

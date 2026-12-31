//! The emergency code in the app (see keylo_platform's emergency_code.rs): Settings → Passphrase &
//! unlock makes, shows and cancels it, and "Forgot your passphrase?" on the unlock screen takes one.
//!
//! A code works once. Right after an unlock with one, the app asks for a new code (and offers a new
//! passphrase, in case it was forgotten). For a few minutes after that unlock, those two steps don't
//! ask for the identity check again: typing the code proved it's you, and Windows Hello or Touch ID
//! may well be what stopped working.
//!
//! The code reaches the page only to be shown and printed once. It's never logged, stored, synced,
//! backed up, or sent to the browser extension or a phone.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Serialize;
use tauri::{State, WebviewWindow};
use zeroize::Zeroizing;

use crate::commands::{confirm, err, require_unlocked, Res};
use crate::AppState;

/// When this app last unlocked the vault with an emergency code, until a new code is made or skipped.
static USED_AT: Mutex<Option<Instant>> = Mutex::new(None);
/// How long after that unlock the replacement steps go without another identity check.
const GRACE: Duration = Duration::from_secs(10 * 60);

fn just_used() -> bool {
    USED_AT.lock().unwrap().is_some_and(|t| t.elapsed() < GRACE)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EmergencyCodeState {
    /// This vault can have one (Windows, or macOS's Keychain vault; it also needs a passphrase).
    supported: bool,
    has: bool,
    /// When it was made (RFC 3339).
    made: Option<String>,
    /// The vault was just unlocked with the code, which is now cancelled: ask for a new one.
    replace_now: bool,
}

#[tauri::command]
pub async fn emergency_code_state() -> Res<EmergencyCodeState> {
    let supported = keylo_platform::emergency_code_supported();
    let made = if supported { keylo_platform::vault_emergency_code_made().map_err(err)? } else { None };
    Ok(EmergencyCodeState { supported, has: made.is_some(), made: made.map(|t| t.to_rfc3339()), replace_now: just_used() })
}

/// Makes a new emergency code (cancelling any earlier one) and returns it, to show and print once.
/// Asks for the identity check, unless the vault was just unlocked with the old code.
#[tauri::command]
pub async fn new_emergency_code(window: WebviewWindow, state: State<'_, AppState>) -> Res<String> {
    require_unlocked(&state)?;
    if !just_used() {
        confirm(&window, "Keylo: make a new emergency code").await?;
    }
    let code = tauri::async_runtime::spawn_blocking(|| keylo_platform::new_vault_emergency_code(None))
        .await
        .map_err(|e| e.to_string())?
        .map_err(err)?;
    *USED_AT.lock().unwrap() = None;
    Ok(code.to_string())
}

/// Cancels the emergency code. Asks for the identity check.
#[tauri::command]
pub async fn cancel_emergency_code(window: WebviewWindow, state: State<'_, AppState>) -> Res<bool> {
    require_unlocked(&state)?;
    confirm(&window, "Keylo: cancel the emergency code").await?;
    keylo_platform::cancel_vault_emergency_code().map_err(err)
}

/// Opens a master-passphrase vault with its emergency code, which is cancelled as it's used. Typing
/// the code proves it's you, so this opens the app's identity gate too, like the passphrase does.
#[tauri::command]
pub async fn vault_unlock_emergency(state: State<'_, AppState>, code: String) -> Res<()> {
    let code = Zeroizing::new(code);
    tauri::async_runtime::spawn_blocking(move || keylo_platform::unlock_vault_emergency(&code))
        .await
        .map_err(|e| e.to_string())?
        .map_err(err)?;
    *USED_AT.lock().unwrap() = Some(Instant::now());
    state.gate.lock().unwrap().mark_verified().map_err(err)?;
    Ok(())
}

/// Right after an unlock with the emergency code: a new master passphrase, for when the old one was
/// forgotten (the current one isn't needed: the vault is unlocked). Replaces the vault key, as any
/// passphrase change does. Returns whether Windows Hello / Touch ID unlock was turned off by it.
#[tauri::command]
pub async fn emergency_new_passphrase(state: State<'_, AppState>, passphrase: String) -> Res<bool> {
    require_unlocked(&state)?;
    if !just_used() {
        return Err("This is only right after unlocking with your emergency code. Change the passphrase in Settings → Passphrase & unlock.".into());
    }
    let passphrase = Zeroizing::new(passphrase);
    tauri::async_runtime::spawn_blocking(move || {
        let had_hello = keylo_platform::vault_has_hello().unwrap_or(false);
        keylo_platform::set_vault_passphrase(None, Some(&passphrase))?;
        Ok::<_, keylo_core::Error>(had_hello)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(err)
}

/// "Not now" after an unlock with the emergency code: no new code (Settings → Passphrase & unlock can make one).
#[tauri::command]
pub async fn skip_emergency_code() -> Res<()> {
    *USED_AT.lock().unwrap() = None;
    Ok(())
}

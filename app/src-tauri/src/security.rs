//! Security-posture commands for the desktop Settings → Security panel: the score + advisory findings
//! (`security_posture`) and the per-OS security help topics (`security_help`). Both read the live
//! install through `keylo_core::posture`; the help markdown lives in `crates/keylo-core/src/help/*.md`.

use keylo_core::config::KeyloConfig;
use keylo_core::paths;
use keylo_core::posture::{self, PostureEnv, PostureReport};

use crate::commands::{err, Res};

/// Reads the environment the scorer needs, filling the platform-crate facts (master passphrase,
/// biometric unlock, store status) that `keylo_core` can't reach on its own.
fn env() -> PostureEnv {
    let mut env = PostureEnv::detect(
        &paths::data_dir(),
        keylo_platform::vault_has_passphrase().unwrap_or(false),
        keylo_platform::vault_has_hello().unwrap_or(false),
        keylo_platform::store_status(),
    );
    env.biometric_unlock_chip_bound = keylo_platform::vault_hello_chip_bound();
    env.emergency_code = keylo_platform::vault_has_emergency_code().unwrap_or(false);
    env
}

#[tauri::command]
pub fn security_posture() -> Res<PostureReport> {
    let config = KeyloConfig::load().map_err(err)?;
    Ok(posture::evaluate(&config, &env()))
}

#[tauri::command]
pub fn security_help(topic: String) -> Res<String> {
    posture::render_help(&topic, &env()).ok_or_else(|| format!("Unknown help topic '{topic}'."))
}

/// Security → Passwords: checks every stored password (weak, reused, old, no one-time codes) and how
/// exposed secrets are to agents. Reads every value, so it asks for the identity check first. Runs on
/// this device only, unless `leaks` (off until the person turns it on) also looks each password up in
/// known leaks: see [`keylo_core::leaked`].
#[tauri::command]
pub async fn password_health(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, crate::AppState>,
    leaks: bool,
) -> Res<keylo_core::password_health::HealthReport> {
    crate::commands::ensure(&window, &state, "Keylo: check your passwords", true).await?;
    tauri::async_runtime::spawn_blocking(move || {
        let config = KeyloConfig::load()?;
        let store = keylo_core::store::SecretStore::default();
        let types = keylo_core::types::SecretTypeCatalog::default();
        let visibility = keylo_core::visibility::Visibility::load(&config);
        let catalog = keylo_core::categories::CategoryCatalog::default();
        let settings = keylo_core::account_kind::AccountSettings::load(&paths::data_dir());
        let look_up: Option<keylo_core::password_health::LookUp> = if leaks { Some(&keylo_core::leaked::look_up) } else { None };
        keylo_core::password_health::check_with_leaks(&store, &types, &visibility, &catalog, &settings, look_up)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(err)
}

/// The security score now, and what it would be with and without a master passphrase (removing it
/// also turns off the Windows Hello / Touch ID unlock, which needs it). For the passphrase card.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PassphraseScore {
    pub current: u8,
    pub with: u8,
    pub without: u8,
}

#[tauri::command]
pub fn passphrase_score() -> Res<PassphraseScore> {
    let config = KeyloConfig::load().map_err(err)?;
    let now = env();
    let mut with = env();
    with.has_master_passphrase = true;
    let mut without = env();
    without.has_master_passphrase = false;
    without.biometric_unlock = false;
    Ok(PassphraseScore {
        current: posture::evaluate(&config, &now).score,
        with: posture::evaluate(&config, &with).score,
        without: posture::evaluate(&config, &without).score,
    })
}

/// Change password, step 1: saves the new password into the login and keeps the old one in its
/// earlier values, before the person changes it on the site. Returns the field changed.
#[tauri::command]
pub async fn password_change_save(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, crate::AppState>,
    name: String,
    password: String,
) -> Res<String> {
    let password = zeroize::Zeroizing::new(password);
    crate::commands::ensure(
        &window,
        &state,
        &format!("Keylo: save a new password for '{name}'"),
        false,
    )
    .await?;
    tauri::async_runtime::spawn_blocking(move || {
        let _acting = keylo_core::changes::acting_as("you (app)");
        keylo_core::password_change::replace(
            &keylo_core::store::SecretStore::default(),
            &keylo_core::types::SecretTypeCatalog::default(),
            &name,
            &password,
        )
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(err)
}

/// Change password, "No, keep the old one": puts the old password back (the new one is kept as an
/// earlier value).
#[tauri::command]
pub async fn password_change_undo(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, crate::AppState>,
    name: String,
) -> Res<()> {
    crate::commands::ensure(
        &window,
        &state,
        &format!("Keylo: put back the old password of '{name}'"),
        true,
    )
    .await?;
    tauri::async_runtime::spawn_blocking(move || {
        let _acting = keylo_core::changes::acting_as("you (app)");
        keylo_core::password_change::undo(
            &keylo_core::store::SecretStore::default(),
            &keylo_core::types::SecretTypeCatalog::default(),
            &name,
        )
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(err)
}

/// "Not important" in the password check (or undoing it). Not a rule, so no identity check.
#[tauri::command]
pub async fn account_set_not_important(
    state: tauri::State<'_, crate::AppState>,
    name: String,
    not_important: bool,
) -> Res<()> {
    crate::commands::require_unlocked(&state)?;
    keylo_core::account_kind::AccountSettings::load(&paths::data_dir())
        .set_not_important(&name, not_important)
        .map_err(err)
}

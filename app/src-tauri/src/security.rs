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
    PostureEnv::detect(
        &paths::data_dir(),
        keylo_platform::vault_has_passphrase().unwrap_or(false),
        keylo_platform::vault_has_hello().unwrap_or(false),
        keylo_platform::store_status(),
    )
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

//! The emergency code, for the app and the CLI: a printed code that unlocks the vault when the master
//! passphrase and Windows Hello / Touch ID are all unavailable. How it's made and kept is in
//! `sqlite_vault/emergency.rs`.
//!
//! Windows and macOS only: it's another way to open a vault that has a master passphrase. Linux's
//! desktop vault opens with the keyring and has no master passphrase, the headless vault file has
//! only its own passphrase, and a phone's vault opens with the device's hardware key, so there's
//! nothing for a code to stand in for there.
//!
//! Each step is recorded in the activity log (made, cancelled, used), never the code itself.

use chrono::{DateTime, Utc};
use keylo_core::Result;
use zeroize::Zeroizing;

#[cfg(any(windows, target_os = "macos"))]
fn vault() -> Option<&'static crate::sqlite_vault::SqliteVault> {
    #[cfg(windows)]
    return crate::windows_platform::vault_for_emergency_code();
    #[cfg(target_os = "macos")]
    return crate::macos::vault_for_emergency_code();
}

#[cfg(any(windows, target_os = "macos"))]
fn ready() -> Result<&'static crate::sqlite_vault::SqliteVault> {
    vault().ok_or_else(|| keylo_core::Error::msg("Keylo's vault isn't ready."))
}

/// Records a step in the activity log ("emergency-code", with what happened). Never the code.
fn note(what: &str) {
    keylo_core::changes::record(&keylo_core::paths::data_dir(), keylo_core::changes::Change::new("emergency-code").target(what));
}

/// Whether this computer's vault can have an emergency code at all (Windows, or macOS's Keychain
/// vault). It also needs a master passphrase, which [`crate::vault_has_passphrase`] tells.
pub fn emergency_code_supported() -> bool {
    #[cfg(any(windows, target_os = "macos"))]
    return vault().is_some();
    #[cfg(not(any(windows, target_os = "macos")))]
    false
}

/// Whether the vault has an emergency code. Readable while it's locked (the unlock screen offers it).
pub fn vault_has_emergency_code() -> Result<bool> {
    #[cfg(any(windows, target_os = "macos"))]
    return match vault() {
        Some(v) => v.has_emergency_code(),
        None => Ok(false),
    };
    #[cfg(not(any(windows, target_os = "macos")))]
    Ok(false)
}

/// When the vault's emergency code was made, or None when it has none.
pub fn vault_emergency_code_made() -> Result<Option<DateTime<Utc>>> {
    #[cfg(any(windows, target_os = "macos"))]
    return match vault() {
        Some(v) => v.emergency_code_made(),
        None => Ok(None),
    };
    #[cfg(not(any(windows, target_os = "macos")))]
    Ok(None)
}

/// Makes a new emergency code, cancelling any earlier one, and returns it to show (and print) once.
/// Keylo keeps no copy. Needs a master passphrase, and the vault unlocked (or `passphrase`).
pub fn new_vault_emergency_code(passphrase: Option<&str>) -> Result<Zeroizing<String>> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        let v = ready()?;
        let replaced = v.has_emergency_code().unwrap_or(false);
        let code = v.new_emergency_code(passphrase)?;
        note(if replaced { "made a new one; the old one no longer works" } else { "made one" });
        Ok(code)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = passphrase;
        keylo_core::bail!("An emergency code isn't available on this platform: it stands in for a master passphrase, which Keylo's vault has only on Windows and macOS.")
    }
}

/// Cancels the vault's emergency code. False when it had none.
pub fn cancel_vault_emergency_code() -> Result<bool> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        let cancelled = ready()?.cancel_emergency_code()?;
        if cancelled {
            note("cancelled");
        }
        Ok(cancelled)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    Ok(false)
}

/// Unlocks the vault with its emergency code, which is then cancelled: make a new one right away
/// ([`new_vault_emergency_code`]). The code is checked for typos before the vault is tried.
pub fn unlock_vault_emergency(code: &str) -> Result<()> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        ready()?.unlock_emergency(code)?;
        note("unlocked the vault with it; it no longer works");
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = code;
        keylo_core::bail!("An emergency code isn't available on this platform.")
    }
}

/// After the master passphrase was set, changed or removed (which cancels the code, see
/// [`crate::RotateReport::emergency_code_removed`]), records that the code went with it.
#[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
pub(crate) fn note_cancelled_by_passphrase(passphrase_removed: bool) {
    note(if passphrase_removed { "cancelled: the master passphrase was removed" } else { "cancelled: the vault key was replaced" });
}

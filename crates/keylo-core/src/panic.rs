//! The panic button: when you think an account, a device or the vault itself was exposed.
//!
//! It does three things, in this order:
//! 1. **Cuts off access now.** Every access key goes (agents, sandboxes, apps Keylo started), the
//!    unlock session and change window end, and agents' MCP servers stop (the app does that part).
//! 2. **Cuts off other devices.** Removing a synced device gives the devices left a new vault key,
//!    so a stolen phone can't read anything written after.
//! 3. **Replaces this computer's vault key** when you lock, under a new passphrase you must set. The
//!    computer you're on keeps working until then.
//!
//! What it can't do: take back what was already copied. A copied vault file opens with the old
//! passphrase, an old backup with its password, and a value someone read is theirs. That's why the
//! panic plan (crate::panic_plan) lists the passwords to change at the sites themselves.
//!
//! `panic.json` in the data folder records where you are. It's unsigned bookkeeping: it grants
//! nothing, and deleting it only drops the reminder to finish.

use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::KeyloConfig;
use crate::{paths, Result};

const FILE: &str = "panic.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PanicState {
    pub started: Option<DateTime<Utc>>,
    /// What you think was exposed, as the panic plan reads it.
    #[serde(default)]
    pub exposure: Value,
    /// When access was cut off (keys revoked, sessions ended).
    #[serde(default)]
    pub cutoff_at: Option<DateTime<Utc>>,
    /// How many access keys the cutoff revoked.
    #[serde(default)]
    pub keys_revoked: usize,
    /// The vault key still has to be replaced: at the next lock, or the next unlock if Keylo locked
    /// some other way (the screen locked, the session ran out, Keylo quit).
    #[serde(default)]
    pub rekey_pending: bool,
    #[serde(default)]
    pub rekeyed_at: Option<DateTime<Utc>>,
    /// Devices removed from sync, by name.
    #[serde(default)]
    pub devices_removed: Vec<String>,
}

impl PanicState {
    /// The panic is under way: something is still to do or to look at.
    pub fn active(&self) -> bool {
        self.started.is_some()
    }
}

fn path_in(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

pub fn load_in(dir: &Path) -> PanicState {
    fs::read(path_in(dir)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn load() -> PanicState {
    load_in(&paths::data_dir())
}

pub fn save_in(dir: &Path, state: &PanicState) -> Result<()> {
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!("{FILE}.tmp"));
    fs::write(&tmp, serde_json::to_vec_pretty(state).unwrap())?;
    fs::rename(&tmp, path_in(dir))?;
    Ok(())
}

pub fn save(state: &PanicState) -> Result<()> {
    save_in(&paths::data_dir(), state)
}

/// Ends the panic (you're done with it): forgets where you were.
pub fn clear_in(dir: &Path) {
    let _ = fs::remove_file(path_in(dir));
}

pub fn clear() {
    clear_in(&paths::data_dir())
}

/// Revokes every access key: agents' standing keys, sandbox keys and app runs. Revoking needs no
/// approval (it only takes access away). Returns how many went.
pub fn revoke_all_keys(config: &mut KeyloConfig) -> usize {
    revoke_all_keys_in(&paths::data_dir(), config)
}

/// [`revoke_all_keys`] for the config in `dir` (the data folder).
pub fn revoke_all_keys_in(dir: &Path, config: &mut KeyloConfig) -> usize {
    let ids: Vec<String> = config.access_keys.iter().map(|k| k.id.clone()).collect();
    let mut n = 0;
    for id in ids {
        if config.revoke_key_in(dir, &id).is_ok() {
            n += 1;
        }
    }
    n
}

/// Step 1 for this data folder: starts the panic (if it hasn't), revokes every access key and
/// records that the vault key must be replaced. The caller also locks (ending the session and the
/// change window) and stops what runs.
pub fn cut_off_in(dir: &Path, config: &mut KeyloConfig, exposure: Value) -> Result<PanicState> {
    let mut state = load_in(dir);
    if state.started.is_none() {
        state.started = Some(Utc::now());
    }
    if !exposure.is_null() {
        state.exposure = exposure;
    }
    state.keys_revoked += revoke_all_keys_in(dir, config);
    state.cutoff_at = Some(Utc::now());
    state.rekey_pending = true;
    save_in(dir, &state)?;
    crate::changes::record(dir, crate::changes::Change::new("panic").target("cut off access"));
    Ok(state)
}

/// The vault key was replaced.
pub fn rekeyed_in(dir: &Path) -> Result<PanicState> {
    let mut state = load_in(dir);
    state.rekey_pending = false;
    state.rekeyed_at = Some(Utc::now());
    save_in(dir, &state)?;
    crate::changes::record(dir, crate::changes::Change::new("panic").target("replaced the vault key"));
    Ok(state)
}

/// A device was removed from sync during the panic.
pub fn device_removed_in(dir: &Path, name: &str) -> Result<()> {
    let mut state = load_in(dir);
    if !state.devices_removed.iter().any(|d| d == name) {
        state.devices_removed.push(name.to_string());
    }
    save_in(dir, &state)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("keylo-panic-{}-{}", std::process::id(), rand::random::<u32>()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn nothing_is_under_way_until_you_start() {
        let dir = temp();
        assert!(!load_in(&dir).active());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_state_survives_a_restart_and_clears() {
        let dir = temp();
        let mut s = PanicState { started: Some(Utc::now()), rekey_pending: true, ..Default::default() };
        s.devices_removed.push("Pixel".into());
        save_in(&dir, &s).unwrap();
        assert_eq!(load_in(&dir), s);
        device_removed_in(&dir, "Pixel").unwrap();
        device_removed_in(&dir, "iPad").unwrap();
        assert_eq!(load_in(&dir).devices_removed, ["Pixel", "iPad"]);
        let done = rekeyed_in(&dir).unwrap();
        assert!(!done.rekey_pending && done.rekeyed_at.is_some());
        clear_in(&dir);
        assert!(!load_in(&dir).active());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cutting_off_starts_the_panic_and_asks_for_a_new_vault_key() {
        // No keys here: revoking writes to the real data folder, and revoke_key has its own tests.
        let dir = temp();
        let mut config = KeyloConfig::default();
        let s = cut_off_in(&dir, &mut config, serde_json::json!({ "email": "me@gmail.com" })).unwrap();
        assert!(s.active() && s.rekey_pending && s.cutoff_at.is_some());
        assert_eq!(load_in(&dir).exposure["email"], "me@gmail.com");
        // A second cutoff keeps when it started and what was exposed.
        let again = cut_off_in(&dir, &mut config, Value::Null).unwrap();
        assert_eq!(again.started, s.started);
        assert_eq!(again.exposure["email"], "me@gmail.com");
        let _ = fs::remove_dir_all(&dir);
    }
}

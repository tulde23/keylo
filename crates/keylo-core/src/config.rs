//! config.json: the identity-check mode, timeouts, access keys and provider settings. Fields this
//! version doesn't know are kept as they are, so older and newer versions can share one file.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::access::AccessKey;
use crate::{paths, Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum HelloMode {
    /// Verify once, then trust this user for `session_minutes` (CLI and app share it).
    #[default]
    Session,
    /// Verify on every value access.
    Always,
    /// No prompt; rely on the OS login alone.
    Never,
}

fn d_session() -> i64 {
    15
}
fn d_clipboard() -> i64 {
    30
}
fn d_audit() -> i64 {
    90
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyloConfig {
    #[serde(default)]
    pub hello: HelloMode,
    #[serde(default = "d_session")]
    pub session_minutes: i64,
    #[serde(default = "d_clipboard")]
    pub clipboard_seconds: i64,
    /// Days of audit log to keep; 0 keeps everything.
    #[serde(default = "d_audit")]
    pub audit_retention_days: i64,
    #[serde(default)]
    pub access_keys: Vec<AccessKey>,
    /// Set once the vault has been upgraded from name-only identity to path identity (a secret's
    /// name is its full category path). Keeps the one-time migration from re-scanning the store on
    /// every launch. See [`crate::migrate`].
    #[serde(default)]
    pub paths_migrated: bool,
    /// Per-provider settings, e.g. { "1password": { "vault": "Private" } }.
    #[serde(default)]
    pub providers: BTreeMap<String, BTreeMap<String, String>>,
    /// Anything else in the file, written back unchanged.
    #[serde(flatten)]
    pub other: BTreeMap<String, Value>,
    /// Whether config.json verified (see [`crate::policy`]). Not stored.
    #[serde(skip)]
    pub policy_status: Option<crate::policy::Status>,
}

impl Default for KeyloConfig {
    fn default() -> Self {
        serde_json::from_str("{}").unwrap()
    }
}

impl KeyloConfig {
    pub fn path_in(dir: &Path) -> PathBuf {
        dir.join("config.json")
    }

    pub fn load() -> Result<Self> {
        Self::load_from(&paths::data_dir())
    }

    /// Loads the config, verified: a version changed outside Keylo is replaced by the last good copy,
    /// or (with none) by the defaults, which grant no access keys. Revoked keys are dropped.
    pub fn load_from(dir: &Path) -> Result<Self> {
        let path = Self::path_in(dir);
        let (bytes, status) = crate::policy::read(&path)?;
        let mut config: KeyloConfig = match bytes {
            None => Self::default(),
            Some(b) => {
                let text = String::from_utf8_lossy(&b);
                serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|e| Error::msg(format!("config.json is invalid: {e}")))?
            }
        };
        let revoked = crate::policy::revoked_in(dir);
        config.access_keys.retain(|k| !revoked.contains(&k.id));
        if crate::policy::state_in(dir).get("pathsMigrated").and_then(Value::as_bool) == Some(true) {
            config.paths_migrated = true;
        }
        config.policy_status = Some(status);
        config.clamp();
        Ok(config)
    }

    pub fn save(&mut self) -> Result<()> {
        self.save_to(&paths::data_dir())
    }

    /// Saves the config, signed. Needs an approval in this process moments ago (a policy change always
    /// has one); see [`crate::policy::sign`].
    pub fn save_to(&mut self, dir: &Path) -> Result<()> {
        self.clamp();
        fs::create_dir_all(dir)?;
        crate::policy::write(&Self::path_in(dir), serde_json::to_string_pretty(self).unwrap().as_bytes())?;
        let live: Vec<String> = self.access_keys.iter().map(|k| k.id.clone()).collect();
        crate::policy::prune_revocations_in(dir, &live);
        Ok(())
    }

    /// Revokes an access key without an approval (it only takes access away): drops it here and
    /// records it in `revocations.json`, which every load applies.
    pub fn revoke_key(&mut self, key_id: &str) -> Result<()> {
        self.access_keys.retain(|k| k.id != key_id);
        crate::policy::revoke_in(&paths::data_dir(), key_id)
    }

    fn clamp(&mut self) {
        self.session_minutes = self.session_minutes.clamp(1, 24 * 60);
        self.clipboard_seconds = self.clipboard_seconds.clamp(5, 600);
        self.audit_retention_days = if self.audit_retention_days <= 0 { 0 } else { self.audit_retention_days.clamp(7, 3650) };
    }
}

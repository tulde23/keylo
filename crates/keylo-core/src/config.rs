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
fn d_change_window() -> i64 {
    1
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
    /// After you approve an ordinary change (add, edit, move or delete a secret), further ordinary
    /// changes go through without asking again for this many minutes. 0 asks every time. Changes to a
    /// guard (allowlists, access keys, settings…) always ask. See [`crate::gate::ChangeKind`].
    #[serde(default = "d_change_window")]
    pub change_window_minutes: i64,
    #[serde(default = "d_clipboard")]
    pub clipboard_seconds: i64,
    /// Days of audit log to keep; 0 keeps everything.
    #[serde(default = "d_audit")]
    pub audit_retention_days: i64,
    #[serde(default)]
    pub access_keys: Vec<AccessKey>,
    /// Apps Keylo launches with access to chosen secrets (see [`crate::apps`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub apps: Vec<crate::apps::ConnectedApp>,
    /// Set once the vault has been upgraded from name-only identity to path identity (a secret's
    /// name is its full category path). Keeps the one-time migration from re-scanning the store on
    /// every launch. See [`crate::migrate`].
    #[serde(default)]
    pub paths_migrated: bool,
    /// The secret types that are Keylo-app-only by default (see [`crate::visibility`]). `None` means
    /// the built-in defaults: Identity, Credit card and Bank account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_only_types: Option<Vec<String>>,
    /// The SSH agent: on or off, and which keys it offers (see [`crate::ssh_agent`]).
    #[serde(default, skip_serializing_if = "crate::ssh_agent::SshAgentConfig::is_default")]
    pub ssh_agent: crate::ssh_agent::SshAgentConfig,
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
        // What's in effect now, to audit what this save changes.
        let before = Self::load_from(dir).unwrap_or_default();
        crate::policy::write(&Self::path_in(dir), serde_json::to_string_pretty(self).unwrap().as_bytes())?;
        let live: Vec<String> = self.access_keys.iter().map(|k| k.id.clone()).collect();
        crate::policy::prune_revocations_in(dir, &live);
        audit_config_changes(dir, &before, self);
        Ok(())
    }

    /// Revokes an access key without an approval (it only takes access away): drops it here and
    /// records it in `revocations.json`, which every load applies.
    pub fn revoke_key(&mut self, key_id: &str) -> Result<()> {
        self.revoke_key_in(&paths::data_dir(), key_id)
    }

    /// [`KeyloConfig::revoke_key`] for the config in `dir` (the data folder).
    pub fn revoke_key_in(&mut self, dir: &Path, key_id: &str) -> Result<()> {
        let name = self.access_keys.iter().find(|k| k.id == key_id).map(|k| k.name.clone());
        let hash = self.access_keys.iter().find(|k| k.id == key_id).map(|k| k.hash.clone());
        self.access_keys.retain(|k| k.id != key_id);
        let dir = dir.to_path_buf();
        if let Some(h) = hash {
            crate::access::forget_reference_in(&dir, &h);
        }
        crate::policy::revoke_in(&dir, key_id)?;
        crate::changes::record(&dir, crate::changes::Change::new("key-revoke").target(&key_label(name.as_deref().unwrap_or(""), key_id)));
        Ok(())
    }

    fn clamp(&mut self) {
        self.session_minutes = self.session_minutes.clamp(1, 24 * 60);
        self.change_window_minutes = self.change_window_minutes.clamp(0, crate::gate::MAX_CHANGE_WINDOW_MINUTES);
        self.clipboard_seconds = self.clipboard_seconds.clamp(5, 600);
        self.audit_retention_days = if self.audit_retention_days <= 0 { 0 } else { self.audit_retention_days.clamp(7, 3650) };
    }
}

/// How an access key is named in the audit log: "name (id)".
fn key_label(name: &str, id: &str) -> String {
    if name.is_empty() { id.to_string() } else { format!("{name} ({id})") }
}

/// Records what a config save changed: settings by name, and access keys created, changed (which
/// of their properties; secrets newly granted are listed) or removed.
fn audit_config_changes(dir: &Path, before: &KeyloConfig, after: &KeyloConfig) {
    use crate::changes::{record, Change};
    let mut settings: Vec<String> = Vec::new();
    if before.hello != after.hello {
        settings.push("hello".into());
    }
    if before.session_minutes != after.session_minutes {
        settings.push("sessionMinutes".into());
    }
    if before.change_window_minutes != after.change_window_minutes {
        settings.push("changeWindowMinutes".into());
    }
    if before.clipboard_seconds != after.clipboard_seconds {
        settings.push("clipboardSeconds".into());
    }
    if before.audit_retention_days != after.audit_retention_days {
        settings.push("auditRetentionDays".into());
    }
    for p in before.providers.keys().chain(after.providers.keys()) {
        let f = format!("providers.{p}");
        if before.providers.get(p) != after.providers.get(p) && !settings.contains(&f) {
            settings.push(f);
        }
    }
    for k in before.other.keys().chain(after.other.keys()) {
        if before.other.get(k) != after.other.get(k) && !settings.contains(k) {
            settings.push(k.clone());
        }
    }
    if !settings.is_empty() {
        record(dir, Change::new("settings").fields(&settings));
    }

    for key in &after.access_keys {
        let label = key_label(&key.name, &key.id);
        let Some(old) = before.access_keys.iter().find(|k| k.id == key.id) else {
            let mut c = Change::new("key-create").target(&label).secrets(&key.secrets);
            c.folders = key.categories.clone();
            record(dir, c);
            continue;
        };
        let mut fields: Vec<&str> = Vec::new();
        if old.name != key.name {
            fields.push("name");
        }
        if old.scope != key.scope {
            fields.push("scope");
        }
        if old.categories != key.categories {
            fields.push("categories");
        }
        if old.secrets != key.secrets {
            fields.push("secrets");
        }
        if old.codes != key.codes {
            fields.push("one-time codes");
        }
        if old.expires != key.expires {
            fields.push("expires");
        }
        if old.hash != key.hash {
            fields.push("token");
        }
        if fields.is_empty() {
            continue;
        }
        let mut added: Vec<String> = key.secrets.iter().filter(|s| !old.secrets.iter().any(|o| crate::eq_ic(o, s))).cloned().collect();
        added.extend(
            key.codes.iter().filter(|s| !old.codes.iter().any(|o| crate::eq_ic(o, s))).map(|s| format!("{s}{}", crate::access::CODE_SUFFIX)),
        );
        let added_folders: Vec<String> = key.categories.iter().filter(|s| !old.categories.iter().any(|o| crate::eq_ic(o, s))).cloned().collect();
        // Only secrets (or one-time codes) added: an "Always allow" approval (or a grant by hand).
        let grant = (fields == ["secrets"] && old.secrets.iter().all(|o| key.secrets.iter().any(|s| crate::eq_ic(o, s))))
            || (fields == ["one-time codes"] && old.codes.iter().all(|o| key.codes.iter().any(|s| crate::eq_ic(o, s))));
        let mut c = Change::new(if grant { "key-grant" } else { "key-update" }).target(&label).secrets(&added).fields(&fields);
        c.folders = added_folders;
        record(dir, c);
    }
    for old in before.access_keys.iter().filter(|o| !after.access_keys.iter().any(|k| k.id == o.id)) {
        record(dir, Change::new("key-revoke").target(&key_label(&old.name, &old.id)));
    }

    for app in &after.apps {
        let label = key_label(&app.name, &app.id);
        let Some(old) = before.apps.iter().find(|a| a.id == app.id) else {
            let mut c = Change::new("app-add").target(&label).secrets(&app.secrets);
            c.folders = app.categories.clone();
            record(dir, c);
            continue;
        };
        let mut fields: Vec<&str> = Vec::new();
        for (changed, field) in [
            (old.name != app.name, "name"),
            (old.program != app.program, "program"),
            (old.fingerprint != app.fingerprint, "fingerprint"),
            (old.scope != app.scope, "scope"),
            (old.categories != app.categories, "categories"),
            (old.secrets != app.secrets, "secrets"),
            (old.changes != app.changes, "changes"),
            (old.shortcuts != app.shortcuts, "shortcuts"),
        ] {
            if changed {
                fields.push(field);
            }
        }
        if !fields.is_empty() {
            let added: Vec<String> = app.secrets.iter().filter(|s| !old.secrets.iter().any(|o| crate::eq_ic(o, s))).cloned().collect();
            record(dir, Change::new("app-update").target(&label).secrets(&added).fields(&fields));
        }
    }
    for old in before.apps.iter().filter(|o| !after.apps.iter().any(|a| a.id == o.id)) {
        record(dir, Change::new("app-remove").target(&key_label(&old.name, &old.id)));
    }
}

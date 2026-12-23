use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::Serialize;
use zeroize::Zeroizing;

/// Where a secret's value physically lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum StorageKind {
    /// Inline in the OS store item.
    CredentialManager,
    /// An encrypted file under the data folder, referenced from the item.
    EncryptedFile,
}

/// Everything about a secret except its value. Safe to list and display.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretInfo {
    pub name: String,
    pub category: Option<String>,
    pub username: Option<String>,
    pub notes: Option<String>,
    /// When anything about it last changed (its value, a field, its look, its rules…).
    pub updated_at: DateTime<Utc>,
    /// When it was added. None for a secret added before Keylo kept this.
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
    /// When its value (a password, a key: any secret field) last changed. None for a secret whose
    /// value hasn't changed since before Keylo kept this.
    #[serde(default)]
    pub secret_changed_at: Option<DateTime<Utc>>,
    /// When it was last used: shown, copied, filled, run or read by an agent, here or on a synced
    /// device. See [`crate::last_used`]. Filled in by [`crate::store::SecretStore::list`] and `find`.
    #[serde(default)]
    pub last_used_at: Option<DateTime<Utc>>,
    pub size: usize,
    pub storage: StorageKind,
    /// An icon name chosen in the app ("Cloud24", or "img{hash}" for an uploaded image).
    pub icon: Option<String>,
    /// "#RRGGBB".
    pub color: Option<String>,
    /// A secret type id (login, database…); none for a plain secret.
    #[serde(rename = "type")]
    pub type_id: Option<String>,
    /// The type's non-secret fields (host, url…); secret fields are in the value.
    pub fields: BTreeMap<String, String>,
    /// Egress allowlist: destinations this secret may be sent to by `call_with_secrets`. Empty means
    /// unrestricted. See [`crate::egress`].
    #[serde(default)]
    pub egress: Vec<String>,
    /// Command allowlist: programs this secret may be handed to by `run_with_secrets`. Empty means
    /// unrestricted. See [`crate::command`].
    #[serde(default)]
    pub commands: Vec<String>,
    /// The secret's egress/command rules were changed outside Keylo (they don't match what Keylo
    /// signed). It fails closed: `egress` and `commands` hold [`crate::categories::DENY_ALL`] until
    /// the rules are set again through Keylo.
    #[serde(default)]
    pub policy_tampered: bool,
    /// The value is bytes, not text (a keystore, a .p12, a DER certificate): what kind, e.g.
    /// "PKCS#12", or "Binary". Recorded when it's saved, so lists can tell without decrypting; None for
    /// text, and for a binary secret saved before this was recorded. See [`crate::binary`].
    #[serde(default)]
    pub binary: Option<String>,
    /// The secret's own app-only choice, as signed: [`crate::visibility::APP`],
    /// [`crate::visibility::AGENTS`], or `None` to follow its type's default. Whether it's app-only
    /// in the end also depends on its folder: see [`crate::visibility::Visibility`].
    #[serde(default)]
    pub visibility: Option<String>,
    /// Labels for finding and grouping it, beside its folder: "1password" on what was imported from
    /// 1Password, say. See [`crate::store::normalize_tags`].
    #[serde(default)]
    pub tags: Vec<String>,
    /// Its custom fields' names (and which are hidden), without their values: those are only in the
    /// encrypted value. See [`crate::custom_fields`].
    #[serde(default)]
    pub custom_fields: Vec<crate::custom_fields::CustomFieldName>,
}

/// A secret together with its value (wiped when dropped).
pub struct Secret {
    pub info: SecretInfo,
    pub value: Zeroizing<Vec<u8>>,
}

/// The fields supplied when adding or updating a secret.
#[derive(Default)]
pub struct SecretDraft {
    pub name: String,
    pub value: Zeroizing<Vec<u8>>,
    pub category: Option<String>,
    pub username: Option<String>,
    pub notes: Option<String>,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub type_id: Option<String>,
    pub fields: BTreeMap<String, String>,
    /// Egress allowlist to store: `None` keeps the secret's current policy, `Some(rules)` replaces it
    /// (an empty vec clears it). See [`crate::egress`].
    pub egress: Option<Vec<String>>,
    /// Command allowlist to store: `None` keeps the secret's current policy, `Some(rules)` replaces it
    /// (an empty vec clears it). See [`crate::command`].
    pub commands: Option<Vec<String>>,
    /// The app-only choice to store: `None` keeps the current one; `Some("app")` or `Some("agents")`
    /// sets it; `Some("")` clears it (follow the type's default). Signed with the rules above.
    pub visibility: Option<String>,
    /// Tags to store: `None` keeps the secret's current ones; `Some(tags)` replaces them (an empty vec
    /// clears them).
    pub tags: Option<Vec<String>>,
}

impl SecretDraft {
    /// Re-saving an existing secret with its value, type and fields intact.
    pub fn from_secret(secret: &Secret) -> Self {
        let i = &secret.info;
        SecretDraft {
            name: i.name.clone(),
            value: secret.value.clone(),
            category: i.category.clone(),
            username: i.username.clone(),
            notes: i.notes.clone(),
            icon: i.icon.clone(),
            color: i.color.clone(),
            type_id: i.type_id.clone(),
            fields: i.fields.clone(),
            egress: Some(i.egress.clone()),
            commands: Some(i.commands.clone()),
            visibility: Some(i.visibility.clone().unwrap_or_default()),
            tags: Some(i.tags.clone()),
        }
    }
}

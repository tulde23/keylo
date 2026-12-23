//! The bad-actor suite: tests that attack Keylo's security paths the way an attacker would, and pin
//! the defense each one meets. Grouped by attack path; every test names the attack, and the comment
//! above it says the attack and the expected defense. See docs/security-tests.md.
//!
//! These use the in-memory test platform ([`crate::testing`]): its verifier says yes unless a test
//! tells it to say no, and counts its prompts.

use std::collections::BTreeMap;

use crate::secrets::SecretInfo;

mod audit;
mod commands;
mod egress;
mod gate;
mod keys_and_policy;
mod lock_and_panic;
mod redaction;

/// A secret's details (never a value), as the store would list them.
pub(crate) fn info(name: &str, category: Option<&str>) -> SecretInfo {
    SecretInfo {
        custom_fields: Vec::new(),
        tags: Vec::new(),
        visibility: None,
        name: name.into(),
        category: category.map(str::to_string),
        username: None,
        notes: None,
        updated_at: chrono::Utc::now(),
        created_at: None,
        secret_changed_at: None,
        last_used_at: None,
        size: 0,
        storage: crate::secrets::StorageKind::CredentialManager,
        icon: None,
        color: None,
        type_id: None,
        fields: BTreeMap::new(),
        egress: Vec::new(),
        commands: Vec::new(),
        policy_tampered: false,
        binary: None,
    }
}

pub(crate) fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

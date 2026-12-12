//! Tags on the phone: a secret's tags, and every tag with how many secrets have it (to filter the
//! list). The same keylo-core calls the desktop and the command line make (keylo_core::tags), so the
//! changes sync the same way, with the secret.
//!
//! A secret has up to 16 tags of up to 40 characters, 256 bytes in all (one Windows Credential
//! Manager attribute holds them on a desktop); a change past that is an error that says why. Tags
//! ignore case: "Work" and "work" are one tag.

use crate::{ensure_unlocked, Result, SecretSummary, Vault};

/// One tag and how many secrets have it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TagCount {
    /// As most of its secrets spell it.
    pub tag: String,
    pub count: u32,
}

#[uniffi::export]
impl Vault {
    /// Replaces a secret's tags (empty: none). Tidied (spaces trimmed, repeats dropped, case
    /// ignored); too long or too many is an error that says why. The value isn't read or changed.
    /// Returns it as the list shows it.
    pub fn set_tags(&self, name: String, tags: Vec<String>) -> Result<SecretSummary> {
        ensure_unlocked()?;
        let info = self.store.set_tags(&name, &tags)?;
        let types = self.catalog().all()?;
        Ok(self.summary(&info, &types))
    }

    /// Every tag, by name, with how many secrets have it.
    pub fn tags(&self) -> Result<Vec<TagCount>> {
        ensure_unlocked()?;
        Ok(keylo_core::tags::counts(&self.store.list()?).into_iter().map(|t| TagCount { tag: t.tag, count: t.count as u32 }).collect())
    }
}

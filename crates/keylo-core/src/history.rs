//! **Earlier values**: the passwords a typed secret had before, kept when Doctor combines duplicates
//! or an import updates a password. They live inside the secret's encrypted value (a typed secret's
//! value is a JSON map of its secret fields), under the reserved key [`KEY`], so they're encrypted,
//! synced and backed up with the secret and never stored anywhere else.
//!
//! [`crate::types::read_fields`] drops the key, so earlier values never show up as a field, and
//! [`crate::store::SecretStore::save`] carries them over when an edit saves a value without them.
//! At most [`MAX`] are kept; the oldest go first.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::store::SecretStore;
use crate::{Error, Result};

/// The reserved key in a typed secret's value that holds its earlier values (a JSON list, as text).
pub const KEY: &str = "_history";
/// How many earlier values a secret keeps.
pub const MAX: usize = 10;

/// One earlier value, as stored (inside the encrypted value only).
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    /// The field it was the value of ("password").
    pub field: String,
    pub value: String,
    /// When it stopped being the current value (or, for a combined copy, when that copy was saved).
    pub saved: DateTime<Utc>,
    /// Where it came from: the secret it was combined from, or "import".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
}

impl Drop for Entry {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.value.zeroize();
    }
}

/// One earlier value, without the value: for lists.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct EarlierValue {
    pub field: String,
    pub saved: DateTime<Utc>,
    pub from: Option<String>,
}

fn fields_of(value: &[u8]) -> Option<BTreeMap<String, String>> {
    serde_json::from_slice::<BTreeMap<String, String>>(value).ok()
}

/// The earlier values a value holds, newest first.
pub fn read(value: &[u8]) -> Vec<Entry> {
    let Some(map) = fields_of(value) else { return Vec::new() };
    map.get(KEY).and_then(|h| serde_json::from_str::<Vec<Entry>>(h).ok()).unwrap_or_default()
}

/// `value` with `entries` added (newest first, at most [`MAX`]). None when the value isn't a typed
/// secret's JSON map (a plain secret can't hold earlier values).
pub fn push(value: &[u8], entries: Vec<Entry>) -> Option<Zeroizing<Vec<u8>>> {
    let mut map = fields_of(value)?;
    let mut all = entries;
    all.extend(read(value));
    all.truncate(MAX);
    if all.is_empty() {
        map.remove(KEY);
    } else {
        map.insert(KEY.into(), serde_json::to_string(&all).ok()?);
    }
    Some(Zeroizing::new(serde_json::to_vec(&map).ok()?))
}

/// When an edit saves `new` without the earlier values `old` had: `new` with them carried over.
/// None when there's nothing to carry (or `new` isn't a typed value, or already has them).
pub fn carry(old: &[u8], new: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let new_map = fields_of(new)?;
    if new_map.contains_key(KEY) {
        return None;
    }
    let earlier = read(old);
    if earlier.is_empty() {
        return None;
    }
    push(new, earlier)
}

/// A secret's earlier values, newest first, without the values.
pub fn list(store: &SecretStore, name: &str) -> Result<Vec<EarlierValue>> {
    let secret = store.get(name)?;
    Ok(read(&secret.value).iter().map(|e| EarlierValue { field: e.field.clone(), saved: e.saved, from: e.from.clone() }).collect())
}

/// One earlier value of a secret (`index` as [`list`] numbers them).
pub fn value(store: &SecretStore, name: &str, index: usize) -> Result<Zeroizing<String>> {
    let secret = store.get(name)?;
    let all = read(&secret.value);
    let e = all.get(index).ok_or_else(|| Error::msg(format!("'{name}' has no earlier value {}.", index + 1)))?;
    Ok(Zeroizing::new(e.value.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(v: &str) -> Entry {
        Entry { field: "password".into(), value: v.into(), saved: Utc::now(), from: None }
    }

    #[test]
    fn push_keeps_newest_first_and_caps() {
        let mut v = Zeroizing::new(br#"{"password":"now"}"#.to_vec());
        for i in 0..(MAX + 3) {
            v = push(&v, vec![entry(&format!("old{i}"))]).unwrap();
        }
        let h = read(&v);
        assert_eq!(h.len(), MAX);
        assert_eq!(h[0].value, format!("old{}", MAX + 2));
        assert!(push(b"plain value", vec![entry("x")]).is_none(), "a plain secret holds no history");
    }

    #[test]
    fn carry_brings_history_to_an_edit() {
        let old = push(br#"{"password":"a"}"#, vec![entry("older")]).unwrap();
        let carried = carry(&old, br#"{"password":"b"}"#).unwrap();
        assert_eq!(read(&carried)[0].value, "older");
        assert!(carry(br#"{"password":"a"}"#, br#"{"password":"b"}"#).is_none());
    }
}

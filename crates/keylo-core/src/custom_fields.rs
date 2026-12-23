//! **Custom fields**: extra fields a secret carries beyond its type's own, each with a name, a
//! value and whether it's hidden (a security answer, a PIN) or plain (a member number). Any typed
//! secret can have them; a plain secret can't (its value is raw bytes): give it a type first.
//!
//! They live inside the secret's encrypted value (a typed secret's value is a JSON map of its secret
//! fields), under the reserved key [`KEY`], hidden or not, so they're encrypted, synced and backed up
//! with the secret and never stored anywhere else. Only their names are also kept with its details
//! (`KeyloCustomFields`), so search finds a secret by a custom field's name without decrypting it.
//!
//! [`crate::types::read_fields`] leaves the key out, like earlier values, so custom fields never pass
//! for type fields. [`crate::store::SecretStore::save`] keeps them through an edit that doesn't mention
//! them (a value saved without the key), checks them when it does, and drops the key when the list
//! is empty: an editor clears them by saving the key with an empty list ([`set`]).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

use crate::types::SecretTypeDefinition;
use crate::{bail, Error, Result};

fn json_err(e: serde_json::Error) -> Error {
    Error::msg(format!("Couldn't write the custom fields: {e}"))
}

/// The reserved key in a typed secret's value that holds its custom fields (a JSON list, as text).
pub const KEY: &str = "_custom";
/// How many custom fields a secret can have.
pub const MAX_FIELDS: usize = 64;
/// The longest custom field name, in characters.
pub const MAX_NAME_LENGTH: usize = 64;
/// Words a field reference already means something else for (`name:value`, `name:username`).
const RESERVED: &[&str] = &["value", "username", "key"];

/// One custom field. The value is wiped when it's dropped.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CustomField {
    pub name: String,
    pub value: String,
    /// Shown masked and copied behind the identity check, like a password.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hidden: bool,
}

impl CustomField {
    pub fn new(name: &str, value: &str, hidden: bool) -> Self {
        CustomField { name: name.trim().to_string(), value: value.to_string(), hidden }
    }
}

impl std::fmt::Debug for CustomField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustomField").field("name", &self.name).field("hidden", &self.hidden).finish_non_exhaustive()
    }
}

impl Drop for CustomField {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.value.zeroize();
    }
}

/// A custom field without its value: for lists and the details view.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CustomFieldName {
    pub name: String,
    #[serde(default)]
    pub hidden: bool,
}

/// A typed value's map, wiped when dropped.
struct Wiped(BTreeMap<String, String>);

impl std::ops::Deref for Wiped {
    type Target = BTreeMap<String, String>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for Wiped {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for Wiped {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for v in self.0.values_mut() {
            v.zeroize();
        }
    }
}

fn map_of(value: &[u8]) -> Option<Wiped> {
    serde_json::from_slice::<BTreeMap<String, String>>(value).ok().map(Wiped)
}

/// The custom fields a value holds, in their order (none for a plain value).
pub fn read(value: &[u8]) -> Vec<CustomField> {
    let Some(map) = map_of(value) else { return Vec::new() };
    map.get(KEY).and_then(|h| serde_json::from_str::<Vec<CustomField>>(h).ok()).unwrap_or_default()
}

/// Whether a value says what its custom fields are (an edit that set them, maybe to none).
pub fn mentioned(value: &[u8]) -> bool {
    map_of(value).is_some_and(|m| m.contains_key(KEY))
}

/// The one named `name` (case doesn't matter), if the value has it.
pub fn find(value: &[u8], name: &str) -> Option<CustomField> {
    let name = name.trim();
    read(value).into_iter().find(|f| f.name.eq_ignore_ascii_case(name))
}

/// `value` with its custom fields set to `fields` (an empty list clears them when it's saved). Fails
/// for a plain secret's value, which can't hold them.
pub fn set(value: &[u8], fields: &[CustomField]) -> Result<Zeroizing<Vec<u8>>> {
    let Some(mut map) = map_of(value) else {
        bail!("Only a secret with a type can have custom fields. Choose a type for it first.");
    };
    map.insert(KEY.into(), serde_json::to_string(fields).map_err(json_err)?);
    Ok(Zeroizing::new(serde_json::to_vec(&*map).map_err(json_err)?))
}

/// A name cleaned up the way [`check`] wants it: trimmed, one line, no ":" (it separates a secret's
/// name from its field), at most [`MAX_NAME_LENGTH`] characters. For importers, whose names come
/// from another app.
pub fn clean_name(name: &str) -> String {
    let one_line: String = name.chars().map(|c| if c.is_control() { ' ' } else if c == ':' { '-' } else { c }).collect();
    let tidy = one_line.split_whitespace().collect::<Vec<_>>().join(" ");
    let tidy = tidy.trim_start_matches('_').trim().to_string();
    tidy.chars().take(MAX_NAME_LENGTH).collect::<String>().trim().to_string()
}

/// Names an importer can use for `fields` on a secret of type `t`: each cleaned ([`clean_name`]),
/// "Field" for none, and made unique ("PIN 2") and apart from the type's own fields ("Password
/// (custom)"). Empty values are dropped.
pub fn tidy(t: Option<&SecretTypeDefinition>, fields: Vec<CustomField>) -> Vec<CustomField> {
    let mut out: Vec<CustomField> = Vec::new();
    for mut f in fields {
        if f.value.trim().is_empty() {
            continue;
        }
        let mut base = clean_name(&f.name);
        if base.is_empty() {
            base = "Field".into();
        }
        if clashes_with_type(t, &base) {
            base = format!("{} (custom)", base.chars().take(MAX_NAME_LENGTH - 9).collect::<String>().trim());
        }
        let mut name = base.clone();
        let mut n = 2;
        while out.iter().any(|o| o.name.eq_ignore_ascii_case(&name)) || clashes_with_type(t, &name) {
            let suffix = format!(" {n}");
            name = format!("{}{suffix}", base.chars().take(MAX_NAME_LENGTH - suffix.len()).collect::<String>().trim_end());
            n += 1;
        }
        f.name = name;
        out.push(f);
    }
    out.truncate(MAX_FIELDS);
    out
}

fn clashes_with_type(t: Option<&SecretTypeDefinition>, name: &str) -> bool {
    RESERVED.iter().any(|r| r.eq_ignore_ascii_case(name))
        || t.is_some_and(|t| t.fields.iter().any(|f| f.id.eq_ignore_ascii_case(name) || f.label.eq_ignore_ascii_case(name)))
}

/// Checks custom fields before they're saved on a secret of type `t`: each has a name, unique (case
/// doesn't matter), not one of the type's own fields (by id or label), on one line, without ":", at
/// most [`MAX_NAME_LENGTH`] characters; at most [`MAX_FIELDS`] in all.
pub fn check(t: Option<&SecretTypeDefinition>, fields: &[CustomField]) -> Result<()> {
    if fields.len() > MAX_FIELDS {
        bail!("A secret can have at most {MAX_FIELDS} custom fields.");
    }
    for (i, f) in fields.iter().enumerate() {
        let name = f.name.trim();
        if name.is_empty() {
            bail!("Every custom field needs a name.");
        }
        if name != f.name {
            bail!("The custom field name '{name}' starts or ends with a space.");
        }
        if name.chars().count() > MAX_NAME_LENGTH {
            bail!("The custom field name '{name}' is longer than {MAX_NAME_LENGTH} characters.");
        }
        if name.contains(':') || name.chars().any(char::is_control) || name.starts_with('_') {
            bail!("The custom field name '{name}' can't contain ':' or line breaks, or start with '_'.");
        }
        if clashes_with_type(t, name) {
            match t {
                Some(t) if !RESERVED.iter().any(|r| r.eq_ignore_ascii_case(name)) => bail!("'{}' already has a field called '{name}'. Choose another name.", t.name),
                _ => bail!("'{name}' can't be a custom field's name. Choose another."),
            }
        }
        if fields[..i].iter().any(|o| o.name.trim().eq_ignore_ascii_case(name)) {
            bail!("Two custom fields are called '{name}'.");
        }
    }
    Ok(())
}

/// The value to store (None: the one given, as it is) and the names to keep with its details.
pub(crate) type Saved = (Option<Zeroizing<Vec<u8>>>, Vec<CustomFieldName>);

/// What [`crate::store::SecretStore::save`] does with a typed value's custom fields: carried over
/// from `old` when `new` doesn't mention them; checked when it does; the key dropped when there are
/// none. Returns the value to store (None: `new` as it is) and the names to keep with its details.
pub(crate) fn on_save(t: Option<&SecretTypeDefinition>, old: Option<&[u8]>, new: &[u8]) -> Result<Saved> {
    let Some(mut map) = map_of(new) else { return Ok((None, Vec::new())) };
    let fields = match map.get(KEY) {
        Some(text) => {
            let Ok(fields) = serde_json::from_str::<Vec<CustomField>>(text) else { bail!("The custom fields aren't readable.") };
            check(t, &fields)?;
            fields
        }
        None => old.map(read).unwrap_or_default(),
    };
    let names = fields.iter().map(|f| CustomFieldName { name: f.name.clone(), hidden: f.hidden }).collect();
    let had_key = map.contains_key(KEY);
    if fields.is_empty() {
        if !had_key {
            return Ok((None, names));
        }
        map.remove(KEY);
    } else {
        map.insert(KEY.into(), serde_json::to_string(&fields).map_err(json_err)?);
    }
    Ok((Some(Zeroizing::new(serde_json::to_vec(&*map).map_err(json_err)?)), names))
}

/// The details attribute holding custom field names: one per line, "*" before a hidden one. Cut
/// to `max` bytes (it's only for search: the value has them all).
pub(crate) fn names_attribute(names: &[CustomFieldName], max: usize) -> Option<String> {
    let mut out = String::new();
    for n in names {
        let line = format!("{}{}", if n.hidden { "*" } else { "" }, n.name);
        let extra = if out.is_empty() { line.len() } else { line.len() + 1 };
        if out.len() + extra > max {
            break;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&line);
    }
    (!out.is_empty()).then_some(out)
}

/// Reads [`names_attribute`] back.
pub(crate) fn parse_names(attribute: Option<&str>) -> Vec<CustomFieldName> {
    attribute
        .unwrap_or("")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| match l.strip_prefix('*') {
            Some(rest) => CustomFieldName { name: rest.to_string(), hidden: true },
            None => CustomFieldName { name: l.to_string(), hidden: false },
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::built_in;

    fn login() -> SecretTypeDefinition {
        built_in().into_iter().find(|t| t.id == "login").unwrap()
    }

    #[test]
    fn set_read_and_find() {
        let v = set(br#"{"password":"sample-pw"}"#, &[CustomField::new("Member id", "sample-1", false), CustomField::new("PIN", "sample-2", true)]).unwrap();
        let all = read(&v);
        assert_eq!(all.len(), 2);
        assert_eq!(find(&v, "pin").unwrap().value, "sample-2");
        assert!(find(&v, "pin").unwrap().hidden);
        assert!(set(b"plain value", &[]).is_err(), "a plain secret can't hold them");
    }

    #[test]
    fn names_are_checked() {
        let t = login();
        let ok = |n: &str| check(Some(&t), &[CustomField::new(n, "x", false)]);
        assert!(ok("Member id").is_ok());
        assert!(ok("password").is_err(), "a type field's id");
        assert!(ok("One-time code").is_err(), "a type field's label");
        assert!(ok("value").is_err() && ok("username").is_err());
        assert!(ok("a:b").is_err() && ok("_x").is_err());
        let x = "x".repeat(MAX_NAME_LENGTH + 1);
        assert!(ok(&x).is_err());
        assert!(check(Some(&t), &[CustomField::new("PIN", "1", true), CustomField::new("pin", "2", true)]).is_err());
        let mut blank = CustomField::new("x", "y", false);
        blank.name = " x".into();
        assert!(check(Some(&t), &[blank]).is_err());
    }

    #[test]
    fn importers_names_are_tidied() {
        let t = login();
        let out = tidy(
            Some(&t),
            vec![
                CustomField::new("PIN", "1", true),
                CustomField::new("pin", "2", true),
                CustomField::new("Password", "3", true),
                CustomField::new("", "4", false),
                CustomField::new("Login: hint", "5", false),
                CustomField::new("Empty", " ", false),
            ],
        );
        let names: Vec<&str> = out.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["PIN", "pin 2", "Password (custom)", "Field", "Login- hint"]);
        assert!(check(Some(&t), &out).is_ok());
    }

    #[test]
    fn saving_carries_checks_and_clears() {
        let t = login();
        let old = set(br#"{"password":"a"}"#, &[CustomField::new("PIN", "sample", true)]).unwrap();
        // An edit that doesn't mention them keeps them.
        let (v, names) = on_save(Some(&t), Some(&old), br#"{"password":"b"}"#).unwrap();
        assert_eq!(find(&v.unwrap(), "PIN").unwrap().value, "sample");
        assert_eq!(names, [CustomFieldName { name: "PIN".into(), hidden: true }]);
        // One that sets none clears them, and leaves no key behind.
        let cleared = set(br#"{"password":"b"}"#, &[]).unwrap();
        let (v, names) = on_save(Some(&t), Some(&old), &cleared).unwrap();
        assert!(!mentioned(&v.unwrap()) && names.is_empty());
        // A bad one is refused.
        let bad = set(br#"{"password":"b"}"#, &[CustomField::new("password", "x", false)]).unwrap();
        assert!(on_save(Some(&t), Some(&old), &bad).is_err());
        // Nothing to do for a plain value, or a typed one that never had any.
        assert!(on_save(None, None, b"plain").unwrap().0.is_none());
        assert!(on_save(Some(&t), None, br#"{"password":"b"}"#).unwrap().0.is_none());
    }

    #[test]
    fn a_secret_keeps_them_through_edits_and_lists_only_their_names() {
        use crate::secrets::SecretDraft;
        use crate::store::SecretStore;
        let dir = crate::testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&crate::testing::prefix()));
        let t = login();
        let fields: BTreeMap<String, String> = [("password".to_string(), "sample-pw".to_string())].into();
        let mut d = crate::types::typed_draft(&t, "forum", &fields, None, None, None, None).unwrap();
        d.value = set(&d.value, &[CustomField::new("Member id", "sample-1", false), CustomField::new("PIN", "sample-2", true)]).unwrap();
        let info = store.save(&d, None).unwrap();
        assert_eq!(info.custom_fields.iter().map(|n| (n.name.as_str(), n.hidden)).collect::<Vec<_>>(), [("Member id", false), ("PIN", true)]);
        // Never a value in its details, never a type field.
        assert!(!info.fields.values().any(|v| v.contains("sample-")));
        let secret = store.get("forum").unwrap();
        assert!(!crate::types::read_fields(&t, &secret.info, &secret.value, false).contains_key(KEY));

        // An edit that knows nothing of them (as every older one) keeps them.
        let fields: BTreeMap<String, String> = [("password".to_string(), "sample-pw-2".to_string())].into();
        let edit = crate::types::typed_draft(&t, "forum", &fields, None, None, None, None).unwrap();
        store.save(&edit, Some("forum")).unwrap();
        assert_eq!(read(&store.get("forum").unwrap().value).len(), 2);
        // Re-saving a secret as it is keeps them too.
        store.save(&SecretDraft::from_secret(&store.get("forum").unwrap()), Some("forum")).unwrap();
        assert_eq!(find(&store.get("forum").unwrap().value, "member ID").unwrap().value, "sample-1");

        // An edit that sets none clears them, names and all.
        let mut clear = crate::types::typed_draft(&t, "forum", &fields, None, None, None, None).unwrap();
        clear.value = set(&clear.value, &[]).unwrap();
        let info = store.save(&clear, Some("forum")).unwrap();
        assert!(info.custom_fields.is_empty() && read(&store.get("forum").unwrap().value).is_empty());
        assert!(!mentioned(&store.get("forum").unwrap().value));

        // One named like a type field is refused.
        let mut bad = crate::types::typed_draft(&t, "forum", &fields, None, None, None, None).unwrap();
        bad.value = set(&bad.value, &[CustomField::new("Website", "x", false)]).unwrap();
        assert!(store.save(&bad, Some("forum")).is_err());

        // A value from before custom fields (no key) reads as none.
        assert!(read(br#"{"password":"x"}"#).is_empty());
    }

    #[test]
    fn the_names_attribute_round_trips_and_fits() {
        let names = vec![CustomFieldName { name: "Member id".into(), hidden: false }, CustomFieldName { name: "PIN".into(), hidden: true }];
        let a = names_attribute(&names, 1024).unwrap();
        assert_eq!(a, "Member id\n*PIN");
        assert_eq!(parse_names(Some(&a)), names);
        assert_eq!(names_attribute(&names, 10).as_deref(), Some("Member id"));
    }
}

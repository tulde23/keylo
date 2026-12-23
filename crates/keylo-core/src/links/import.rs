//! Importing items from a vault Keylo can link to (1Password, Bitwarden, AWS…): each item's values
//! are read once and saved as ordinary secrets, through the same path as an export file
//! ([`crate::pm_import`]): the same names, folders, duplicate checks and tags. It's a copy: later
//! changes in the vault don't follow, which is what linking is for.
//!
//! An item with a password becomes a login (with its username, website, notes and one-time code key);
//! one with a single other secret value, an API key; a secure note, a note. Anything else becomes a
//! secure note with each field written out (a note's text is a hidden, encrypted field). Fields a
//! login has no place for come in as its custom fields ([`crate::custom_fields`]), secret ones
//! hidden.

use std::collections::BTreeMap;

use zeroize::Zeroizing;

use super::{is_code_field, label_is_code, LinkTarget, LinkedField, LinkedItemSummary, Settings, VaultProvider};
use crate::pm_import::{push_with_custom_fields, Choices, CustomField, Entry, PasswordImport, SkippedRow, TypedFields};
use crate::store::SecretStore;
use crate::Result;

/// Imports `items` from `provider` into `store`. `category`: a folder for all of them (each item's
/// own vault folder goes inside it), or None for each item's vault folder at the top level.
/// `progress` is called before each item with how many are done; returning false stops there (what
/// was read so far is still imported).
pub fn import(
    provider: &dyn VaultProvider,
    settings: &Settings,
    items: &[(LinkTarget, LinkedItemSummary)],
    category: Option<&str>,
    store: &SecretStore,
    progress: &mut dyn FnMut(usize) -> bool,
) -> Result<PasswordImport> {
    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    for (i, (target, item)) in items.iter().enumerate() {
        if !progress(i) {
            break;
        }
        let read = provider.describe(target, settings).and_then(|fields| Ok((fields, provider.resolve(target, settings)?)));
        match read {
            Ok((fields, values)) => {
                let values: BTreeMap<String, Zeroizing<String>> = values.into_iter().map(|(k, v)| (k, Zeroizing::new(v))).collect();
                match entry(item, &fields, &values, i + 1) {
                    Some((e, custom)) => push_with_custom_fields(&mut entries, e, custom),
                    None => skipped.push(SkippedRow { row: i + 1, title: item.title.clone(), reason: "It has nothing to bring in.".into() }),
                }
            }
            Err(e) => skipped.push(SkippedRow { row: i + 1, title: item.title.clone(), reason: e.to_string() }),
        }
    }
    let _audit = crate::changes::Batch::begin(store.data_dir(), "import");
    crate::pm_import::run_entries((provider.display_name().to_string(), entries, skipped), category, &Choices::default(), store, true)
}

/// One item as an import row, with the fields it has no place for, or None when it has no values.
fn entry(item: &LinkedItemSummary, fields: &[LinkedField], values: &BTreeMap<String, Zeroizing<String>>, row: usize) -> Option<(Entry, Vec<CustomField>)> {
    // Its fields that have a value, in the vault's order.
    let present: Vec<(&LinkedField, &str)> = fields
        .iter()
        .filter_map(|f| values.get(&f.id).map(|v| (f, v.as_str())))
        .filter(|(_, v)| !v.trim().is_empty())
        .collect();
    if present.is_empty() {
        return None;
    }
    let mut e = Entry {
        title: item.title.clone(),
        folder: item.vault_name.clone().unwrap_or_default(),
        row,
        ..Default::default()
    };
    let mut used = vec![false; present.len()];
    let mut take = |want: &dyn Fn(&LinkedField) -> bool| -> Option<String> {
        let i = present.iter().zip(&used).position(|((f, _), u)| !u && want(f))?;
        used[i] = true;
        Some(present[i].1.to_string())
    };

    let id = |f: &LinkedField| f.id.to_ascii_lowercase();
    let password = take(&|f| id(f) == "password");
    let username = take(&|f| id(f) == "username").or_else(|| take(&|f| !f.secret && (id(f).contains("email") || id(f).contains("user"))));
    let url = take(&|f| id(f) == "website" || id(f).starts_with("website_")).or_else(|| take(&|f| !f.secret && (id(f).contains("url") || id(f) == "hostname")));
    let notes = take(&|f| matches!(id(f).as_str(), "notes" | "notesplain" | "note"));
    let code = take(&|f| is_code_field(&f.id) || label_is_code(&f.label));

    if let Some(code) = code {
        // A key (otpauth:// or base32) comes along; 1Password only ever gives the current code.
        if code.trim().chars().all(|c| c.is_ascii_digit()) {
            e.warnings.push("Its one-time code didn't come along: the vault gives only the current code, not the key. Set it up again in Keylo.".into());
        } else {
            e.totp = Zeroizing::new(code);
        }
    }
    e.url = url.unwrap_or_default();
    e.username = username.clone().unwrap_or_default();
    e.notes = Zeroizing::new(notes.unwrap_or_default());

    let rest: Vec<&(&LinkedField, &str)> = present.iter().zip(&used).filter(|(_, u)| !**u).map(|(p, _)| p).collect();
    if let Some(password) = password {
        e.password = Zeroizing::new(password);
    } else if rest.iter().filter(|(f, _)| f.secret).count() == 1 && rest.len() <= 1 {
        // One secret value (a cloud secret, an API credential): an API key, with its user name and
        // address when it has them.
        let (_, value) = rest[0];
        let mut typed = TypedFields::default();
        typed.0.insert("secret".into(), value.to_string());
        if let Some(u) = &username {
            typed.0.insert("key_id".into(), u.clone());
        }
        if !e.url.is_empty() {
            typed.0.insert("endpoint".into(), e.url.clone());
        }
        e.typed = Some(("api_key".into(), typed));
        return Some((e, Vec::new()));
    } else {
        // A note, or a kind Keylo has no type for: a secure note with each field written out.
        e.note_only = true;
        let mut lines: Vec<String> = Vec::new();
        for (label, value) in [("Username", &e.username), ("Website", &e.url)] {
            if !value.is_empty() {
                lines.push(format!("{label}: {value}"));
            }
        }
        lines.extend(rest.iter().map(|(f, v)| format!("{}: {v}", if f.label.is_empty() { "Field" } else { &f.label })));
        if !e.notes.trim().is_empty() {
            if !lines.is_empty() {
                lines.push(String::new());
            }
            lines.push(e.notes.trim().to_string());
        }
        e.notes = Zeroizing::new(lines.join("\n"));
        return Some((e, Vec::new()));
    }
    let custom = rest.iter().map(|(f, v)| CustomField::new(if f.label.is_empty() { &f.id } else { &f.label }, v, f.secret)).collect();
    Some((e, custom))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(title: &str) -> LinkedItemSummary {
        LinkedItemSummary { item_id: "1".into(), title: title.into(), vault_id: None, vault_name: Some("Engineering".into()), location: None, category: None }
    }
    fn values(pairs: &[(&str, &str)]) -> BTreeMap<String, Zeroizing<String>> {
        pairs.iter().map(|(k, v)| (k.to_string(), Zeroizing::new(v.to_string()))).collect()
    }

    #[test]
    fn a_login_keeps_its_parts_and_its_other_fields() {
        let fields = [
            LinkedField::new("username", "Username", false),
            LinkedField::new("password", "Password", true),
            LinkedField::new("website", "Website", false),
            LinkedField::new("one_time_password", "one-time password", true),
            LinkedField::new("pin", "PIN", true),
        ];
        let v = values(&[("username", "ana"), ("password", "pw-1"), ("website", "https://x.example"), ("one_time_password", "123456"), ("pin", "0000")]);
        let (e, custom) = entry(&item("X"), &fields, &v, 1).unwrap();
        assert_eq!((e.username.as_str(), e.password.as_str(), e.url.as_str(), e.folder.as_str()), ("ana", "pw-1", "https://x.example", "Engineering"));
        assert!(e.totp.is_empty(), "a current code isn't a key");
        assert!(e.warnings.iter().any(|w| w.contains("one-time code")));
        assert!(!e.notes.contains("0000"), "a hidden value never goes in the notes");
        // The PIN comes in as a hidden custom field of the login.
        assert_eq!(custom.len(), 1);
        assert!(custom[0].name == "PIN" && custom[0].hidden);
        let mut out = Vec::new();
        push_with_custom_fields(&mut out, e, custom);
        assert_eq!(out.len(), 1);
        assert!(!out[0].note_only && out[0].custom.len() == 1);
    }

    #[test]
    fn a_totp_key_comes_along() {
        let fields = [LinkedField::new("password", "Password", true), LinkedField::new("totp", "One-time code", true)];
        let (e, _) = entry(&item("X"), &fields, &values(&[("password", "p"), ("totp", "JBSWY3DPEHPK3PXP")]), 1).unwrap();
        assert_eq!(e.totp.as_str(), "JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn one_secret_value_is_an_api_key() {
        let (e, _) = entry(&item("stripe"), &[LinkedField::new("value", "Value", true)], &values(&[("value", "sk_test_1")]), 1).unwrap();
        let (type_id, typed) = e.typed.as_ref().unwrap();
        assert_eq!((type_id.as_str(), typed.0.get("secret").map(String::as_str)), ("api_key", Some("sk_test_1")));
    }

    #[test]
    fn anything_else_is_a_note_with_its_fields_written_out() {
        let fields = [LinkedField::new("host", "host", true), LinkedField::new("token", "token", true), LinkedField::new("notes", "Notes", true)];
        let (e, _) = entry(&item("db"), &fields, &values(&[("host", "db.local"), ("token", "t-1"), ("notes", "rotate monthly")]), 1).unwrap();
        assert!(e.note_only);
        assert_eq!(e.notes.as_str(), "host: db.local\ntoken: t-1\n\nrotate monthly");
    }

    /// A vault of two logins, for running the whole import.
    struct Fake;
    impl VaultProvider for Fake {
        fn id(&self) -> &'static str { "fakevault" }
        fn display_name(&self) -> &'static str { "FakeVault" }
        fn program(&self) -> &'static str { "fakevault" }
        fn not_installed(&self) -> String { String::new() }
        fn setting_descriptions(&self) -> Vec<(&'static str, &'static str)> { vec![] }
        fn search(&self, _: Option<&str>, _: &Settings) -> Result<Vec<LinkedItemSummary>> { Ok(vec![]) }
        fn describe(&self, _: &LinkTarget, _: &Settings) -> Result<Vec<LinkedField>> {
            Ok(vec![LinkedField::new("username", "Username", false), LinkedField::new("password", "Password", true), LinkedField::new("website", "Website", false)])
        }
        fn resolve(&self, t: &LinkTarget, _: &Settings) -> Result<BTreeMap<String, String>> {
            Ok([("username", "ana"), ("password", if t.item_id == "1" { "pw-one" } else { "pw-two" }), ("website", if t.item_id == "1" { "https://one.example" } else { "https://two.example" })]
                .into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect())
        }
        fn push_configured(&self, _: &Settings) -> bool { false }
        fn status(&self, _: &Settings) -> super::super::ProviderStatus { unreachable!() }
        fn preview(&self, _: &str, _: &Settings) -> super::super::PushPreview { unreachable!() }
        fn push(&self, _: &crate::secrets::Secret, _: &Settings) -> super::super::PushResult { unreachable!() }
    }

    #[test]
    fn imports_through_the_file_import_so_repeats_are_found_and_tagged() {
        let dir = crate::testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&crate::testing::prefix()));
        let items: Vec<(LinkTarget, LinkedItemSummary)> = ["1", "2"]
            .iter()
            .map(|id| {
                let mut i = item(if *id == "1" { "One" } else { "Two" });
                i.item_id = id.to_string();
                (LinkTarget { provider: "fakevault".into(), item_id: id.to_string(), vault_id: None, location: None }, i)
            })
            .collect();
        let mut calls = 0;
        let first = import(&Fake, &Settings::new(), &items, Some("Imported"), &store, &mut |_| { calls += 1; true }).unwrap();
        assert_eq!((first.imported, calls), (2, 2));
        assert!(first.items.iter().all(|i| i.tags.first().map(String::as_str) == Some("fakevault")), "tagged with where it came from");
        assert!(first.items.iter().all(|i| i.category.as_deref() == Some("Imported/Engineering")), "the vault's folder inside the chosen one");

        // Again: both are found as ones you have, and nothing is added.
        let again = import(&Fake, &Settings::new(), &items, Some("Imported"), &store, &mut |_| true).unwrap();
        assert_eq!(again.imported, 0);
        assert!(again.items.iter().all(|i| i.exists), "{:?}", again.items.iter().map(|i| &i.note).collect::<Vec<_>>());

        // Stopping before the second item imports only the first.
        let dir2 = crate::testing::setup();
        let store2 = SecretStore::new(Some(&dir2), Some(&crate::testing::prefix()));
        let stopped = import(&Fake, &Settings::new(), &items, None, &store2, &mut |done| done < 1).unwrap();
        assert_eq!(stopped.imported, 1);
    }

    #[test]
    fn an_empty_item_is_skipped() {
        assert!(entry(&item("x"), &[LinkedField::new("password", "Password", true)], &values(&[("password", " ")]), 1).is_none());
    }
}

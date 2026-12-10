//! **Changing a login's password**, from the password check's "Change password" dialog.
//!
//! Keylo can't change a password on a website; the person does that on the site. What Keylo does is
//! make sure neither password is lost along the way:
//!
//! 1. [`replace`] saves the new password into the login right away, before the person goes to the
//!    site, and keeps the old one in the login's earlier values ([`crate::history`], inside the
//!    encrypted value) marked [`FROM_CHANGE`]. If the app closes halfway, both are still there.
//! 2. If the site didn't take it, [`undo`] puts the old password back. The new one is kept as an
//!    earlier value too (marked [`FROM_UNDONE`]), in case the site did take it after all.
//!
//! Only typed secrets with a Password field can be changed this way: a plain secret holds no earlier
//! values. The first Password field is the one changed.

use chrono::Utc;

use crate::history::{self, Entry};
use crate::store::SecretStore;
use crate::types::{self, FieldKind, SecretTypeCatalog, SecretTypeDefinition};
use crate::{Error, Result};

/// The `from` of an earlier value kept by [`replace`].
pub const FROM_CHANGE: &str = "a password change";
/// The `from` of the new password [`undo`] set aside.
pub const FROM_UNDONE: &str = "a password change you undid";

/// The secret's type and the id of its first Password field.
fn password_field(
    store: &SecretStore,
    catalog: &SecretTypeCatalog,
    name: &str,
) -> Result<(crate::secrets::Secret, SecretTypeDefinition, String)> {
    let secret = store.get(name)?;
    if crate::links::is_linked(&secret.info) {
        return Err(Error::msg(format!(
            "'{name}' is kept in another vault. Change it there."
        )));
    }
    let t = catalog
        .find(secret.info.type_id.as_deref())?
        .ok_or_else(|| {
            Error::msg(format!(
                "'{name}' isn't a login, so it has no password to change."
            ))
        })?;
    let field = t
        .fields
        .iter()
        .find(|f| f.kind == FieldKind::Password)
        .map(|f| f.id.clone())
        .ok_or_else(|| Error::msg(format!("'{name}' has no password field.")))?;
    Ok((secret, t, field))
}

/// Saves `fields` as the secret's value, with `earlier` added in front of its earlier values.
fn save(
    store: &SecretStore,
    t: &SecretTypeDefinition,
    secret: &crate::secrets::Secret,
    fields: &std::collections::BTreeMap<String, String>,
    earlier: Vec<Entry>,
    drop_first: bool,
) -> Result<()> {
    let info = &secret.info;
    let leaf = info.name.rsplit('/').next().unwrap_or(&info.name);
    let mut draft = types::typed_draft(
        t,
        leaf,
        fields,
        info.category.clone(),
        info.notes.clone(),
        info.icon.clone(),
        info.color.clone(),
    )?;
    let mut all = earlier;
    all.extend(
        history::read(&secret.value)
            .into_iter()
            .skip(usize::from(drop_first)),
    );
    draft.value = history::push(&draft.value, all)
        .ok_or_else(|| Error::msg(format!("'{}' can't keep its old password.", info.name)))?;
    store.save(&draft, Some(&info.name))?;
    Ok(())
}

/// Saves `new_password` as the login's password and keeps the old one as an earlier value. Returns
/// the id of the field changed ("password").
pub fn replace(
    store: &SecretStore,
    catalog: &SecretTypeCatalog,
    name: &str,
    new_password: &str,
) -> Result<String> {
    if new_password.is_empty() {
        return Err(Error::msg("The new password is empty."));
    }
    let (secret, t, field) = password_field(store, catalog, name)?;
    let mut fields = types::read_fields(&t, &secret.info, &secret.value, false);
    let old = fields.get(&field).cloned().unwrap_or_default();
    if old == new_password {
        return Err(Error::msg("That's the password it has now."));
    }
    fields.insert(field.clone(), new_password.to_string());
    let earlier = if old.is_empty() {
        Vec::new()
    } else {
        vec![Entry {
            field: field.clone(),
            value: old,
            saved: Utc::now(),
            from: Some(FROM_CHANGE.into()),
        }]
    };
    save(store, &t, &secret, &fields, earlier, false)?;
    Ok(field)
}

/// Puts back the password [`replace`] set aside (the newest earlier value, when it came from a
/// password change). The new password is kept as an earlier value.
pub fn undo(store: &SecretStore, catalog: &SecretTypeCatalog, name: &str) -> Result<()> {
    let (secret, t, field) = password_field(store, catalog, name)?;
    let earlier = history::read(&secret.value);
    let Some(old) = earlier
        .first()
        .filter(|e| e.field == field && e.from.as_deref() == Some(FROM_CHANGE))
    else {
        return Err(Error::msg(format!(
            "'{name}' has no password change to undo."
        )));
    };
    let mut fields = types::read_fields(&t, &secret.info, &secret.value, false);
    let new = fields
        .insert(field.clone(), old.value.clone())
        .unwrap_or_default();
    let kept = if new.is_empty() {
        Vec::new()
    } else {
        vec![Entry {
            field,
            value: new,
            saved: Utc::now(),
            from: Some(FROM_UNDONE.into()),
        }]
    };
    save(store, &t, &secret, &fields, kept, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;
    use std::collections::BTreeMap;

    fn login(store: &SecretStore, catalog: &SecretTypeCatalog, name: &str, password: &str) {
        let t = catalog.find(Some("login")).unwrap().unwrap();
        let fields: BTreeMap<String, String> = [
            ("username".to_string(), "alex".to_string()),
            ("password".to_string(), password.to_string()),
            ("url".to_string(), "https://paypal.com".to_string()),
        ]
        .into();
        let leaf = name.rsplit('/').next().unwrap();
        let draft = types::typed_draft(
            &t,
            leaf,
            &fields,
            crate::category::parent(name).map(str::to_string),
            Some("note".into()),
            None,
            None,
        )
        .unwrap();
        store.save(&draft, None).unwrap();
    }

    fn password(store: &SecretStore, catalog: &SecretTypeCatalog, name: &str) -> String {
        let s = store.get(name).unwrap();
        let t = catalog.find(s.info.type_id.as_deref()).unwrap().unwrap();
        types::read_fields(&t, &s.info, &s.value, false)["password"].clone()
    }

    #[test]
    fn replace_keeps_the_old_password_and_undo_puts_it_back() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let catalog = SecretTypeCatalog::in_dir(&dir);
        login(&store, &catalog, "Banking/paypal", "old-pass-1");

        assert_eq!(
            replace(&store, &catalog, "Banking/paypal", "N3w!long-random-pass").unwrap(),
            "password"
        );
        assert_eq!(
            password(&store, &catalog, "Banking/paypal"),
            "N3w!long-random-pass"
        );
        let s = store.get("Banking/paypal").unwrap();
        assert_eq!(
            s.info.username.as_deref(),
            Some("alex"),
            "other fields are kept"
        );
        assert_eq!(s.info.notes.as_deref(), Some("note"));
        let h = history::list(&store, "Banking/paypal").unwrap();
        assert_eq!(h[0].from.as_deref(), Some(FROM_CHANGE));
        assert_eq!(
            &*history::value(&store, "Banking/paypal", 0).unwrap(),
            "old-pass-1"
        );

        undo(&store, &catalog, "Banking/paypal").unwrap();
        assert_eq!(password(&store, &catalog, "Banking/paypal"), "old-pass-1");
        let h = history::list(&store, "Banking/paypal").unwrap();
        assert_eq!(h.len(), 1, "the change's entry is used up");
        assert_eq!(h[0].from.as_deref(), Some(FROM_UNDONE));
        assert_eq!(
            &*history::value(&store, "Banking/paypal", 0).unwrap(),
            "N3w!long-random-pass",
            "the new one isn't lost"
        );

        assert!(
            undo(&store, &catalog, "Banking/paypal").is_err(),
            "nothing left to undo"
        );
        assert!(
            replace(&store, &catalog, "Banking/paypal", "old-pass-1").is_err(),
            "same password"
        );
    }

    #[test]
    fn earlier_values_are_carried() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let catalog = SecretTypeCatalog::in_dir(&dir);
        login(&store, &catalog, "mail", "first-pass-1");
        replace(&store, &catalog, "mail", "second-pass-2").unwrap();
        replace(&store, &catalog, "mail", "third-pass-3").unwrap();
        assert_eq!(history::list(&store, "mail").unwrap().len(), 2);
        assert_eq!(&*history::value(&store, "mail", 1).unwrap(), "first-pass-1");
    }

    #[test]
    fn a_plain_secret_cant_be_changed() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let catalog = SecretTypeCatalog::in_dir(&dir);
        let draft = crate::secrets::SecretDraft {
            name: "plain".into(),
            value: zeroize::Zeroizing::new(b"x".to_vec()),
            ..Default::default()
        };
        store.save(&draft, None).unwrap();
        assert!(replace(&store, &catalog, "plain", "new-pass-123").is_err());
    }
}

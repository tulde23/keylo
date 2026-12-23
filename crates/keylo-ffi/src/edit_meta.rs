//! Editing how secrets look and who can use them, on the phone: a secret's or folder's icon and
//! colour, the user's own secret types (and the built-in ones' icon and colour), and a secret's
//! "Keylo app only" choice. The same keylo-core calls the desktop makes (app/src-tauri/src/commands.rs:
//! save_secret's style, set_category_style, save_type, delete_type, set_visibility), so the changes
//! sync the same way: a secret's style and app-only choice with the secret, folder styles in
//! `categories.json`, types in `types.json`.
//!
//! The app-only choice is part of a secret's signed rules. The phone signs as it does when it applies
//! a held change (held.rs): Rust can't ask on a phone, so it trusts that the app confirmed it's you
//! first (`authenticate()` in mobile/src/keylo.ts).

use std::collections::BTreeMap;

use keylo_core::categories::CategoryCatalog;
use keylo_core::secrets::SecretDraft;
use keylo_core::types::{self, FieldKind as CoreKind, SecretTypeDefinition};
use keylo_core::{policy, visibility};

use crate::{ensure_unlocked, FieldKind, KeyloError, Result, SecretSummary, SecretType, Vault};

/// A secret's or folder's own icon and colour, and what shows without them.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ItemStyle {
    /// Its own icon: a Fluent name ("Key24", "Building24") or an uploaded picture ("img…"); none
    /// when it has none of its own.
    pub icon: Option<String>,
    /// Its own colour, "#RRGGBB"; none when it has none of its own.
    pub color: Option<String>,
    /// What shows when it has no icon of its own: a secret's folder's or type's, a folder's parent's.
    pub default_icon: Option<String>,
    /// Likewise for the colour (none: the theme's accent).
    pub default_color: Option<String>,
}

/// One field of a type being made or changed.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TypeFieldDraft {
    /// Empty for a new field (made from its label). Keep a saved field's id: secrets store its data
    /// under it, so relabeling keeps the data.
    pub id: String,
    pub label: String,
    pub kind: FieldKind,
    /// Suggestions for a text field; empty for none.
    pub options: Vec<String>,
}

/// A custom type to add or change. For a built-in type only `icon` and `color` count.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TypeDraft {
    pub name: String,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub fields: Vec<TypeFieldDraft>,
}

/// Who can use a secret: only the Keylo app, or agents and the command line too.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SecretVisibility {
    /// Only the Keylo app shows it now (for any reason).
    pub app_only: bool,
    /// Why, in words, when it's app only.
    pub reason: Option<String>,
    /// The secret's own choice: "app", "agents", or "" (it follows its type).
    pub choice: String,
    /// Its type is app only by default.
    pub type_app_only: bool,
    /// When it can't be changed here, why, in words: a folder decides, its type always is, or its
    /// rules wait for review. None when it can be changed.
    pub locked: Option<String>,
    /// Its own site rules (where agents may send it), set on a computer; shown, not changed, here.
    pub sites: Vec<String>,
    /// Its own command rules (which programs may get it), set on a computer; shown here.
    pub commands: Vec<String>,
}

fn core_kind(k: FieldKind) -> CoreKind {
    match k {
        FieldKind::Text => CoreKind::Text,
        FieldKind::Username => CoreKind::Username,
        FieldKind::Url => CoreKind::Url,
        FieldKind::Number => CoreKind::Number,
        FieldKind::Password => CoreKind::Password,
        FieldKind::SecretText => CoreKind::SecretText,
        FieldKind::Totp => CoreKind::Totp,
        FieldKind::Image => CoreKind::Image,
    }
}

fn blank(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

#[uniffi::export]
impl Vault {
    /// Sets a secret's own icon and colour (none: it shows its folder's, else its type's). Keeps
    /// everything else, rules included. Returns it as the list shows it.
    pub fn set_secret_style(&self, name: String, icon: Option<String>, color: Option<String>) -> Result<SecretSummary> {
        ensure_unlocked()?;
        let icon = keylo_core::store::normalize_icon(blank(icon).as_deref())?;
        let color = keylo_core::store::normalize_color(blank(color).as_deref())?;
        let secret = self.store.get(&name)?;
        let mut draft = SecretDraft::from_secret(&secret);
        draft.icon = icon;
        draft.color = color;
        // Leave the rules exactly as stored (held ones stay held).
        draft.egress = None;
        draft.commands = None;
        draft.visibility = None;
        let info = self.store.save(&draft, Some(&secret.info.name))?;
        let types = self.catalog().all()?;
        Ok(self.summary(&info, &types))
    }

    /// A secret's own icon and colour, and what it shows without them.
    pub fn secret_style(&self, name: String) -> Result<ItemStyle> {
        ensure_unlocked()?;
        let info = self.store.find(&name)?.ok_or_else(|| KeyloError::NotFound { message: format!("There's no secret '{name}'.") })?;
        let types = self.catalog().all()?;
        let bare = keylo_core::secrets::SecretInfo { icon: None, color: None, ..info.clone() };
        let fallback = self.summary(&bare, &types);
        Ok(ItemStyle { icon: info.icon, color: info.color, default_icon: fallback.icon, default_color: fallback.color })
    }

    /// A folder's own icon and colour, and what it shows without them (the nearest folder above it
    /// that has one).
    pub fn folder_style(&self, folder: String) -> Result<ItemStyle> {
        ensure_unlocked()?;
        let folder = folder.trim().trim_matches('/').to_string();
        let catalog = CategoryCatalog::in_dir(&self.dir);
        let own = catalog.style_of(&folder).cloned().unwrap_or_default();
        let all = catalog.all(&self.store.list()?);
        let mut default = (None, None);
        let mut above = keylo_core::category::parent(&folder).map(str::to_string);
        while let Some(p) = above {
            if let Some(c) = all.iter().find(|c| keylo_core::eq_ic(&c.name, &p)) {
                default = (c.icon.clone(), c.color.clone());
                break;
            }
            above = keylo_core::category::parent(&p).map(str::to_string);
        }
        Ok(ItemStyle { icon: own.icon, color: own.color, default_icon: default.0, default_color: default.1 })
    }

    /// Sets a folder's icon and colour (none: the default, or a folder above it's). Its secrets and
    /// subfolders without their own show it.
    pub fn set_folder_style(&self, folder: String, icon: Option<String>, color: Option<String>) -> Result<()> {
        ensure_unlocked()?;
        CategoryCatalog::in_dir(&self.dir).set_style(folder.trim().trim_matches('/'), blank(icon).as_deref(), blank(color).as_deref())?;
        Ok(())
    }

    /// Adds a custom type (`id` none) or changes one. For a built-in type only its icon and colour
    /// change. Returns every type, as [`Vault::types`] does.
    pub fn save_type(&self, id: Option<String>, draft: TypeDraft) -> Result<Vec<SecretType>> {
        ensure_unlocked()?;
        let catalog = self.catalog();
        let icon = keylo_core::store::normalize_icon(blank(draft.icon).as_deref())?;
        let color = keylo_core::store::normalize_color(blank(draft.color).as_deref())?;
        let id = blank(id);

        if let Some(built_in) = id.as_deref().and_then(|id| types::built_in().into_iter().find(|t| t.id == id)) {
            // Unless a custom type has taken its id (see SecretTypeCatalog::all).
            if !catalog.custom()?.iter().any(|c| keylo_core::eq_ic(&c.id, &built_in.id)) {
                let mut styles: BTreeMap<String, types::Style> = catalog
                    .built_in_styled()?
                    .into_iter()
                    .map(|t| (t.id.clone(), types::Style { icon: t.icon, color: t.color }))
                    .collect();
                styles.insert(built_in.id.clone(), types::Style { icon: icon.or(built_in.icon), color });
                catalog.save_built_in_styles(&styles)?;
                return self.types();
            }
        }

        let fields = draft
            .fields
            .into_iter()
            .map(|f| types::FieldDefinition {
                id: f.id.trim().to_string(),
                label: f.label,
                kind: core_kind(f.kind),
                options: Some(f.options.into_iter().map(|o| o.trim().to_string()).filter(|o| !o.is_empty()).collect()),
            })
            .collect();
        let edited = SecretTypeDefinition { id: id.clone().unwrap_or_default(), name: draft.name, icon, color, fields, is_built_in: false };
        let mut custom = catalog.custom()?;
        match id.as_deref().and_then(|id| custom.iter().position(|t| keylo_core::eq_ic(&t.id, id))) {
            Some(i) => custom[i] = edited,
            None if id.is_some() => return Err(KeyloError::NotFound { message: "That type no longer exists.".into() }),
            None => custom.push(edited),
        }
        catalog.save_custom(custom)?;
        self.types()
    }

    /// How many secrets use a type.
    pub fn type_use_count(&self, id: String) -> Result<u32> {
        ensure_unlocked()?;
        Ok(self.store.list()?.iter().filter(|s| s.type_id.as_deref().is_some_and(|t| keylo_core::eq_ic(t, &id))).count() as u32)
    }

    /// Deletes one of your own types. Refused for a built-in type, and while secrets use it.
    pub fn delete_type(&self, id: String) -> Result<Vec<SecretType>> {
        ensure_unlocked()?;
        let catalog = self.catalog();
        let mut custom = catalog.custom()?;
        let Some(i) = custom.iter().position(|t| keylo_core::eq_ic(&t.id, &id)) else {
            return Err(KeyloError::Failed { message: "Built-in types can't be deleted.".into() });
        };
        let used = self.type_use_count(id)?;
        if used > 0 {
            let name = &custom[i].name;
            let message = if used == 1 {
                format!("1 secret uses '{name}'. Change its type first.")
            } else {
                format!("{used} secrets use '{name}'. Change their type first.")
            };
            return Err(KeyloError::Failed { message });
        }
        custom.remove(i);
        catalog.save_custom(custom)?;
        self.types()
    }

    /// Who can use a secret, and whether that can be changed here.
    pub fn secret_visibility(&self, name: String) -> Result<SecretVisibility> {
        ensure_unlocked()?;
        let info = self.store.find(&name)?.ok_or_else(|| KeyloError::NotFound { message: format!("There's no secret '{name}'.") })?;
        let v = self.visibility();
        let reason = v.app_only(&info);
        let locked = match &reason {
            _ if info.policy_tampered => Some("Its rules wait for review. Review them first, under Sync → Rule changes.".to_string()),
            Some(visibility::Reason::Folder(f)) => Some(format!("The folder '{f}' is app only, so every secret in it is. Change it on the folder in Keylo on your computer.")),
            Some(visibility::Reason::Type(t)) if visibility::always_app_only(t) => Some("This kind of secret is always app only.".to_string()),
            _ => None,
        };
        Ok(SecretVisibility {
            app_only: reason.is_some(),
            reason: reason.as_ref().map(visibility::explain),
            choice: visibility::normalize(info.visibility.as_deref()).unwrap_or_default().to_string(),
            type_app_only: info.type_id.as_deref().is_some_and(|t| v.type_is_app_only(t)),
            locked,
            sites: if info.policy_tampered { Vec::new() } else { info.egress.clone() },
            commands: if info.policy_tampered { Vec::new() } else { info.commands.clone() },
        })
    }

    /// Makes a secret Keylo app only, or lets agents and the command line use it again (within its
    /// other rules). Part of its signed rules: the app confirms it's you first. Synced like the
    /// desktop's change; letting agents in is a looser rule, so your computers hold it for review.
    pub fn set_app_only(&self, name: String, app_only: bool) -> Result<SecretSummary> {
        ensure_unlocked()?;
        let state = self.secret_visibility(name.clone())?;
        if let Some(why) = state.locked {
            return Err(KeyloError::Failed { message: why });
        }
        let secret = self.store.get(&name)?;
        let mut draft = SecretDraft::from_secret(&secret);
        draft.egress = None;
        draft.commands = None;
        draft.visibility = Some(if app_only { visibility::APP } else { visibility::AGENTS }.to_string());
        let saved = self.store.save(&draft, Some(&secret.info.name));
        policy::end_session();
        let info = saved?;
        let types = self.catalog().all()?;
        Ok(self.summary(&info, &types))
    }
}

/// Icons, colours, types and app only, from the phone. Runs unlocked, inside the one end-to-end
/// test in tests.rs (the platform installs once).
#[cfg(test)]
pub(crate) fn exercise(vault: &Vault, dir: &std::path::Path) {
    use keylo_core::store::SecretStore;

    // A secret's own icon and colour; bad ones are refused; cleared, it shows its type's again.
    let styled = vault.set_secret_style("tools/two".into(), Some("Database24".into()), Some("#ef4444".into())).unwrap();
    assert_eq!((styled.icon.as_deref(), styled.color.as_deref()), (Some("Database24"), Some("#EF4444")));
    assert!(vault.set_secret_style("tools/two".into(), Some("not an icon!".into()), None).is_err());
    assert!(vault.set_secret_style("tools/two".into(), None, Some("red".into())).is_err());
    assert!(vault.set_secret_style("nothing/here".into(), None, None).is_err());
    let info = SecretStore::new(Some(dir), None).find("tools/two").unwrap().unwrap();
    assert_eq!(info.icon.as_deref(), Some("Database24"));
    let own = vault.secret_style("tools/two".into()).unwrap();
    assert_eq!((own.icon.as_deref(), own.default_icon.as_deref(), own.default_color), (Some("Database24"), Some("Person24"), None));
    assert_eq!(vault.field_value("tools/two".into(), "password".into()).unwrap(), "Tr0ub4dor&3-horse-staple", "the value is kept");
    let cleared = vault.set_secret_style("tools/two".into(), Some(" ".into()), None).unwrap();
    assert_eq!((cleared.icon.as_deref(), cleared.color), (Some("Person24"), None));

    // A folder's: its secrets without their own show it.
    assert!(vault.folder_style("tools".into()).unwrap().icon.is_none());
    vault.set_folder_style("tools".into(), Some("Wallet24".into()), Some("#10b981".into())).unwrap();
    let f = vault.folder_style("tools".into()).unwrap();
    assert_eq!((f.icon.as_deref(), f.color.as_deref()), (Some("Wallet24"), Some("#10B981")));
    let one = vault.secret("tools/one".into()).unwrap().summary;
    assert_eq!((one.icon.as_deref(), one.color.as_deref()), (Some("Wallet24"), Some("#10B981")));
    assert!(vault.set_folder_style("tools".into(), None, Some("#12".into())).is_err());
    assert_eq!(vault.secret_style("tools/one".into()).unwrap().default_icon.as_deref(), Some("Wallet24"));
    vault.add(crate::SecretInput { name: "deep".into(), folder: Some("tools/inner".into()), type_id: None, fields: [(crate::PLAIN_FIELD.to_string(), "x".to_string())].into(), notes: None, custom_fields: None }).unwrap();
    let inner = vault.folder_style("tools/inner".into()).unwrap();
    assert_eq!((inner.icon, inner.default_icon.as_deref(), inner.default_color.as_deref()), (None, Some("Wallet24"), Some("#10B981")));
    vault.delete("tools/inner/deep".into()).unwrap();

    // A type of your own: made, changed (a relabeled field keeps its id, so its data), deleted once
    // nothing uses it.
    let field = |id: &str, label: &str, kind: FieldKind| TypeFieldDraft { id: id.into(), label: label.into(), kind, options: vec![] };
    let draft = |fields: Vec<TypeFieldDraft>| TypeDraft { name: "Wi-Fi spot".into(), icon: Some("Wifi24".into()), color: None, fields };
    let all = vault.save_type(None, draft(vec![field("", "Network", FieldKind::Text), field("", "Password", FieldKind::Password)])).unwrap();
    let spot = all.iter().find(|t| t.name == "Wi-Fi spot").unwrap().clone();
    assert!(spot.custom && spot.icon.as_deref() == Some("Wifi24"));
    assert_eq!(spot.fields.iter().map(|f| f.id.as_str()).collect::<Vec<_>>(), ["network", "password"]);
    assert!(all.iter().any(|t| t.name == "Door code"), "the other custom types are kept");
    assert!(vault.save_type(None, draft(vec![field("", "Network", FieldKind::Text)])).is_err(), "a type needs a secret field");
    assert!(vault.save_type(None, draft(vec![field("", "Password", FieldKind::Password)])).is_err(), "two types can't share a name");
    vault.add(crate::SecretInput {
        name: "cafe".into(),
        folder: None,
        type_id: Some(spot.id.clone()),
        fields: [("network".to_string(), "CafeNet".to_string()), ("password".to_string(), "latte-art-42".to_string())].into(),
        notes: None,
        custom_fields: None,
    })
    .unwrap();
    let mut edit = draft(vec![field("network", "SSID", FieldKind::Text), field("password", "Password", FieldKind::Password), field("", "Band", FieldKind::Text)]);
    edit.fields[2].options = vec!["2.4 GHz".into(), " 5 GHz ".into(), "".into()];
    edit.color = Some("#0EA5E9".into());
    let all = vault.save_type(Some(spot.id.clone()), edit).unwrap();
    let spot = all.iter().find(|t| t.id == spot.id).unwrap();
    assert_eq!(spot.fields[0].label, "SSID");
    assert_eq!(spot.fields[2].options, ["2.4 GHz", "5 GHz"]);
    assert_eq!(spot.color.as_deref(), Some("#0EA5E9"));
    let cafe = vault.secret("cafe".into()).unwrap();
    assert_eq!(cafe.fields.iter().find(|f| f.def.id == "network").unwrap().value.as_deref(), Some("CafeNet"));
    assert!(vault.save_type(Some("gone".into()), draft(vec![field("", "Password", FieldKind::Password)])).is_err());
    assert_eq!(vault.type_use_count(spot.id.clone()).unwrap(), 1);
    let refused = vault.delete_type(spot.id.clone()).unwrap_err().to_string();
    assert!(refused.contains("1 secret uses 'Wi-Fi spot'"), "{refused}");
    assert!(vault.delete_type("login".into()).is_err(), "built-in types stay");
    vault.delete("cafe".into()).unwrap();
    let all = vault.delete_type(spot.id.clone()).unwrap();
    assert!(all.iter().all(|t| t.name != "Wi-Fi spot"));

    // A built-in type: only its icon and colour change.
    let all = vault
        .save_type(Some("login".into()), TypeDraft { name: "ignored".into(), icon: Some("Globe24".into()), color: Some("#F59E0B".into()), fields: vec![] })
        .unwrap();
    let login = all.iter().find(|t| t.id == "login").unwrap();
    assert_eq!((login.name.as_str(), login.icon.as_deref(), login.color.as_deref()), ("Login", Some("Globe24"), Some("#F59E0B")));
    assert!(!login.fields.is_empty());
    vault.save_type(Some("login".into()), TypeDraft { name: String::new(), icon: None, color: None, fields: vec![] }).unwrap();
    assert_eq!(vault.types().unwrap().iter().find(|t| t.id == "login").unwrap().icon.as_deref(), Some("Person24"), "back to its own");

    // App only: a card is by its type; it can choose otherwise, and back. A login chooses app only.
    let visa = vault.secret_visibility("tools/visa".into()).unwrap();
    assert!(visa.app_only && visa.type_app_only && visa.choice.is_empty() && visa.locked.is_none());
    assert!(vault.set_app_only("tools/visa".into(), false).unwrap().app_only.is_none());
    assert_eq!(vault.secret_visibility("tools/visa".into()).unwrap().choice, "agents");
    assert!(vault.set_app_only("tools/visa".into(), true).unwrap().app_only.is_some());
    let one = vault.set_app_only("tools/one".into(), true).unwrap();
    assert_eq!(one.app_only.as_deref(), Some("This secret is set to app only."));
    let info = SecretStore::new(Some(dir), None).find("tools/one").unwrap().unwrap();
    assert!(!info.policy_tampered, "signed, not held");
    assert_eq!(info.visibility.as_deref(), Some("app"));
    // A secret's style change keeps its choice.
    vault.set_secret_style("tools/one".into(), Some("Key24".into()), None).unwrap();
    assert_eq!(vault.secret_visibility("tools/one".into()).unwrap().choice, "app");
    vault.set_app_only("tools/one".into(), false).unwrap();

    // A folder that's app only decides for its secrets: the choice is locked here.
    CategoryCatalog::in_dir(dir).set_app_only("tools", true).unwrap();
    let one = vault.secret_visibility("tools/one".into()).unwrap();
    assert!(one.app_only && one.locked.as_deref().is_some_and(|l| l.contains("'tools'")), "{one:?}");
    assert!(vault.set_app_only("tools/one".into(), true).is_err());
    CategoryCatalog::in_dir(dir).set_app_only("tools", false).unwrap();
    assert!(vault.secret_visibility("tools/one".into()).unwrap().locked.is_none());
    vault.set_folder_style("tools".into(), None, None).unwrap();
    vault.set_secret_style("tools/one".into(), None, None).unwrap();
}

/// Kept in step with lib.rs's conversion the other way.
#[cfg(test)]
mod kinds {
    use super::*;

    #[test]
    fn field_kinds_round_trip() {
        for k in [FieldKind::Text, FieldKind::Username, FieldKind::Url, FieldKind::Number, FieldKind::Password, FieldKind::SecretText, FieldKind::Totp, FieldKind::Image] {
            assert_eq!(FieldKind::from(core_kind(k)), k);
        }
    }
}

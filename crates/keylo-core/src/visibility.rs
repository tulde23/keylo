//! **App-only secrets**: secrets that only the Keylo app (desktop and phone) ever shows. Agents, the
//! CLI, `keylo run` and headless vaults never see them: they aren't listed, can't be used, and can't
//! be changed from there.
//!
//! A secret is app-only when any of these says so, in this order:
//!
//! 1. **Its folder**, or any folder above it, is set to app-only. This is a floor, like a folder's
//!    "where agents can send it" rules: no secret inside can opt out.
//! 2. **The secret itself** chose: app-only, or reachable by agents.
//! 3. **Its type's default**: Identity, Credit card and Bank account are app-only unless you change
//!    that in Settings → Types ([`crate::config::KeyloConfig::app_only_types`]).
//!
//! Before all three, a **passkey** is always app-only ([`ALWAYS_APP_ONLY_TYPES`]): its private key
//! only ever signs inside Keylo, so neither a setting nor the secret can make it reachable.
//!
//! All three live in signed policy (`categories.json`, `config.json`, and each secret's signed rules),
//! so a program running as you can't quietly make a secret reachable. A secret whose rules fail their
//! signature is treated as app-only, and so is everything when the folder catalog can't be trusted.
//!
//! This is enforced by Keylo's own surfaces. It can't stop code that already runs as you from reading
//! the vault directly while it's unlocked; that's the ceiling described in the attack-vectors page.

use crate::categories::CategoryCatalog;
use crate::config::KeyloConfig;
use crate::secrets::SecretInfo;

/// A secret's own choice, as stored: only the Keylo app shows it.
pub const APP: &str = "app";
/// A secret's own choice, as stored: agents and the CLI can use it (within its other rules).
pub const AGENTS: &str = "agents";

/// Types that are app-only whatever the settings or the secret say: a passkey's key only ever signs
/// inside Keylo (crate::passkey).
pub const ALWAYS_APP_ONLY_TYPES: &[&str] = &[crate::passkey::TYPE_ID];

/// The built-in types that are app-only unless the type's default is changed.
pub const DEFAULT_APP_ONLY_TYPES: &[&str] = &["identity", "credit_card", "bank_account"];

/// A stored choice, cleaned: `Some(APP)`, `Some(AGENTS)`, or `None` (follow the type's default).
pub fn normalize(value: Option<&str>) -> Option<&'static str> {
    match value.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        Some(APP) => Some(APP),
        Some(AGENTS) => Some(AGENTS),
        _ => None,
    }
}

/// Why a secret is app-only, for messages and the app's explanation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    /// A folder (this one or one above) is app-only: the folder named.
    Folder(String),
    /// The secret itself is set to app-only.
    Secret,
    /// Its type defaults to app-only: the type id.
    Type(String),
    /// Its rules or the folder catalog were changed outside Keylo, so it fails closed.
    Untrusted,
}

/// Decides app-only for many secrets with one load of the folder catalog and settings.
pub struct Visibility {
    catalog: CategoryCatalog,
    app_only_types: Vec<String>,
}

impl Visibility {
    pub fn new(catalog: CategoryCatalog, config: &KeyloConfig) -> Self {
        Visibility { catalog, app_only_types: app_only_types(config) }
    }

    /// From the data folder's own catalog and the given settings.
    pub fn load(config: &KeyloConfig) -> Self {
        Self::new(CategoryCatalog::default(), config)
    }

    /// `Some(reason)` when only the Keylo app may show this secret.
    pub fn app_only(&self, info: &SecretInfo) -> Option<Reason> {
        if info.policy_tampered {
            return Some(Reason::Untrusted);
        }
        if let Some(t) = info.type_id.as_deref().filter(|t| always_app_only(t)) {
            return Some(Reason::Type(t.to_string()));
        }
        if let Some(cat) = &info.category {
            match self.catalog.app_only_folder(cat) {
                Some(Ok(folder)) => return Some(Reason::Folder(folder)),
                Some(Err(())) => return Some(Reason::Untrusted),
                None => {}
            }
        }
        match normalize(info.visibility.as_deref()) {
            Some(APP) => Some(Reason::Secret),
            Some(_) => None,
            None => info
                .type_id
                .as_deref()
                .filter(|t| self.app_only_types.iter().any(|a| a.eq_ignore_ascii_case(t)))
                .map(|t| Reason::Type(t.to_string())),
        }
    }

    pub fn is_app_only(&self, info: &SecretInfo) -> bool {
        self.app_only(info).is_some()
    }

    /// The secrets agents and the CLI may know about.
    pub fn reachable(&self, secrets: Vec<SecretInfo>) -> Vec<SecretInfo> {
        secrets.into_iter().filter(|s| !self.is_app_only(s)).collect()
    }

    /// Whether a type defaults to app-only.
    pub fn type_is_app_only(&self, type_id: &str) -> bool {
        always_app_only(type_id) || self.app_only_types.iter().any(|a| a.eq_ignore_ascii_case(type_id))
    }
}

/// Whether a type is app-only whatever the settings say.
pub fn always_app_only(type_id: &str) -> bool {
    ALWAYS_APP_ONLY_TYPES.iter().any(|a| a.eq_ignore_ascii_case(type_id))
}

/// The types that default to app-only under these settings.
pub fn app_only_types(config: &KeyloConfig) -> Vec<String> {
    match &config.app_only_types {
        Some(list) => list.clone(),
        None => DEFAULT_APP_ONLY_TYPES.iter().map(|s| s.to_string()).collect(),
    }
}

/// The refusal every non-app surface gives for an app-only secret.
pub fn refusal(name: &str) -> String {
    format!("'{name}' is set to Keylo app only. Open it in the Keylo app; agents and the command line can't use it.")
}

/// A short explanation of why, for the app.
pub fn explain(reason: &Reason) -> String {
    match reason {
        Reason::Folder(f) => format!("The folder '{f}' is app-only."),
        Reason::Secret => "This secret is set to app only.".to_string(),
        Reason::Type(_) => "Its type is app-only by default.".to_string(),
        Reason::Untrusted => "Its rules were changed outside Keylo, so it stays app-only until you review them.".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::StorageKind;
    use crate::testing;

    fn info(name: &str, category: Option<&str>, type_id: Option<&str>, visibility: Option<&str>) -> SecretInfo {
        SecretInfo {
            custom_fields: Vec::new(),
            tags: Vec::new(),
            name: name.into(),
            category: category.map(str::to_string),
            username: None,
            notes: None,
            updated_at: chrono::Utc::now(),
            created_at: None,
            secret_changed_at: None,
            last_used_at: None,
            size: 1,
            storage: StorageKind::CredentialManager,
            icon: None,
            color: None,
            type_id: type_id.map(str::to_string),
            fields: Default::default(),
            egress: Vec::new(),
            commands: Vec::new(),
            policy_tampered: false,
            binary: None,
            visibility: visibility.map(str::to_string),
        }
    }

    fn rules(dir: &std::path::Path, config: &KeyloConfig) -> Visibility {
        Visibility::new(CategoryCatalog::in_dir(dir), config)
    }

    #[test]
    fn identity_cards_and_bank_accounts_are_app_only_by_default() {
        let dir = testing::setup();
        let v = rules(&dir, &KeyloConfig::default());
        for t in DEFAULT_APP_ONLY_TYPES {
            assert_eq!(v.app_only(&info("x", None, Some(t), None)), Some(Reason::Type(t.to_string())));
        }
        assert_eq!(v.app_only(&info("x", None, Some("login"), None)), None);
        assert_eq!(v.app_only(&info("x", None, None, None)), None);
    }

    #[test]
    fn a_secret_can_change_its_type_default_either_way() {
        let dir = testing::setup();
        let v = rules(&dir, &KeyloConfig::default());
        assert_eq!(v.app_only(&info("x", None, Some("identity"), Some(AGENTS))), None);
        assert_eq!(v.app_only(&info("x", None, Some("login"), Some(APP))), Some(Reason::Secret));
    }

    #[test]
    fn the_type_defaults_follow_settings() {
        let dir = testing::setup();
        let config = KeyloConfig { app_only_types: Some(vec!["login".into()]), ..Default::default() };
        let v = rules(&dir, &config);
        assert!(v.is_app_only(&info("x", None, Some("login"), None)));
        assert!(!v.is_app_only(&info("x", None, Some("identity"), None)));
        let none = KeyloConfig { app_only_types: Some(Vec::new()), ..Default::default() };
        assert!(!rules(&dir, &none).is_app_only(&info("x", None, Some("credit_card"), None)));
    }

    #[test]
    fn a_passkey_is_always_app_only() {
        let dir = testing::setup();
        // Settings make no type app-only, and the secret itself asks to be reachable: still app-only.
        let none = KeyloConfig { app_only_types: Some(Vec::new()), ..Default::default() };
        let v = rules(&dir, &none);
        assert!(v.is_app_only(&info("bank/passkey", None, Some("passkey"), Some(AGENTS))));
        assert_eq!(v.app_only(&info("p", None, Some("Passkey"), None)), Some(Reason::Type("Passkey".into())));
        assert!(v.type_is_app_only("passkey"));
        assert!(!v.type_is_app_only("login"));
    }

    #[test]
    fn an_app_only_folder_is_a_floor_for_everything_below_it() {
        let dir = testing::setup();
        let mut catalog = CategoryCatalog::in_dir(&dir);
        catalog.set_app_only("Personal", true).unwrap();
        let v = rules(&dir, &KeyloConfig::default());
        // The secret's own "agents" choice can't opt out of its folder.
        assert_eq!(v.app_only(&info("Personal/Docs/passport", Some("Personal/Docs"), None, Some(AGENTS))), Some(Reason::Folder("Personal".into())));
        assert!(!v.is_app_only(&info("Work/api", Some("Work"), None, None)));
        let all = v.reachable(vec![info("Personal/a", Some("Personal"), None, None), info("Work/b", Some("Work"), None, None)]);
        assert_eq!(all.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), vec!["Work/b"]);
    }

    #[test]
    fn a_tampered_secret_is_app_only() {
        let dir = testing::setup();
        let v = rules(&dir, &KeyloConfig::default());
        let mut s = info("x", None, None, Some(AGENTS));
        s.policy_tampered = true;
        assert_eq!(v.app_only(&s), Some(Reason::Untrusted));
    }

    #[test]
    fn stored_choices_are_cleaned() {
        assert_eq!(normalize(Some(" App ")), Some(APP));
        assert_eq!(normalize(Some("agents")), Some(AGENTS));
        assert_eq!(normalize(Some("")), None);
        assert_eq!(normalize(Some("everyone")), None);
        assert_eq!(normalize(None), None);
    }
}

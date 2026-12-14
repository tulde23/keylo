//! **Where 2FA codes live.** Keylo can keep a login's one-time code (TOTP) setup key beside its
//! password, like most password managers. That's convenient, but anyone who gets into the vault then
//! has both factors. For the accounts that matter most, a separate authenticator app (or a passkey)
//! keeps the second factor somewhere else. Keylo doesn't forbid keeping codes; it helps you choose:
//!
//! - **Doctor** lists important logins ([`high_value`]) that keep their code next to their password
//!   ([`beside_passwords`]), with two ways out: a passkey, or moving the code to an authenticator app
//!   and removing it here ([`remove_code`]). A login with a passkey for its site isn't listed, nor is
//!   one marked "Not important".
//! - **Keep 2FA codes separate** ([`keep_separate`]): a security profile setting (Paranoid turns it
//!   on). When on, saving a one-time code into a login that has a password is refused everywhere codes
//!   are added ([`check_draft`]), and imports leave the code out and say so ([`skip_code_on_import`]).
//!   Codes already saved stay; Doctor lists them.
//!
//! The setting lives in `config.json` (signed, like every security setting there). The phone keeps
//! its own settings in `mobile-settings.json`; either one turning it on turns it on.
//!
//! Agents and one-time codes are in [`crate::access`] (a key allows a code only by name) and the MCP
//! server: an agent gets the current code, never the setup key, and each use asks you.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;
use serde_json::Value;

use crate::account_kind::{self, AccountKind, AccountSettings, KindSource};
use crate::config::KeyloConfig;
use crate::secrets::{SecretDraft, SecretInfo};
use crate::store::SecretStore;
use crate::types::{self, FieldKind, SecretTypeCatalog, SecretTypeDefinition};
use crate::{eq_ic, Error, Result};

// ---------------------------------------------------------------------------- the setting

/// The `config.json` setting (and the phone's `mobile-settings.json` one).
pub const SETTING: &str = "keepCodesSeparate";
const MOBILE_SETTINGS: &str = "mobile-settings.json";

pub fn keep_separate(config: &KeyloConfig) -> bool {
    config.other.get(SETTING).and_then(Value::as_bool).unwrap_or(false)
}

pub fn set_keep_separate(config: &mut KeyloConfig, on: bool) {
    if on {
        config.other.insert(SETTING.into(), Value::Bool(true));
    } else {
        config.other.remove(SETTING);
    }
}

/// Whether the setting is on for the vault in `dir`: in its signed settings, or the phone's own.
pub fn keep_separate_in(dir: &Path) -> bool {
    if KeyloConfig::load_from(dir).is_ok_and(|c| keep_separate(&c)) {
        return true;
    }
    std::fs::read(dir.join(MOBILE_SETTINGS))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| v.get(SETTING).and_then(Value::as_bool))
        .unwrap_or(false)
}

/// Where the setting is, as said from outside the app (the command line, an agent).
const WHERE_OUTSIDE: &str = "open Keylo → Settings → Security profile";

/// The message when a save is refused.
pub fn refusal(name: &str) -> String {
    format!(
        "Keylo is set to keep 2FA codes separate, so it won't save a one-time code in '{name}', which has a password. \
Keep this code in your authenticator app instead. To change that, {WHERE_OUTSIDE}."
    )
}

/// The refusal as said inside a Keylo app, where the person is already in Keylo: "go to `place`"
/// ("Settings → Security profile" on the desktop) instead of "open Keylo → …". Any other error is
/// returned as it is.
pub fn in_app(e: Error, place: &str) -> Error {
    match e {
        Error::Keylo(m) if m.contains(WHERE_OUTSIDE) => Error::Keylo(m.replace(WHERE_OUTSIDE, &format!("go to {place}"))),
        other => other,
    }
}

/// The note an import adds to a login whose code it left out.
pub const IMPORT_NOTE: &str = "Its 2FA code was left out, because Keylo is set to keep 2FA codes separate. Keep it in your authenticator app.";

/// The type's one-time code field, if it has one.
pub fn code_field(t: &SecretTypeDefinition) -> Option<&types::FieldDefinition> {
    t.fields.iter().find(|f| f.kind == FieldKind::Totp)
}

fn password_fields(t: &SecretTypeDefinition) -> impl Iterator<Item = &types::FieldDefinition> {
    t.fields.iter().filter(|f| f.kind == FieldKind::Password)
}

/// Whether a login's saved fields have a one-time code (the marker lists show; no decrypting).
pub fn has_code(t: &SecretTypeDefinition, info: &SecretInfo) -> bool {
    t.fields.iter().filter(|f| f.kind == FieldKind::Totp).any(|f| info.fields.get(&f.id).map(String::as_str) == Some(types::TOTP_MARKER))
}

/// For an import: whether a login with a password should leave its code out.
pub fn skip_code_on_import(store: &SecretStore) -> bool {
    keep_separate_in(store.data_dir())
}

/// Refuses a save that would put a new or changed one-time code into a login with a password, when
/// the setting is on. A code the secret already had, unchanged, stays (codes are never deleted for
/// you). Call it before [`SecretStore::save`] wherever a person adds or edits a secret.
pub fn check_draft(store: &SecretStore, draft: &SecretDraft, original: Option<&str>) -> Result<()> {
    if !keep_separate_in(store.data_dir()) {
        return Ok(());
    }
    let catalog = SecretTypeCatalog::in_dir(store.data_dir());
    let Some(t) = catalog.find(draft.type_id.as_deref())? else { return Ok(()) };
    let Some(field) = code_field(&t) else { return Ok(()) };
    let values: BTreeMap<String, String> = serde_json::from_slice(&draft.value).unwrap_or_default();
    let Some(code) = values.get(&field.id).filter(|v| !v.trim().is_empty()) else { return Ok(()) };
    if !password_fields(&t).any(|p| values.get(&p.id).is_some_and(|v| !v.is_empty())) {
        return Ok(());
    }
    if let Some(prev) = original.and_then(|n| store.get(n).ok()) {
        if let Some(pt) = catalog.find(prev.info.type_id.as_deref())? {
            let old = types::read_fields(&pt, &prev.info, &prev.value, false);
            if code_field(&pt).and_then(|f| old.get(&f.id)).is_some_and(|o| o.trim() == code.trim()) {
                return Ok(());
            }
        }
    }
    let name = crate::store::compose_path(draft.category.as_deref(), &draft.name).unwrap_or_else(|_| draft.name.clone());
    Err(Error::msg(refusal(&name)))
}

/// Before adding a code to an existing login (`keylo otp --set`, an MFA provider that creates a
/// device first): refuses when the setting is on and the login has a password, so nothing is set up
/// that can't be saved.
pub fn check_add_code(store: &SecretStore, name: &str) -> Result<()> {
    if !keep_separate_in(store.data_dir()) {
        return Ok(());
    }
    let secret = store.get(name)?;
    let Some(t) = SecretTypeCatalog::in_dir(store.data_dir()).find(secret.info.type_id.as_deref())? else { return Ok(()) };
    let values = types::read_fields(&t, &secret.info, &secret.value, false);
    if password_fields(&t).any(|p| values.get(&p.id).is_some_and(|v| !v.is_empty())) {
        return Err(Error::msg(refusal(&secret.info.name)));
    }
    Ok(())
}

/// [`check_draft`], then the save.
pub fn save_checked(store: &SecretStore, draft: &SecretDraft, original: Option<&str>) -> Result<SecretInfo> {
    check_draft(store, draft, original)?;
    store.save(draft, original)
}

// ---------------------------------------------------------------------------- important accounts

/// Why a login counts as important enough to keep its second factor elsewhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum HighValue {
    /// Email: it resets every other password.
    Email,
    /// Banks, cards, investing.
    Finance,
    /// Another password manager.
    PasswordManager,
    /// AWS, Azure or Google Cloud.
    Cloud,
    /// A domain registrar or DNS host: whoever has it can take over your email and sites.
    Domains,
    /// GitHub, GitLab, Bitbucket.
    CodeHosting,
    /// Cloud storage Keylo can sync through.
    Sync,
}

impl HighValue {
    pub fn label(self) -> &'static str {
        match self {
            HighValue::Email => "Email",
            HighValue::Finance => "Money",
            HighValue::PasswordManager => "Password manager",
            HighValue::Cloud => "Cloud admin",
            HighValue::Domains => "Domains and DNS",
            HighValue::CodeHosting => "Code hosting",
            HighValue::Sync => "Cloud storage",
        }
    }
}

/// Hosts that are important however the account catalog files them, matched as the host itself or
/// any host under it ("console.aws.amazon.com" is under "aws.amazon.com"; "amazon.com" is not).
/// Kept small on purpose: email providers and banks come from the account kinds instead.
pub const HIGH_VALUE_HOSTS: &[(&str, HighValue)] = &[
    // Cloud admin consoles.
    ("aws.amazon.com", HighValue::Cloud),
    ("awsapps.com", HighValue::Cloud),
    ("portal.azure.com", HighValue::Cloud),
    ("entra.microsoft.com", HighValue::Cloud),
    ("admin.microsoft.com", HighValue::Cloud),
    ("cloud.google.com", HighValue::Cloud),
    ("admin.google.com", HighValue::Cloud),
    // Code hosting.
    ("github.com", HighValue::CodeHosting),
    ("gitlab.com", HighValue::CodeHosting),
    ("bitbucket.org", HighValue::CodeHosting),
    ("dev.azure.com", HighValue::CodeHosting),
    // Domain registrars and DNS.
    ("godaddy.com", HighValue::Domains),
    ("namecheap.com", HighValue::Domains),
    ("cloudflare.com", HighValue::Domains),
    ("porkbun.com", HighValue::Domains),
    ("gandi.net", HighValue::Domains),
    ("name.com", HighValue::Domains),
    ("hover.com", HighValue::Domains),
    ("dynadot.com", HighValue::Domains),
    ("networksolutions.com", HighValue::Domains),
    ("dnsimple.com", HighValue::Domains),
    ("domains.squarespace.com", HighValue::Domains),
    // Cloud storage Keylo syncs through (Google, Microsoft and Apple are email accounts already).
    ("dropbox.com", HighValue::Sync),
];

/// The curated list's answer for a web address.
pub fn high_value_host(url: &str) -> Option<HighValue> {
    let host = crate::doctor::host_of(url)?;
    HIGH_VALUE_HOSTS.iter().find(|(h, _)| host == *h || host.ends_with(&format!(".{h}"))).map(|(_, why)| *why)
}

fn from_kind(kind: AccountKind) -> Option<HighValue> {
    Some(match kind {
        AccountKind::Email => HighValue::Email,
        AccountKind::Bank | AccountKind::CreditCard | AccountKind::Investing => HighValue::Finance,
        AccountKind::PasswordManager => HighValue::PasswordManager,
        _ => return None,
    })
}

/// Whether a secret is an important account, and why: the person's own choice of kind, else the
/// curated host list, else its type or website's account kind (email, banking, investing, cards,
/// password managers). A guess from the name alone counts only when it has no website. One the
/// person marked "Not important" never is.
pub fn high_value(info: &SecretInfo, settings: &AccountSettings) -> Option<HighValue> {
    if settings.is_not_important(&info.name) {
        return None;
    }
    if let Some(kind) = settings.get(&info.name).and_then(|s| s.kind) {
        return from_kind(kind);
    }
    let website = account_kind::website(info);
    if let Some(why) = website.as_deref().and_then(high_value_host) {
        return Some(why);
    }
    let detected = account_kind::detect(info);
    if detected.source == KindSource::Name && website.is_some() {
        return None;
    }
    from_kind(detected.kind)
}

// ---------------------------------------------------------------------------- the Doctor finding

/// An important login that keeps its one-time code next to its password.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CodeBeside {
    pub name: String,
    pub leaf: String,
    pub folder: Option<String>,
    /// Its website's host, when it has one.
    pub site: Option<String>,
    pub why: HighValue,
    /// "Email", "Money"…
    pub why_label: String,
}

/// The sites passkeys in the vault are for (base domains).
fn passkey_sites(all: &[SecretInfo]) -> Vec<String> {
    all.iter()
        .filter(|s| s.type_id.as_deref().is_some_and(|t| eq_ic(t, crate::passkey::TYPE_ID)))
        .filter_map(|s| s.fields.get("rp_id"))
        .map(|rp| crate::sites::site_of(rp))
        .collect()
}

/// Every important login with a password and a one-time code side by side ([`high_value`]), by
/// name. Leaves out links (their codes live in another vault), logins with a passkey for their site,
/// and ones marked "Not important". Reads the value of each candidate to check it has a password.
pub fn beside_passwords(store: &SecretStore, types: &SecretTypeCatalog, dir: &Path) -> Result<Vec<CodeBeside>> {
    let all = store.list()?;
    let all_types = types.all()?;
    let settings = AccountSettings::load(dir);
    let passkeys = passkey_sites(&all);
    let mut out = Vec::new();
    for info in &all {
        if crate::links::is_linked(info) {
            continue;
        }
        let Some(t) = info.type_id.as_deref().and_then(|id| all_types.iter().find(|t| eq_ic(&t.id, id))) else { continue };
        if !has_code(t, info) || password_fields(t).next().is_none() {
            continue;
        }
        let Some(why) = high_value(info, &settings) else { continue };
        let website = account_kind::website(info);
        if let Some(site) = website.as_deref().and_then(crate::doctor::host_of).map(|h| crate::sites::site_of(&h)) {
            if passkeys.contains(&site) {
                continue;
            }
        }
        let secret = store.get(&info.name)?;
        let values = types::read_fields(t, info, &secret.value, false);
        if !password_fields(t).any(|p| values.get(&p.id).is_some_and(|v| !v.is_empty())) {
            continue;
        }
        out.push(CodeBeside {
            name: info.name.clone(),
            leaf: crate::category::leaf(&info.name).to_string(),
            folder: info.category.clone(),
            site: website.as_deref().and_then(crate::doctor::host_of),
            why,
            why_label: why.label().to_string(),
        });
    }
    out.sort_by(|a, b| a.why.cmp(&b.why).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    Ok(out)
}

/// Removes a login's one-time code (and any earlier codes kept in its history), keeping everything
/// else. For after the person has moved the code to an authenticator app.
pub fn remove_code(store: &SecretStore, types: &SecretTypeCatalog, name: &str) -> Result<SecretInfo> {
    let secret = store.get(name)?;
    let info = &secret.info;
    if crate::links::is_linked(info) {
        crate::bail!("'{name}' is a link: remove its code in the vault it links to.");
    }
    let t = types.find(info.type_id.as_deref())?.ok_or_else(|| Error::msg(format!("'{name}' has no one-time code.")))?;
    let codes: Vec<String> = t.fields.iter().filter(|f| f.kind == FieldKind::Totp).map(|f| f.id.clone()).collect();
    let mut fields = types::read_fields(&t, info, &secret.value, false);
    if !codes.iter().any(|c| fields.remove(c).is_some()) {
        crate::bail!("'{name}' has no one-time code.");
    }
    let mut draft = types::typed_draft(&t, crate::category::leaf(&info.name), &fields, info.category.clone(), info.notes.clone(), info.icon.clone(), info.color.clone())?;
    // Earlier values carry over on save; earlier codes mustn't.
    let earlier = crate::history::read(&secret.value);
    if !earlier.is_empty() {
        let kept: Vec<crate::history::Entry> = earlier.into_iter().filter(|e| !codes.contains(&e.field)).collect();
        let mut map: BTreeMap<String, String> = serde_json::from_slice(&draft.value).unwrap_or_default();
        map.insert(crate::history::KEY.into(), serde_json::to_string(&kept).unwrap_or_else(|_| "[]".into()));
        draft.value = zeroize::Zeroizing::new(serde_json::to_vec(&map).map_err(|e| Error::msg(e.to_string()))?);
    }
    let saved = store.save(&draft, Some(&info.name))?;
    // The code lives in an authenticator app now: the password check stops asking for one here.
    let _ = AccountSettings::load(store.data_dir()).set_code_elsewhere(&saved.name, true);
    Ok(saved)
}

// ---------------------------------------------------------------------------- agents

/// Whether `field` of a secret (None or "value": its main value) is a one-time code: a one-time code
/// field of its type, or a linked item's code field ([`crate::links::is_code_field`]).
pub fn is_code_field(t: Option<&SecretTypeDefinition>, info: &SecretInfo, field: Option<&str>) -> bool {
    let lower = field.map(str::to_lowercase);
    if matches!(lower.as_deref(), Some("username" | "key")) {
        return false;
    }
    if let Some(link) = crate::links::read(info) {
        let id = match lower.as_deref() {
            None | Some("value") => link.main_field(),
            Some(f) => Some(f.to_string()),
        };
        return id.is_some_and(|id| crate::links::is_code_field(&id));
    }
    let Some(t) = t else { return false };
    let id = match lower.as_deref() {
        None | Some("value") => t.primary().map(|p| p.id.clone()),
        Some(f) => Some(f.to_string()),
    };
    id.and_then(|id| t.field(&id).map(|f| f.kind == FieldKind::Totp)).unwrap_or(false)
}

/// What an access key's request for one-time codes gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodeAnswer {
    /// Ask the person, this time only: no "Always allow", nothing remembered for the session.
    Ask,
    /// An app Keylo starts (`keylo launch`): it uses the codes of the logins you gave it, as before.
    AsBefore,
    /// Refused: why (for the activity log) and the message for the agent.
    Refuse { why: &'static str, message: String },
}

/// The rule for agents and one-time codes. `codes`: each secret whose code is asked for, with the
/// field ("totp"). An agent never gets a code's setup key (reads give the current code), and gets the
/// code only when its key allows that code by name ([`crate::access::AccessKey::covers_code`]): the
/// key's scope (every secret, a folder, the login itself) doesn't count. Even then each use asks the
/// person. A sealed agent (`keylo shell`) can't ask, so it never gets one.
pub fn agent_code_answer(key: &crate::access::AccessKey, sealed: bool, codes: &[(&SecretInfo, &str)]) -> CodeAnswer {
    if codes.is_empty() || key.app.is_some() {
        return CodeAnswer::AsBefore;
    }
    if sealed || key.sandboxed {
        return CodeAnswer::Refuse {
            why: "one-time code in a sealed agent",
            message: "A 2FA one-time code always asks the user first, and a sealed agent (keylo shell) can't ask. Ask the user to get the code outside the sandbox.".into(),
        };
    }
    let missing: Vec<&(&SecretInfo, &str)> = codes.iter().filter(|(i, _)| !key.covers_code(i)).collect();
    if let Some((first, field)) = missing.first() {
        let list = missing.iter().map(|(i, f)| format!("'{}:{f}'", i.name)).collect::<Vec<_>>().join(", ");
        return CodeAnswer::Refuse {
            why: "one-time code not allowed for this key",
            message: format!(
                "{list} {} a 2FA one-time code. The access key '{}' gets one only when the user allows that code for it by name: an agent calls request_access with names [\"{}:{field}\"] and a reason. Each use still asks the user.",
                if missing.len() == 1 { "is" } else { "are" },
                key.name,
                first.name
            ),
        };
    }
    CodeAnswer::Ask
}

#[cfg(test)]
mod tests;

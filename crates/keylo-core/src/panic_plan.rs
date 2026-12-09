//! **Panic plan**: when an email account, a password, a device or the whole vault may have been
//! exposed, a ranked list of the passwords to change, most urgent first, and a second list of keys
//! to rotate (API keys, SSH keys, database passwords, wallets, passkeys).
//!
//! What ranks an account higher:
//! - it's the exposed account itself (always first);
//! - it signs in with the exposed email address, or uses the exposed password;
//! - its kind ([`AccountKind::weight`]): email, banking, cards and investing before shopping and
//!   social;
//! - it has no one-time code saved (a stolen password alone is enough to get in);
//! - its password hasn't changed in over a year;
//! - its password is used by other secrets too.
//!
//! For an email or a password, only the accounts tied to it are listed. For a device or the vault,
//! every account counts as exposed, so they're all listed and ranked by the other factors.
//!
//! Passwords are read only to compare them, by SHA-256 in memory; no value or digest leaves this
//! module or reaches the plan or the progress file.
//!
//! **Progress** is kept in `panic-plan.json` in the data folder: what was exposed, when the plan was
//! started, and which secrets are done. Nothing secret is in it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::account_kind::{self, AccountKind, AccountSettings, KindSource};
use crate::secrets::SecretInfo;
use crate::store::SecretStore;
use crate::types::{self, FieldDefinition, FieldKind, SecretTypeDefinition};
use crate::{eq_ic, Error, Result};

/// The progress file in the data folder.
pub const PROGRESS_FILE: &str = "panic-plan.json";
/// A password older than this counts as old.
pub const OLD_AFTER_DAYS: i64 = crate::password_health::OLD_AFTER_DAYS;

// Score parts. Being tied to what was exposed outweighs any kind (the exposed account itself most);
// then the kind, at ten times its weight (100–1000); then the risks, which together (45 at most)
// only reorder kinds of nearly equal weight, such as a card and a brokerage.
const SCORE_EXPOSED: u32 = 10_000;
const SCORE_EMAIL: u32 = 2_000;
const SCORE_SAME_PASSWORD: u32 = 2_000;
const KIND_FACTOR: u32 = 10;
const SCORE_NO_CODE: u32 = 20;
const SCORE_OLD: u32 = 15;
const SCORE_REUSED: u32 = 10;
// Below anything tied by address or password (2,000 + at least 250 for the kind), above nothing.
const SCORE_MAY_RECOVER: u32 = 500;

/// Kinds worth checking after an email exposure even when they sign in with a name, not an
/// address: whoever has the mailbox may reset them by email.
const RECOVERABLE: &[AccountKind] =
    &[AccountKind::Email, AccountKind::PasswordManager, AccountKind::Bank, AccountKind::CreditCard, AccountKind::Investing, AccountKind::Carrier];

// ---------------------------------------------------------------------------- what was exposed

/// What the person thinks was exposed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "camelCase")]
pub enum Exposure {
    /// An email account: its address ("me@gmail.com"), or the name of the secret that holds it.
    Email(String),
    /// One secret's password, by the secret's name.
    Password(String),
    /// A device that had Keylo (or the passwords) on it.
    Device,
    /// The whole vault.
    Vault,
}

/// Why an item is on the plan. The app turns these into its own words; [`Reason::describe`] gives
/// a plain default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "camelCase")]
pub enum Reason {
    /// This is the exposed account (or the secret whose password was exposed).
    ExposedAccount,
    /// It signs in with the exposed email address.
    UsesExposedEmail { email: String },
    /// It has the same password as the exposed secret (named).
    SamePassword { with: String },
    /// It was in the exposed vault.
    InVault,
    /// It was on the exposed device.
    OnDevice,
    /// Signs in with a name, not an address, but may use the exposed email to reset its password
    /// (an email exposure only, for high-value kinds).
    MayRecoverByEmail,
    /// The site can ask for a one-time code, but none is saved for it.
    NoOneTimeCode,
    /// Its password hasn't changed for this many days (over a year).
    Old { days: i64 },
    /// Other secrets (this many) use the same password.
    Reused { others: usize },
}

impl Reason {
    /// A short plain-English sentence.
    pub fn describe(&self) -> String {
        match self {
            Reason::ExposedAccount => "This is the account that was exposed.".into(),
            Reason::UsesExposedEmail { email } => format!("Signs in with {email}, the exposed email address."),
            Reason::SamePassword { with } => format!("Uses the same password as {with}."),
            Reason::InVault => "Its password was in the exposed vault.".into(),
            Reason::OnDevice => "Its password was on the exposed device.".into(),
            Reason::MayRecoverByEmail => "May use the exposed email to reset its password.".into(),
            Reason::NoOneTimeCode => "Has no one-time code set up, so a password alone gets in.".into(),
            Reason::Old { days } => {
                let years = days / 365;
                if years >= 2 {
                    format!("Password last changed {years} years ago.")
                } else {
                    "Password last changed over a year ago.".into()
                }
            }
            Reason::Reused { others: 1 } => "One other secret uses the same password.".into(),
            Reason::Reused { others } => format!("{others} other secrets use the same password."),
        }
    }

    fn score(&self) -> u32 {
        match self {
            Reason::ExposedAccount => SCORE_EXPOSED,
            Reason::UsesExposedEmail { .. } => SCORE_EMAIL,
            Reason::SamePassword { .. } => SCORE_SAME_PASSWORD,
            Reason::InVault | Reason::OnDevice => 0,
            Reason::MayRecoverByEmail => SCORE_MAY_RECOVER,
            Reason::NoOneTimeCode => SCORE_NO_CODE,
            Reason::Old { .. } => SCORE_OLD,
            Reason::Reused { .. } => SCORE_REUSED,
        }
    }

    /// Whether this reason ties the item to what was exposed (rather than only making it riskier).
    fn ties(&self) -> bool {
        matches!(self, Reason::ExposedAccount | Reason::UsesExposedEmail { .. } | Reason::SamePassword { .. } | Reason::InVault | Reason::OnDevice | Reason::MayRecoverByEmail)
    }
}

// ---------------------------------------------------------------------------- the plan

/// One account whose password to change.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanItem {
    /// The secret's full name.
    pub name: String,
    pub kind: AccountKind,
    pub kind_source: KindSource,
    pub reasons: Vec<Reason>,
    /// Higher is more urgent. Only for ordering.
    pub score: u32,
    /// Where to change it (see [`account_kind::change_password_url`]).
    pub change_url: Option<String>,
    pub done: bool,
}

/// A key to rotate (not an account with a password to change on a website).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyItem {
    pub name: String,
    pub kind: AccountKind,
    #[serde(rename = "type")]
    pub type_id: Option<String>,
    pub folder: Option<String>,
    pub reasons: Vec<Reason>,
    pub done: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Plan {
    pub exposure: Exposure,
    /// For an email exposure, the address it came down to (lowercase), if one was found.
    pub email: Option<String>,
    /// Accounts, most urgent first.
    pub accounts: Vec<PlanItem>,
    /// Keys to rotate too: wallets, API keys, SSH keys, databases, passkeys…, then by folder.
    pub keys: Vec<KeyItem>,
    /// When the saved plan was started (from the progress file), if there is one.
    pub started: Option<DateTime<Utc>>,
}

impl Plan {
    /// How many items (accounts and keys) are done, and how many there are.
    pub fn progress(&self) -> (usize, usize) {
        let done = self.accounts.iter().filter(|a| a.done).count() + self.keys.iter().filter(|k| k.done).count();
        (done, self.accounts.len() + self.keys.len())
    }
}

/// What [`build`] works from.
pub struct Inputs<'a> {
    /// Every secret in the vault.
    pub secrets: &'a [SecretInfo],
    /// The person's kinds and change-password links.
    pub settings: &'a AccountSettings,
    /// Every type (built-in and the person's own), to know which ones hold one-time codes and
    /// passwords. Empty: the built-in types.
    pub types: &'a [SecretTypeDefinition],
    /// When each secret's password last changed, where the caller knows better than the secret's
    /// `updated_at` (which any edit moves). Missing names fall back to `updated_at`.
    pub password_changed: &'a BTreeMap<String, DateTime<Utc>>,
    /// Saved progress, for the done flags.
    pub progress: Option<&'a Progress>,
    pub now: DateTime<Utc>,
}

/// What part a secret plays in a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    /// A sign-in with a password to change.
    Account,
    /// A key to rotate.
    Key,
    /// Nothing to change (a note, a document, a license).
    Skip,
}

fn role(info: &SecretInfo) -> Role {
    match info.type_id.as_deref().map(str::to_ascii_lowercase).as_deref() {
        Some("login" | "password" | "server" | "email_account" | "credit_card" | "bank_account" | "identity") => Role::Account,
        Some("api_key" | "ssh_key" | "database" | "crypto_wallet" | "passkey" | "wireless_router") => Role::Key,
        Some("note" | "document" | "web_profile" | "software_license") => Role::Skip,
        None => Role::Key,
        // A link or the person's own type: an account when it signs in somewhere.
        Some(_) => {
            if info.username.is_some() || account_kind::website(info).is_some() {
                Role::Account
            } else {
                Role::Key
            }
        }
    }
}

/// The order keys are listed in: what does the most harm first.
fn key_rank(info: &SecretInfo) -> u8 {
    match info.type_id.as_deref().map(str::to_ascii_lowercase).as_deref() {
        Some("crypto_wallet") => 0,
        Some("api_key") => 1,
        Some("ssh_key") => 2,
        Some("database") => 3,
        Some("passkey") => 4,
        Some("wireless_router") => 6,
        _ => 5,
    }
}

/// A username or address as compared: trimmed, lowercase.
fn address_key(s: &str) -> String {
    s.trim().to_lowercase()
}

/// The email address a secret holds: its username when it's an address, else an "email" field.
fn address_of(info: &SecretInfo) -> Option<String> {
    let from_user = info.username.as_deref().filter(|u| u.contains('@')).map(address_key);
    from_user.or_else(|| info.fields.iter().find(|(k, _)| eq_ic(k, "email")).map(|(_, v)| address_key(v)).filter(|v| v.contains('@')))
}

fn find<'s>(secrets: &'s [SecretInfo], name: &str) -> Option<&'s SecretInfo> {
    let name = name.trim();
    secrets.iter().find(|s| s.name == name).or_else(|| secrets.iter().find(|s| eq_ic(&s.name, name)))
}

/// The one-time code field of a secret's type, if its type has one.
fn totp_field<'t>(info: &SecretInfo, types: &'t [SecretTypeDefinition]) -> Option<&'t FieldDefinition> {
    let id = info.type_id.as_deref()?;
    types.iter().find(|t| eq_ic(&t.id, id))?.fields.iter().find(|f| f.kind == FieldKind::Totp)
}

/// Builds the plan. `password` reads a secret's password for the reuse check (return None for none,
/// or to skip it); see [`store_passwords`]. Fails only when the exposed password's secret doesn't
/// exist.
pub fn build(exposure: &Exposure, inputs: &Inputs, password: &mut dyn FnMut(&SecretInfo) -> Option<Zeroizing<String>>) -> Result<Plan> {
    let built_in;
    let types = if inputs.types.is_empty() {
        built_in = types::built_in();
        &built_in[..]
    } else {
        inputs.types
    };

    // Password digests, in memory only.
    let mut digests: BTreeMap<&str, [u8; 32]> = BTreeMap::new();
    for s in inputs.secrets.iter().filter(|s| role(s) != Role::Skip) {
        if let Some(p) = password(s).filter(|p| !p.is_empty()) {
            digests.insert(s.name.as_str(), Sha256::digest(p.as_bytes()).into());
        }
    }
    let mut sharing: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    for d in digests.values() {
        *sharing.entry(*d).or_default() += 1;
    }

    // What exactly was exposed.
    let mut exposed: BTreeSet<&str> = BTreeSet::new();
    let mut email: Option<String> = None;
    match exposure {
        Exposure::Email(what) => {
            if let Some(s) = find(inputs.secrets, what) {
                exposed.insert(s.name.as_str());
                email = address_of(s);
            } else if what.contains('@') {
                email = Some(address_key(what));
            }
            if let Some(e) = &email {
                // The email account itself: an email-kind secret that signs in as that address.
                for s in inputs.secrets {
                    if address_of(s).as_deref() == Some(e.as_str()) && account_kind::kind_of(s, inputs.settings).kind == AccountKind::Email {
                        exposed.insert(s.name.as_str());
                    }
                }
            }
        }
        Exposure::Password(name) => {
            let s = find(inputs.secrets, name).ok_or_else(|| Error::msg(format!("There's no secret named '{}'.", name.trim())))?;
            exposed.insert(s.name.as_str());
        }
        Exposure::Device | Exposure::Vault => {}
    }
    // The exposed secrets' passwords: anything else with one of them is exposed too.
    let exposed_digests: Vec<([u8; 32], &str)> = exposed.iter().filter_map(|n| digests.get(n).map(|d| (*d, *n))).collect();

    let done = |name: &str| inputs.progress.is_some_and(|p| p.done.iter().any(|d| eq_ic(d, name)));
    let old_before = inputs.now - Duration::days(OLD_AFTER_DAYS);

    let mut accounts = Vec::new();
    let mut keys = Vec::new();
    for s in inputs.secrets {
        let role = role(s);
        if role == Role::Skip {
            continue;
        }
        let mut reasons = Vec::new();
        let is_exposed = exposed.contains(s.name.as_str());
        if is_exposed {
            reasons.push(Reason::ExposedAccount);
        }
        match exposure {
            Exposure::Vault => reasons.push(Reason::InVault),
            Exposure::Device => reasons.push(Reason::OnDevice),
            _ => {}
        }
        if !is_exposed {
            if let (Some(e), Some(mine)) = (&email, address_of(s)) {
                if &mine == e {
                    reasons.push(Reason::UsesExposedEmail { email: e.clone() });
                }
            }
            if let Some(d) = digests.get(s.name.as_str()) {
                if let Some((_, with)) = exposed_digests.iter().find(|(x, _)| x == d) {
                    reasons.push(Reason::SamePassword { with: with.to_string() });
                }
            }
        }
        let detected = account_kind::kind_of(s, inputs.settings);
        // An email exposure also reaches high-value accounts that sign in with a name: their reset
        // email may well be the exposed one. Not cards, bank accounts or IDs on file (no sign-in).
        if email.is_some()
            && role == Role::Account
            && reasons.is_empty()
            && address_of(s).is_none()
            && RECOVERABLE.contains(&detected.kind)
            && !matches!(s.type_id.as_deref(), Some("credit_card" | "bank_account" | "identity"))
        {
            reasons.push(Reason::MayRecoverByEmail);
        }
        if !reasons.iter().any(Reason::ties) {
            continue; // not tied to what was exposed
        }
        // What makes it riskier.
        if let Some(f) = totp_field(s, types) {
            if s.fields.get(&f.id).map(String::as_str) != Some(types::TOTP_MARKER) {
                reasons.push(Reason::NoOneTimeCode);
            }
        }
        if let Some(d) = digests.get(s.name.as_str()) {
            let changed = inputs.password_changed.iter().find(|(k, _)| eq_ic(k, &s.name)).map(|(_, v)| *v).unwrap_or(s.updated_at);
            if changed < old_before {
                reasons.push(Reason::Old { days: (inputs.now - changed).num_days() });
            }
            // Others with the same password, not counting the exposed secrets (already a reason).
            let exposed_same = exposed_digests.iter().filter(|(x, n)| x == d && !eq_ic(n, &s.name)).count();
            let others = sharing.get(d).copied().unwrap_or(1).saturating_sub(1 + exposed_same);
            if others > 0 {
                reasons.push(Reason::Reused { others });
            }
        }
        match role {
            Role::Account => {
                let score = detected.kind.weight() * KIND_FACTOR + reasons.iter().map(Reason::score).sum::<u32>();
                accounts.push(PlanItem {
                    name: s.name.clone(),
                    kind: detected.kind,
                    kind_source: detected.source,
                    reasons,
                    score,
                    change_url: account_kind::change_password_url(s, inputs.settings),
                    done: done(&s.name),
                });
            }
            Role::Key => keys.push((
                key_rank(s),
                KeyItem {
                    name: s.name.clone(),
                    kind: detected.kind,
                    type_id: s.type_id.clone(),
                    folder: s.category.clone(),
                    reasons,
                    done: done(&s.name),
                },
            )),
            Role::Skip => {}
        }
    }
    accounts.sort_by(|a, b| {
        b.score.cmp(&a.score).then_with(|| b.kind.weight().cmp(&a.kind.weight())).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    keys.sort_by(|(ra, a), (rb, b)| {
        let tied = |k: &KeyItem| k.reasons.iter().any(|r| matches!(r, Reason::ExposedAccount | Reason::SamePassword { .. } | Reason::UsesExposedEmail { .. }));
        tied(b)
            .cmp(&tied(a))
            .then(ra.cmp(rb))
            .then_with(|| a.folder.as_deref().unwrap_or("").to_lowercase().cmp(&b.folder.as_deref().unwrap_or("").to_lowercase()))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    Ok(Plan {
        exposure: exposure.clone(),
        email,
        accounts,
        keys: keys.into_iter().map(|(_, k)| k).collect(),
        started: inputs.progress.map(|p| p.created),
    })
}

/// The password field compared for reuse: a field called "password", else the type's first
/// password field. None for cards and bank accounts (their secret fields are numbers and PINs).
fn password_field(t: &SecretTypeDefinition) -> Option<&FieldDefinition> {
    if ["credit_card", "bank_account"].iter().any(|id| eq_ic(id, &t.id)) {
        return None;
    }
    let pw = |f: &&FieldDefinition| f.kind == FieldKind::Password;
    t.fields.iter().filter(pw).find(|f| f.id == "password").or_else(|| t.fields.iter().find(pw))
}

/// A password reader for [`build`] over the vault: a typed secret's password field. Skips links
/// (kept in another vault, which may ask to unlock) and plain secrets. Reads values, so the caller
/// must have proven presence.
pub fn store_passwords<'a>(store: &'a SecretStore, types: &'a [SecretTypeDefinition]) -> impl FnMut(&SecretInfo) -> Option<Zeroizing<String>> + 'a {
    move |info| {
        if crate::links::is_linked(info) {
            return None;
        }
        let t = types.iter().find(|t| info.type_id.as_deref().is_some_and(|id| eq_ic(&t.id, id)))?;
        let field = password_field(t)?;
        let secret = store.get(&info.name).ok()?;
        let mut values = types::read_fields(t, info, &secret.value, false);
        let value = values.remove(&field.id).map(Zeroizing::new);
        for v in values.values_mut() {
            zeroize::Zeroize::zeroize(v);
        }
        value
    }
}

// ---------------------------------------------------------------------------- progress

/// A plan in progress, as saved in `panic-plan.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Progress {
    pub exposure: Exposure,
    pub created: DateTime<Utc>,
    /// Names of the secrets marked done.
    #[serde(default)]
    pub done: BTreeSet<String>,
}

fn progress_path(dir: &Path) -> std::path::PathBuf {
    dir.join(PROGRESS_FILE)
}

fn save(dir: &Path, p: &Progress) -> Result<()> {
    let json = serde_json::to_string_pretty(p).map_err(|e| Error::msg(e.to_string()))?;
    account_kind::write_atomic(&progress_path(dir), json.as_bytes())
}

/// Starts a new plan (replacing any saved one): nothing done yet.
pub fn start(dir: &Path, exposure: Exposure) -> Result<Progress> {
    let p = Progress { exposure, created: Utc::now(), done: BTreeSet::new() };
    save(dir, &p)?;
    Ok(p)
}

/// The saved plan, if one was started (a damaged file reads as none).
pub fn load(dir: &Path) -> Option<Progress> {
    serde_json::from_str(&fs::read_to_string(progress_path(dir)).ok()?).ok()
}

/// Marks a secret done (or not done). Fails when no plan was started.
pub fn set_done(dir: &Path, name: &str, done: bool) -> Result<Progress> {
    let mut p = load(dir).ok_or_else(|| Error::msg("No panic plan has been started."))?;
    p.done.retain(|d| !eq_ic(d, name));
    if done {
        p.done.insert(name.trim().to_string());
    }
    save(dir, &p)?;
    Ok(p)
}

/// A secret or folder was renamed: keeps its done flags (and those of everything under a folder).
pub fn rename(dir: &Path, old: &str, new: &str) -> Result<()> {
    let Some(mut p) = load(dir) else { return Ok(()) };
    let (old, new) = (old.trim().trim_end_matches('/'), new.trim().trim_end_matches('/'));
    let prefix = format!("{}/", old.to_lowercase());
    let moved: Vec<String> = p.done.iter().filter(|d| eq_ic(d, old) || d.to_lowercase().starts_with(&prefix)).cloned().collect();
    if moved.is_empty() {
        return Ok(());
    }
    for d in moved {
        p.done.remove(&d);
        p.done.insert(format!("{new}{}", &d[old.len()..]));
    }
    save(dir, &p)
}

/// Secrets moved, `(old, new)` full names (exact, not folders): their done flags follow.
pub fn rename_secrets(dir: &Path, pairs: &[(String, String)]) -> Result<()> {
    let Some(mut p) = load(dir) else { return Ok(()) };
    let mut changed = false;
    for (old, new) in pairs {
        let found: Vec<String> = p.done.iter().filter(|d| eq_ic(d, old)).cloned().collect();
        for d in found {
            p.done.remove(&d);
            p.done.insert(new.trim().to_string());
            changed = true;
        }
    }
    if changed {
        save(dir, &p)?;
    }
    Ok(())
}

/// Ends the plan: deletes the progress file.
pub fn clear(dir: &Path) -> Result<()> {
    match fs::remove_file(progress_path(dir)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_kind::tests::info;

    fn login(name: &str, user: &str, url: &str) -> SecretInfo {
        info(name, Some("login"), Some(user), Some(url))
    }

    /// A password reader over a fixed map.
    fn passwords<'a>(map: &'a [(&'a str, &'a str)]) -> impl FnMut(&SecretInfo) -> Option<Zeroizing<String>> + 'a {
        move |s| map.iter().find(|(n, _)| *n == s.name).map(|(_, p)| Zeroizing::new(p.to_string()))
    }

    fn run(exposure: Exposure, secrets: &[SecretInfo], pw: &[(&str, &str)]) -> Plan {
        let settings = AccountSettings::empty();
        let changed = BTreeMap::new();
        let inputs = Inputs { secrets, settings: &settings, types: &[], password_changed: &changed, progress: None, now: Utc::now() };
        build(&exposure, &inputs, &mut passwords(pw)).unwrap()
    }

    fn names(plan: &Plan) -> Vec<&str> {
        plan.accounts.iter().map(|a| a.name.as_str()).collect()
    }

    fn gmail_vault() -> Vec<SecretInfo> {
        vec![
            login("Shopping/Amazon", "me@gmail.com", "https://www.amazon.com"),
            login("Social/Facebook", "someone@yahoo.com", "https://facebook.com"),
            login("Finance/Chase", "Me@Gmail.com ", "https://secure.chase.com"),
            login("Finance/Wells", "jdoe", "https://wellsfargo.com"),
            login("Cards/Amex", "me@gmail.com", "https://www.americanexpress.com"),
            login("Email/Gmail", "me@gmail.com", "https://accounts.google.com"),
            info("Notes/recovery codes", Some("note"), None, None),
        ]
    }

    #[test]
    fn an_exposed_gmail_puts_itself_first_then_banks_cards_and_shopping_tied_to_it() {
        let plan = run(Exposure::Email("me@gmail.com".into()), &gmail_vault(), &[]);
        assert_eq!(plan.email.as_deref(), Some("me@gmail.com"));
        // Wells signs in with a name: it may still reset by this email, so it trails the tied ones.
        assert_eq!(names(&plan), ["Email/Gmail", "Finance/Chase", "Cards/Amex", "Shopping/Amazon", "Finance/Wells"]);
        assert_eq!(plan.accounts[0].reasons[0], Reason::ExposedAccount);
        assert_eq!(plan.accounts[1].kind, AccountKind::Bank);
        assert_eq!(plan.accounts[2].kind, AccountKind::CreditCard);
        assert_eq!(plan.accounts[3].kind, AccountKind::Shopping);
        assert!(plan.accounts[1].reasons.contains(&Reason::UsesExposedEmail { email: "me@gmail.com".into() }));
        assert!(plan.accounts[1].reasons.contains(&Reason::NoOneTimeCode));
        assert_eq!(plan.accounts[0].change_url.as_deref(), Some("https://myaccount.google.com/signinoptions/password"));

        // Naming the email secret works the same.
        let plan = run(Exposure::Email("email/gmail".into()), &gmail_vault(), &[]);
        assert_eq!(names(&plan), ["Email/Gmail", "Finance/Chase", "Cards/Amex", "Shopping/Amazon", "Finance/Wells"]);
    }

    #[test]
    fn an_email_exposure_flags_high_value_accounts_that_sign_in_with_a_name() {
        let mut secrets = gmail_vault();
        secrets.push(login("Phone/AT&T", "jdoe77", "https://www.att.com"));
        secrets.push(login("Vault/1Password", "", "https://my.1password.com"));
        secrets.push(login("Games/Steam", "jdoe", "https://store.steampowered.com"));
        secrets.push(login("Social/Reddit", "jdoe", "https://reddit.com"));
        secrets.push(info("Cards/Visa", Some("credit_card"), Some("J Doe"), None));
        let plan = run(Exposure::Email("me@gmail.com".into()), &secrets, &[]);
        let n = names(&plan);
        assert_eq!(&n[..4], ["Email/Gmail", "Finance/Chase", "Cards/Amex", "Shopping/Amazon"], "tied by address first");
        // Then by kind: password manager, bank, carrier.
        assert_eq!(&n[4..], ["Vault/1Password", "Finance/Wells", "Phone/AT&T"]);
        assert!(plan.accounts[4..].iter().all(|a| a.reasons[0] == Reason::MayRecoverByEmail));
        assert_eq!(Reason::MayRecoverByEmail.describe(), "May use the exposed email to reset its password.");
        // Only for an email exposure.
        let plan = run(Exposure::Password("Shopping/Amazon".into()), &secrets, &[]);
        assert_eq!(names(&plan), ["Shopping/Amazon"]);
    }

    #[test]
    fn the_exposed_emails_password_spreads_to_accounts_that_reuse_it() {
        let pw = [("Email/Gmail", "hunter2-long-pass"), ("Finance/Wells", "hunter2-long-pass"), ("Social/Facebook", "other")];
        let plan = run(Exposure::Email("me@gmail.com".into()), &gmail_vault(), &pw);
        let wells = plan.accounts.iter().find(|a| a.name == "Finance/Wells").expect("reused password is on the plan");
        assert_eq!(wells.reasons[0], Reason::SamePassword { with: "Email/Gmail".into() });
        assert!(!wells.reasons.iter().any(|r| matches!(r, Reason::Reused { .. })), "the exposed copy isn't counted twice");
        assert!(!names(&plan).contains(&"Social/Facebook"));
    }

    #[test]
    fn an_exposed_password_finds_every_secret_with_it() {
        let secrets = vec![
            login("shop/a", "u", "https://target.com"),
            login("bank/b", "u", "https://chase.com"),
            login("misc/c", "u", "https://example.com"),
            info("db/prod", Some("database"), Some("app"), None),
            info("keys/api", Some("api_key"), None, None),
        ];
        let pw = [("shop/a", "same"), ("bank/b", "same"), ("misc/c", "different"), ("db/prod", "same"), ("keys/api", "unrelated")];
        let plan = run(Exposure::Password("shop/a".into()), &secrets, &pw);
        assert_eq!(names(&plan), ["shop/a", "bank/b"]);
        assert_eq!(plan.accounts[1].reasons[0], Reason::SamePassword { with: "shop/a".into() });
        // The database shares it: rotate it too. The unrelated key isn't listed.
        assert_eq!(plan.keys.iter().map(|k| k.name.as_str()).collect::<Vec<_>>(), ["db/prod"]);
        assert!(build(
            &Exposure::Password("nope".into()),
            &Inputs { secrets: &secrets, settings: &AccountSettings::empty(), types: &[], password_changed: &BTreeMap::new(), progress: None, now: Utc::now() },
            &mut passwords(&pw)
        )
        .is_err());
    }

    #[test]
    fn a_lost_vault_ranks_everything_by_kind_and_risk() {
        let mut secrets = gmail_vault();
        // Two-step codes and a recent change lower a secret within its kind.
        let mut old = login("Finance/Old bank", "x", "https://pnc.com");
        old.updated_at = Utc::now() - Duration::days(800);
        secrets.push(old);
        secrets.push(info("keys/stripe", Some("api_key"), None, None));
        secrets.push(info("wallet", Some("crypto_wallet"), None, None));
        secrets.push(info("Infra/ssh", Some("ssh_key"), None, None));
        secrets.push(info("Apps/token", None, None, None));
        let pw = [("Finance/Chase", "reused"), ("Cards/Amex", "reused"), ("Finance/Old bank", "pnc")];
        let plan = run(Exposure::Vault, &secrets, &pw);
        assert_eq!(names(&plan)[0], "Email/Gmail");
        assert_eq!(&names(&plan)[1..4], ["Finance/Old bank", "Finance/Chase", "Finance/Wells"]);
        assert_eq!(*names(&plan).last().unwrap(), "Social/Facebook");
        assert!(plan.accounts.iter().all(|a| a.reasons[0] == Reason::InVault));
        let old = &plan.accounts[1];
        assert!(old.reasons.iter().any(|r| matches!(r, Reason::Old { days } if *days >= 799)));
        let chase = &plan.accounts[2];
        assert!(chase.reasons.contains(&Reason::Reused { others: 1 }));
        // Notes aren't on either list; keys come wallet, API key, SSH key, then the rest.
        assert_eq!(plan.keys.iter().map(|k| k.name.as_str()).collect::<Vec<_>>(), ["wallet", "keys/stripe", "Infra/ssh", "Apps/token"]);
        assert!(!names(&plan).contains(&"Notes/recovery codes"));
    }

    #[test]
    fn a_one_time_code_lowers_the_rank() {
        let mut with = login("a", "x", "https://chase.com");
        with.fields.insert("totp".into(), types::TOTP_MARKER.into());
        let without = login("b", "x", "https://chase.com");
        let plan = run(Exposure::Device, &[with, without], &[]);
        assert_eq!(names(&plan), ["b", "a"]);
        assert!(plan.accounts[0].reasons.contains(&Reason::NoOneTimeCode));
        assert!(!plan.accounts[1].reasons.contains(&Reason::NoOneTimeCode));
        assert_eq!(plan.accounts[0].reasons[0], Reason::OnDevice);
    }

    #[test]
    fn reasons_read_plainly() {
        assert_eq!(Reason::Old { days: 800 }.describe(), "Password last changed 2 years ago.");
        assert_eq!(Reason::Reused { others: 3 }.describe(), "3 other secrets use the same password.");
        assert_eq!(serde_json::to_value(Reason::SamePassword { with: "a".into() }).unwrap(), serde_json::json!({"reason": "samePassword", "with": "a"}));
        assert_eq!(serde_json::to_value(Exposure::Email("a@b.c".into())).unwrap(), serde_json::json!({"kind": "email", "value": "a@b.c"}));
        assert_eq!(serde_json::to_value(Exposure::Vault).unwrap(), serde_json::json!({"kind": "vault"}));
    }

    #[test]
    fn progress_is_saved_renamed_and_cleared() {
        let dir = crate::testing::setup();
        assert!(load(&dir).is_none());
        assert!(set_done(&dir, "x", true).is_err());
        start(&dir, Exposure::Email("me@gmail.com".into())).unwrap();
        set_done(&dir, "Finance/Chase", true).unwrap();
        set_done(&dir, "Cards/Amex", true).unwrap();
        set_done(&dir, "cards/amex", false).unwrap();
        rename(&dir, "Finance", "Money").unwrap();
        let p = load(&dir).unwrap();
        assert_eq!(p.exposure, Exposure::Email("me@gmail.com".into()));
        assert_eq!(p.done.iter().cloned().collect::<Vec<_>>(), ["Money/Chase"]);

        let mut secrets = gmail_vault();
        secrets.iter_mut().find(|s| s.name == "Finance/Chase").unwrap().name = "Money/Chase".into();
        let settings = AccountSettings::empty();
        let changed = BTreeMap::new();
        let inputs = Inputs { secrets: &secrets, settings: &settings, types: &[], password_changed: &changed, progress: Some(&p), now: Utc::now() };
        let plan = build(&p.exposure, &inputs, &mut passwords(&[])).unwrap();
        assert!(plan.accounts.iter().find(|a| a.name == "Money/Chase").unwrap().done);
        assert_eq!(plan.progress(), (1, 5));
        assert_eq!(plan.started, Some(p.created));

        clear(&dir).unwrap();
        clear(&dir).unwrap();
        assert!(load(&dir).is_none());
    }

    #[test]
    fn reads_passwords_from_the_store_for_reuse() {
        let dir = crate::testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&crate::testing::prefix()));
        let all = types::built_in();
        let t = all.iter().find(|t| t.id == "login").unwrap();
        for (name, pw) in [("a", "shared-pass-1"), ("b", "shared-pass-1"), ("c", "own-pass")] {
            let fields: BTreeMap<String, String> =
                [("password".to_string(), pw.to_string()), ("username".to_string(), "me@example.com".to_string())].into();
            store.save(&types::typed_draft(t, name, &fields, None, None, None, None).unwrap(), None).unwrap();
        }
        let secrets = store.list().unwrap();
        let settings = AccountSettings::empty();
        let changed = BTreeMap::new();
        let inputs = Inputs { secrets: &secrets, settings: &settings, types: &all, password_changed: &changed, progress: None, now: Utc::now() };
        let plan = build(&Exposure::Password("a".into()), &inputs, &mut store_passwords(&store, &all)).unwrap();
        assert_eq!(names(&plan), ["a", "b"]);
    }
}

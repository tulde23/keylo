//! **Password health**: a check over every stored password (the Password fields of typed secrets such
//! as logins, but not the hidden numbers and codes of cards and bank accounts: see
//! [`is_rated_password`]), and over how exposed the vault's secrets are to agents. Runs on this device only;
//! nothing is sent anywhere, unless the person turned on the check for leaked passwords
//! ([`crate::leaked`]), which sends 5 characters of each password's hash. Values are compared by hash
//! in memory and never leave this module.
//!
//! Findings:
//! - **Leaked**: in a known data breach. Only with that check on ([`check_with_leaks`]).
//! - **Weak**: short, or made of few kinds of characters (an estimate of how hard it is to guess).
//! - **Reused**: the same password in more than one secret.
//! - **Old**: not changed in over a year (by the date its value last changed; for a secret from
//!   before Keylo kept that, its last update).
//! - **Unused**: not used in over a year, and added over a year ago (by the uses Keylo has seen).
//!   Candidates to delete; not counted as a problem.
//! - **Expiring**: tokens that have expired or will within [`crate::jwt::EXPIRING_WITHIN_DAYS`]: a
//!   JWT in any field this check reads, or a secret whose Expires field holds a date. Not counted as a
//!   problem (an expired token is useless, not dangerous), and JWTs aren't rated as passwords: a
//!   service made them, no one chose them.
//! - **No one-time codes**: a login type that can hold a two-factor setup key, without one (unless
//!   "Keep 2FA codes separate" is on: then codes belong in an authenticator app).
//! - **Reachable documents**: identity, card or bank secrets that agents can still use.
//! - **Unlimited**: secrets agents can use with no limit on where they're sent or which commands get
//!   them (neither the secret nor its folder sets one).
//!
//! Each secret named in a finding also gets an entry in [`HealthReport::accounts`]: its account kind
//! ([`crate::account_kind`]) and whether it's **important** (a kind whose takeover does real harm:
//! email, banking, phone carrier, government, health, work, developer…), so the app can put those
//! first. A secret the person marked "Not important" is never important, and the app sets it aside.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{Duration, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::account_kind::{self, AccountSettings};
use crate::categories::CategoryCatalog;
use crate::leaked;
use crate::secrets::SecretInfo;
use crate::store::SecretStore;
use crate::types::{self, FieldDefinition, FieldKind, SecretTypeCatalog};
use crate::visibility::{Visibility, DEFAULT_APP_ONLY_TYPES};
use crate::Result;

/// A password older than this is flagged.
pub const OLD_AFTER_DAYS: i64 = 365;
/// Below this estimated strength (bits), a password is weak.
pub const WEAK_BELOW_BITS: f64 = 60.0;
/// An account kind this harmful or more ([`account_kind::AccountKind::weight`]) is important.
pub const IMPORTANT_FROM_WEIGHT: u32 = 60;

/// What the app needs to rank a secret named in a finding.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    /// Its account kind's id ("email", "bank").
    pub kind: String,
    /// The kind's name people see ("Banking").
    pub kind_label: String,
    /// How much harm a takeover does, 0–100.
    pub weight: u32,
    /// Put first: a harmful kind, and not marked "Not important".
    pub important: bool,
    /// The person marked it "Not important".
    pub not_important: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    /// The secret's full name.
    pub name: String,
    /// Which field, by label ("Password").
    pub field: String,
    /// A short plain-language note ("8 characters, letters only").
    pub note: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthReport {
    /// How many passwords were checked.
    pub checked: usize,
    /// Whether leaked passwords were looked for.
    pub leaks_checked: bool,
    /// Why some couldn't be looked up, so a missing one isn't taken for a safe one.
    pub leaks_error: Option<String>,
    pub leaked: Vec<Finding>,
    pub weak: Vec<Finding>,
    /// Each group shares one password.
    pub reused: Vec<Vec<Finding>>,
    pub old: Vec<Finding>,
    /// Secrets of any kind not used in over a year: candidates to delete. Not counted in `issues`.
    pub unused: Vec<Finding>,
    /// Tokens that have expired or soon will. Not counted in `issues`.
    pub expiring: Vec<Finding>,
    pub no_codes: Vec<String>,
    pub reachable_documents: Vec<String>,
    pub unlimited: Vec<String>,
    /// Every secret named above, by full name: its kind and whether it's important.
    pub accounts: BTreeMap<String, Account>,
}

impl HealthReport {
    /// How many things there are to fix (each reused group counts once per secret in it).
    pub fn issues(&self) -> usize {
        self.leaked.len() + self.weak.len() + self.reused.iter().map(Vec::len).sum::<usize>() + self.old.len() + self.no_codes.len() + self.reachable_documents.len()
    }
}

/// Checks the whole vault. Reads every typed secret's value, so the caller must have proven presence.
/// Nothing goes online.
pub fn check(
    store: &SecretStore,
    types: &SecretTypeCatalog,
    visibility: &Visibility,
    catalog: &CategoryCatalog,
    settings: &AccountSettings,
) -> Result<HealthReport> {
    check_with_leaks(store, types, visibility, catalog, settings, None)
}

/// Looks password hashes up in known leaks: [`leaked::look_up`].
pub type LookUp<'a> = &'a dyn Fn(&BTreeSet<String>) -> leaked::Found;

/// [`check`], and with `look_up`, whether each password is in a known leak.
pub fn check_with_leaks(
    store: &SecretStore,
    types: &SecretTypeCatalog,
    visibility: &Visibility,
    catalog: &CategoryCatalog,
    settings: &AccountSettings,
    look_up: Option<LookUp>,
) -> Result<HealthReport> {
    let all_types = types.all()?;
    let mut report = HealthReport::default();
    let mut accounts: BTreeMap<String, Account> = BTreeMap::new();
    let mut by_hash: BTreeMap<[u8; 32], Vec<Finding>> = BTreeMap::new();
    let mut by_leak_hash: BTreeMap<String, Vec<Finding>> = BTreeMap::new();
    let now = Utc::now();
    let old_before = now - Duration::days(OLD_AFTER_DAYS);
    let separate = crate::two_factor::keep_separate_in(store.data_dir());
    for info in store.list()? {
        if crate::links::is_linked(&info) {
            continue; // kept in another vault
        }
        let kind = account_kind::kind_of(&info, settings).kind;
        let not_important = settings.is_not_important(&info.name);
        accounts.insert(
            info.name.clone(),
            Account {
                kind: kind.id().to_string(),
                kind_label: kind.label().to_string(),
                weight: kind.weight(),
                important: !not_important && kind.weight() >= IMPORTANT_FROM_WEIGHT,
                not_important,
            },
        );
        let added = info.created_at.unwrap_or(info.updated_at).min(info.secret_changed_at.unwrap_or(info.updated_at));
        if added < old_before && info.last_used_at.is_none_or(|u| u < old_before) {
            let note = match info.last_used_at {
                Some(u) => format!("Last used {} ago", age((Utc::now() - u).num_days())),
                None => "No use on record".to_string(),
            };
            report.unused.push(Finding { name: info.name.clone(), field: String::new(), note });
        }
        let app_only = visibility.is_app_only(&info);
        if !app_only {
            if info.type_id.as_deref().is_some_and(|t| DEFAULT_APP_ONLY_TYPES.iter().any(|d| d.eq_ignore_ascii_case(t))) {
                report.reachable_documents.push(info.name.clone());
            }
            if unlimited(&info, catalog) {
                report.unlimited.push(info.name.clone());
            }
        }
        let Some(t) = info.type_id.as_deref().and_then(|id| all_types.iter().find(|t| t.id.eq_ignore_ascii_case(id))) else { continue };
        // An Expires field (a JWT's, filled in from its token, or a custom type's) is read as it is.
        let dated = t.field(crate::jwt::EXPIRES_FIELD).filter(|f| !f.is_secret()).and_then(|f| {
            let at = crate::jwt::parse_expiry(info.fields.get(&f.id)?)?;
            Some((f.label.clone(), at))
        });
        if let Some(note) = dated.as_ref().and_then(|(_, at)| crate::jwt::expiry_note(*at, now)) {
            report.expiring.push(Finding { name: info.name.clone(), field: dated.map(|(l, _)| l).unwrap_or_default(), note });
        }
        let is_jwt_type = t.id.eq_ignore_ascii_case(crate::jwt::TYPE_ID);
        let password_fields: Vec<_> = t.fields.iter().filter(|f| is_rated_password(f)).collect();
        // With "Keep 2FA codes separate" on, codes belong in an authenticator app: none here is fine.
        if let Some(totp) = t.fields.iter().find(|f| f.kind == FieldKind::Totp).filter(|_| !separate) {
            // Nor for one whose code the person moved to an authenticator app.
            if !password_fields.is_empty() && info.fields.get(&totp.id).map(String::as_str) != Some(types::TOTP_MARKER) && !settings.is_code_elsewhere(&info.name) {
                report.no_codes.push(info.name.clone());
            }
        }
        if password_fields.is_empty() {
            continue;
        }
        let secret = store.get(&info.name)?;
        let values = types::read_fields(t, &info, &secret.value, false);
        for f in password_fields {
            let Some(v) = values.get(&f.id).filter(|v| !v.is_empty()) else { continue };
            // A token isn't a password: no strength, age or reuse to rate. Its expiry is what matters.
            if let Some(claims) = crate::jwt::claims(v) {
                let note = claims.expires.and_then(|at| crate::jwt::expiry_note(at, now));
                if let Some(note) = note.filter(|_| !report.expiring.iter().any(|e| e.name == info.name)) {
                    report.expiring.push(Finding { name: info.name.clone(), field: f.label.clone(), note });
                }
                continue;
            }
            if is_jwt_type {
                continue; // an opaque token kept as a JWT secret: not a password either
            }
            report.checked += 1;
            let finding = |note: String| Finding { name: info.name.clone(), field: f.label.clone(), note };
            if let Some(note) = weakness(v) {
                report.weak.push(finding(note));
            }
            let changed = info.secret_changed_at.unwrap_or(info.updated_at);
            if changed < old_before {
                let days = (Utc::now() - changed).num_days();
                report.old.push(finding(format!("Last changed {} ago", age(days))));
            }
            if look_up.is_some() {
                by_leak_hash.entry(leaked::hash(v)).or_default().push(finding(String::new()));
            }
            let hash: [u8; 32] = Sha256::digest(v.as_bytes()).into();
            by_hash.entry(hash).or_default().push(finding(String::new()));
        }
    }
    report.reused = by_hash.into_values().filter(|g| g.len() > 1).collect();
    if let Some(look_up) = look_up {
        let found = look_up(&by_leak_hash.keys().cloned().collect());
        report.leaks_checked = true;
        report.leaks_error = found.error;
        for (hash, findings) in by_leak_hash {
            if let Some(times) = found.seen.get(&hash) {
                report.leaked.extend(findings.into_iter().map(|f| Finding { note: seen(*times), ..f }));
            }
        }
        report.leaked.sort_by(|a, b| a.name.cmp(&b.name));
    }
    let named: BTreeSet<&str> = report
        .leaked
        .iter()
        .chain(&report.weak)
        .chain(report.reused.iter().flatten())
        .chain(&report.old)
        .chain(&report.unused)
        .chain(&report.expiring)
        .map(|f| f.name.as_str())
        .chain(report.no_codes.iter().chain(&report.reachable_documents).chain(&report.unlimited).map(String::as_str))
        .collect();
    accounts.retain(|name, _| named.contains(name.as_str()));
    report.accounts = accounts;
    Ok(report)
}

/// Hidden fields that hold a number or code someone else set, not a password a person chose: a card
/// number, a security code, a PIN, an account or routing number, an IBAN. They're kept hidden, but
/// rating them as passwords is wrong ("16 characters of one kind") and they can't be "changed on the
/// website". Matched by field id or label, so custom types with such fields are left out too.
const NOT_PASSWORDS: &[&str] = &[
    "number", "card number", "cardnumber", "card_number", "cvv", "cvc", "cvv2", "security code", "security_code",
    "verification number", "pin", "pin code", "account number", "account_number", "routing number", "routing_number",
    "sort code", "sort_code", "iban", "bsb", "swift", "bic",
];

/// Whether a field is a password to rate: a Password field, other than a card's or bank account's
/// numbers and codes ([`NOT_PASSWORDS`]).
pub fn is_rated_password(field: &FieldDefinition) -> bool {
    if field.kind != FieldKind::Password {
        return false;
    }
    let names = [field.id.trim().to_ascii_lowercase(), field.label.trim().to_ascii_lowercase()];
    !names.iter().any(|n| {
        // "Routing number / sort code": each part on its own.
        n.split('/').map(str::trim).any(|part| NOT_PASSWORDS.contains(&part))
    })
}

/// Agents could send it anywhere and hand it to any command: no allowlist on it or its folders.
fn unlimited(info: &SecretInfo, catalog: &CategoryCatalog) -> bool {
    let (egress, commands) = match &info.category {
        Some(c) => (catalog.effective_egress(c), catalog.effective_commands(c)),
        None => (Vec::new(), Vec::new()),
    };
    info.egress.is_empty() && info.commands.is_empty() && egress.is_empty() && commands.is_empty()
}

/// "Seen 1,234 times in leaks".
fn seen(times: u64) -> String {
    if times == 1 {
        return "Seen once in leaks".into();
    }
    let digits = times.to_string();
    let grouped: Vec<&str> = digits.as_bytes().rchunks(3).rev().map(|c| std::str::from_utf8(c).unwrap_or_default()).collect();
    format!("Seen {} times in leaks", grouped.join(","))
}

fn age(days: i64) -> String {
    let years = days / 365;
    if years >= 2 {
        format!("{years} years")
    } else if years == 1 {
        "over a year".into()
    } else {
        format!("{days} days")
    }
}

/// Estimated guessing strength in bits: length × log2(the size of the character set it draws from),
/// with repeated characters counted once. A rough guide, not a cracking estimate.
pub fn strength_bits(password: &str) -> f64 {
    let (mut lower, mut upper, mut digit, mut other) = (false, false, false, false);
    for c in password.chars() {
        if c.is_ascii_lowercase() {
            lower = true;
        } else if c.is_ascii_uppercase() {
            upper = true;
        } else if c.is_ascii_digit() {
            digit = true;
        } else {
            other = true;
        }
    }
    let pool = [(lower, 26.0), (upper, 26.0), (digit, 10.0), (other, 33.0)].iter().filter(|(on, _)| *on).map(|(_, n)| n).sum::<f64>();
    let mut distinct: Vec<char> = password.chars().collect();
    distinct.sort_unstable();
    distinct.dedup();
    // Long runs of one character add little: count each distinct character fully, repeats at half.
    let len = password.chars().count() as f64;
    let effective = distinct.len() as f64 + (len - distinct.len() as f64) * 0.5;
    if pool == 0.0 {
        0.0
    } else {
        effective * pool.log2()
    }
}

/// Why a password is weak, or None.
pub fn weakness(password: &str) -> Option<String> {
    let len = password.chars().count();
    let lower = password.to_lowercase();
    if COMMON.iter().any(|c| lower == *c) {
        return Some("A very common password".into());
    }
    if len < 8 {
        return Some(format!("Only {len} characters"));
    }
    if strength_bits(password) < WEAK_BELOW_BITS {
        let kinds = [
            password.chars().any(|c| c.is_ascii_lowercase()),
            password.chars().any(|c| c.is_ascii_uppercase()),
            password.chars().any(|c| c.is_ascii_digit()),
            password.chars().any(|c| !c.is_ascii_alphanumeric()),
        ]
        .iter()
        .filter(|k| **k)
        .count();
        return Some(match kinds {
            1 => format!("{len} characters of one kind"),
            _ => format!("{len} characters: easy to guess"),
        });
    }
    None
}

/// A few of the most common passwords, caught whatever their length.
const COMMON: &[&str] = &[
    "password", "password1", "password123", "123456789", "12345678", "1234567890", "qwerty123", "qwertyuiop", "iloveyou",
    "letmein123", "welcome123", "admin123", "passw0rd", "p@ssw0rd", "p@ssword", "changeme", "trustno1", "football",
    "baseball", "sunshine", "princess", "dragon123", "monkey123", "abc12345", "starwars",
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::SecretDraft;
    use crate::testing;
    use zeroize::Zeroizing;

    #[test]
    fn weak_passwords_are_named_for_why() {
        assert_eq!(weakness("abc").as_deref(), Some("Only 3 characters"));
        assert_eq!(weakness("Password1").as_deref(), Some("A very common password"));
        assert!(weakness("aaaaaaaaaaaa").is_some());
        assert!(weakness("correcthorse").is_some());
        assert!(weakness("x7#Kp2!vQm9$Lr4z").is_none());
        assert!(weakness("correct-horse-battery-staple-orbit").is_none());
    }

    #[test]
    fn card_and_bank_numbers_are_not_rated() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let types = SecretTypeCatalog::in_dir(store.data_dir());
        let card = types.find(Some("credit_card")).unwrap().unwrap();
        let fields: BTreeMap<String, String> =
            [("number", "4111111111111111"), ("cvv", "123"), ("pin", "1234")].into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        store.save(&types::typed_draft(&card, "travel-card", &fields, None, None, None, None).unwrap(), None).unwrap();
        let bank = types.find(Some("bank_account")).unwrap().unwrap();
        let fields: BTreeMap<String, String> = [("account_number", "12345678"), ("pin", "0000")].into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        store.save(&types::typed_draft(&bank, "checking", &fields, None, None, None, None).unwrap(), None).unwrap();
        login(&store, "site", "short");
        let config = crate::config::KeyloConfig::default();
        let v = Visibility::new(CategoryCatalog::in_dir(&dir), &config);
        let r = check(&store, &types, &v, &CategoryCatalog::in_dir(&dir), &AccountSettings::load(&dir)).unwrap();
        assert_eq!(r.checked, 1, "only the login's password is rated");
        assert_eq!(r.weak.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), vec!["site"]);
        assert!(r.reused.is_empty(), "the two PINs aren't reused passwords");

        // Every built-in type: Password fields other than numbers and codes stay rated.
        let rated = |type_id: &str| types.find(Some(type_id)).unwrap().unwrap().fields.iter().filter(|f| is_rated_password(f)).map(|f| f.id.clone()).collect::<Vec<_>>();
        assert!(rated("credit_card").is_empty());
        assert!(rated("bank_account").is_empty());
        assert_eq!(rated("login"), vec!["password"]);
        assert_eq!(rated("wireless_router"), vec!["password", "admin_password"]);
    }

    fn login(store: &SecretStore, name: &str, password: &str) {
        let types = SecretTypeCatalog::in_dir(&store.data_dir());
        let t = types.find(Some("login")).unwrap().unwrap();
        let fields: BTreeMap<String, String> = [("password".to_string(), password.to_string())].into();
        let draft = types::typed_draft(&t, name, &fields, None, None, None, None).unwrap();
        store.save(&draft, None).unwrap();
    }

    #[test]
    fn finds_weak_reused_and_missing_codes() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        login(&store, "a", "x7#Kp2!vQm9$Lr4z");
        login(&store, "b", "x7#Kp2!vQm9$Lr4z");
        login(&store, "c", "short");
        store.save(&SecretDraft { name: "plain".into(), value: Zeroizing::new(b"short".to_vec()), ..Default::default() }, None).unwrap();
        let types = SecretTypeCatalog::in_dir(&dir);
        let config = crate::config::KeyloConfig::default();
        let v = Visibility::new(CategoryCatalog::in_dir(&dir), &config);
        let mut settings = AccountSettings::load(&dir);
        settings.set_kind("a", Some(account_kind::AccountKind::Bank)).unwrap();
        settings.set_kind("b", Some(account_kind::AccountKind::Bank)).unwrap();
        settings.set_not_important("b", true).unwrap();
        let r = check(&store, &types, &v, &CategoryCatalog::in_dir(&dir), &settings).unwrap();
        assert_eq!(r.checked, 3, "plain secrets aren't passwords");
        assert_eq!(r.weak.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), vec!["c"]);
        assert_eq!(r.reused.len(), 1);
        assert_eq!(r.reused[0].len(), 2);
        assert_eq!(r.no_codes.len(), 3);
        assert!(r.unlimited.contains(&"plain".to_string()));
        assert!(r.accounts["a"].important, "a bank login is important");
        assert!(!r.accounts["b"].important && r.accounts["b"].not_important, "unless marked not important");
        assert!(!r.accounts["c"].important, "a login of no known kind isn't");
        assert_eq!(r.accounts["a"].kind_label, "Banking");
        assert!(!r.leaks_checked && r.leaked.is_empty(), "leaks are looked for only when asked");

        // With the leak check: both logins that share the leaked password are named, and a lookup
        // that failed is reported.
        let asked = std::cell::RefCell::new(BTreeSet::new());
        let look_up = |h: &BTreeSet<String>| {
            *asked.borrow_mut() = h.clone();
            leaked::Found { seen: BTreeMap::from([(leaked::hash("x7#Kp2!vQm9$Lr4z"), 1234567)]), error: Some("offline".into()) }
        };
        let r = check_with_leaks(&store, &types, &v, &CategoryCatalog::in_dir(&dir), &settings, Some(&look_up)).unwrap();
        assert_eq!(*asked.borrow(), BTreeSet::from([leaked::hash("x7#Kp2!vQm9$Lr4z"), leaked::hash("short")]), "only passwords, each once");
        assert_eq!(r.leaked.iter().map(|f| (f.name.as_str(), f.note.as_str())).collect::<Vec<_>>(), vec![("a", "Seen 1,234,567 times in leaks"), ("b", "Seen 1,234,567 times in leaks")]);
        assert!(r.leaks_checked && r.leaks_error.as_deref() == Some("offline"));
        assert_eq!((seen(1).as_str(), seen(999).as_str(), seen(1000).as_str()), ("Seen once in leaks", "Seen 999 times in leaks", "Seen 1,000 times in leaks"));
    }

    /// A made-up, unsigned token that expires `days` from now.
    fn token(days: i64) -> String {
        use base64::Engine;
        let b = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
        let exp = (Utc::now() + Duration::days(days)).timestamp();
        format!("{}.{}.c2ln", b(r#"{"alg":"HS256"}"#), b(&format!(r#"{{"iss":"https://login.example.com","aud":"api","exp":{exp}}}"#)))
    }

    #[test]
    fn tokens_warn_before_they_expire_and_are_not_rated() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let types = SecretTypeCatalog::in_dir(store.data_dir());
        let jwt = types.find(Some(crate::jwt::TYPE_ID)).unwrap().unwrap();
        let save = |t: &types::SecretTypeDefinition, name: &str, field: &str, value: String| {
            let fields: BTreeMap<String, String> = [(field.to_string(), value)].into();
            let draft = types::typed_draft(t, name, &fields, None, None, None, None).unwrap();
            store.save(&draft, None).unwrap();
            draft
        };
        // A JWT secret: its token's issuer, audience and expiry show without unlocking.
        let soon = save(&jwt, "ci/deploy-token", "token", token(3));
        assert_eq!(soon.fields.get("issuer").map(String::as_str), Some("https://login.example.com"));
        assert_eq!(soon.fields.get("audience").map(String::as_str), Some("api"));
        assert!(soon.fields.get("expires").is_some_and(|e| e.ends_with(" UTC")));
        save(&jwt, "ci/fresh-token", "token", token(90));
        save(&jwt, "ci/opaque-token", "token", "short".into());
        // A JWT kept in an API key's secret, already expired.
        let api = types.find(Some("api_key")).unwrap().unwrap();
        save(&api, "svc/old-token", "secret", token(-2));
        let config = crate::config::KeyloConfig::default();
        let v = Visibility::new(CategoryCatalog::in_dir(&dir), &config);
        let r = check(&store, &types, &v, &CategoryCatalog::in_dir(&dir), &AccountSettings::load(&dir)).unwrap();
        let expiring: Vec<(&str, &str)> = r.expiring.iter().map(|f| (f.name.as_str(), f.note.as_str())).collect();
        assert_eq!(expiring.len(), 2, "{expiring:?}");
        assert!(expiring.contains(&("svc/old-token", "Expired 2 days ago")));
        assert!(expiring.iter().any(|(n, note)| *n == "ci/deploy-token" && note.starts_with("Expires in")));
        assert_eq!(r.checked, 0, "tokens aren't rated as passwords");
        assert!(r.weak.is_empty() && r.old.is_empty() && r.reused.is_empty());
        assert_eq!(r.issues(), 0, "an expiring token isn't counted as a problem");
    }
}

//! **Account kinds**: what sort of account a secret is (email, bank, shopping…), for ranking what to
//! change first after a compromise ([`crate::panic_plan`]). The list is fixed; a person may pick a
//! different kind for a secret, but only from this list.
//!
//! A secret's kind comes from, in order:
//! 1. the kind the person chose for it ([`AccountSettings`]);
//! 2. its type (Credit card, Bank account, Email account, Identity…);
//! 3. its website, by base domain, from the bundled catalog `account_kinds.json` (and any `.gov` or
//!    `.mil` site is Government);
//! 4. its name or folder: a catalog site's name ("Personal/Chase"), or a keyword ("Banking/…");
//! 5. otherwise Other.
//!
//! **Where the choice is kept.** Not on the secret: a secret's attributes are rewritten from its
//! type's fields on every edit (an extra one would be dropped), and saving the secret would reset
//! its "last changed" time, which the panic plan reads as the password's age. Instead a small file
//! in the data folder, `account-settings.json`, keyed by the secret's full name, holds the chosen
//! kind and any change-password link the person saved. Call [`AccountSettings::rename`] and
//! [`AccountSettings::remove`] when a secret or folder is renamed or deleted.
//!
//! **Reset links** ([`change_password_url`]): the link the person saved, else the catalog's curated
//! link for big sites, else the site's `/.well-known/change-password` (the W3C "change password
//! URL" convention, which a supporting site redirects to its own page). Nothing is fetched.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::secrets::SecretInfo;
use crate::{eq_ic, Error, Result};

const CATALOG_JSON: &str = include_str!("account_kinds.json");

/// The data-folder file holding the person's per-secret choices.
pub const SETTINGS_FILE: &str = "account-settings.json";

// ---------------------------------------------------------------------------- kinds

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AccountKind {
    Email,
    PasswordManager,
    Bank,
    CreditCard,
    Investing,
    /// A phone carrier: a SIM swap hands over every text-message code.
    Carrier,
    Government,
    Health,
    Work,
    Shopping,
    Social,
    Developer,
    Other,
}

impl AccountKind {
    /// Every kind, in the order a picker shows them.
    pub const ALL: [AccountKind; 13] = [
        AccountKind::Email,
        AccountKind::PasswordManager,
        AccountKind::Bank,
        AccountKind::CreditCard,
        AccountKind::Investing,
        AccountKind::Carrier,
        AccountKind::Government,
        AccountKind::Health,
        AccountKind::Work,
        AccountKind::Shopping,
        AccountKind::Social,
        AccountKind::Developer,
        AccountKind::Other,
    ];

    /// The stored id ("email", "credit-card").
    pub fn id(self) -> &'static str {
        match self {
            AccountKind::Email => "email",
            AccountKind::PasswordManager => "password-manager",
            AccountKind::Carrier => "carrier",
            AccountKind::Bank => "bank",
            AccountKind::CreditCard => "credit-card",
            AccountKind::Investing => "investing",
            AccountKind::Government => "government",
            AccountKind::Health => "health",
            AccountKind::Work => "work",
            AccountKind::Shopping => "shopping",
            AccountKind::Social => "social",
            AccountKind::Developer => "developer",
            AccountKind::Other => "other",
        }
    }

    /// A kind from its id (case-insensitive; "credit_card" works too).
    pub fn parse(id: &str) -> Option<AccountKind> {
        let id = id.trim().to_ascii_lowercase().replace('_', "-");
        AccountKind::ALL.into_iter().find(|k| k.id() == id)
    }

    /// The name people see.
    pub fn label(self) -> &'static str {
        match self {
            AccountKind::Email => "Email",
            AccountKind::PasswordManager => "Password manager",
            AccountKind::Carrier => "Phone carrier",
            AccountKind::Bank => "Banking",
            AccountKind::CreditCard => "Credit card",
            AccountKind::Investing => "Investing",
            AccountKind::Government => "Government and ID",
            AccountKind::Health => "Health",
            AccountKind::Work => "Work",
            AccountKind::Shopping => "Shopping",
            AccountKind::Social => "Social",
            AccountKind::Developer => "Developer",
            AccountKind::Other => "Other",
        }
    }

    /// How much harm a takeover does, 0–100. Email is highest: it resets every other password.
    pub fn weight(self) -> u32 {
        match self {
            AccountKind::Email => 100,
            AccountKind::PasswordManager => 98,
            AccountKind::Carrier => 92,
            AccountKind::Bank => 95,
            AccountKind::CreditCard => 90,
            AccountKind::Investing => 90,
            AccountKind::Government => 85,
            AccountKind::Developer => 65,
            AccountKind::Work => 60,
            AccountKind::Health => 60,
            AccountKind::Shopping => 45,
            AccountKind::Social => 40,
            AccountKind::Other => 25,
        }
    }
}

/// Where a secret's kind came from, so the app can say "we guessed from its website".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum KindSource {
    /// The person picked it.
    Chosen,
    /// From the secret's type (Credit card, Bank account…).
    Type,
    /// From its website.
    Site,
    /// From its name or folder.
    Name,
    /// Nothing matched.
    Default,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Detected {
    pub kind: AccountKind,
    pub source: KindSource,
}

// ---------------------------------------------------------------------------- the catalog

/// One well-known site in the bundled catalog.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Site {
    pub name: String,
    pub kind: AccountKind,
    /// Base domains, or a more specific host ("aws.amazon.com") that beats its base domain.
    pub domains: Vec<String>,
    /// Other names people call it ("amex", "bofa", "twitter"), for search.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    /// A curated change-password page, for sites where `/.well-known/change-password` doesn't lead
    /// there. Always https.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_password: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CatalogFile {
    sites: Vec<Site>,
    #[serde(default)]
    keywords: BTreeMap<AccountKind, Vec<String>>,
}

struct Catalog {
    sites: Vec<Site>,
    by_domain: BTreeMap<String, usize>,
    keywords: Vec<(AccountKind, Vec<String>)>,
}

fn catalog() -> &'static Catalog {
    static CATALOG: OnceLock<Catalog> = OnceLock::new();
    CATALOG.get_or_init(|| {
        let file: CatalogFile = serde_json::from_str(CATALOG_JSON).unwrap_or(CatalogFile { sites: Vec::new(), keywords: BTreeMap::new() });
        let mut by_domain = BTreeMap::new();
        for (i, s) in file.sites.iter().enumerate() {
            for d in &s.domains {
                by_domain.entry(d.to_ascii_lowercase()).or_insert(i);
            }
        }
        let keywords = file.keywords.into_iter().map(|(k, words)| (k, words.into_iter().map(|w| w.to_lowercase()).collect())).collect();
        Catalog { sites: file.sites, by_domain, keywords }
    })
}

/// The whole catalog of sites.
pub fn sites() -> &'static [Site] {
    &catalog().sites
}

/// The catalog site for a host or web address: the most specific match, from the full host down to
/// its base domain (`console.aws.amazon.com` is AWS, `www.amazon.com` is Amazon).
pub fn site_for(host_or_url: &str) -> Option<&'static Site> {
    let host = crate::doctor::host_of(host_or_url)?;
    let c = catalog();
    let mut rest = host.as_str();
    loop {
        if let Some(&i) = c.by_domain.get(rest) {
            return Some(&c.sites[i]);
        }
        rest = rest.split_once('.')?.1;
        if !rest.contains('.') && !c.by_domain.contains_key(rest) {
            return None;
        }
    }
}

/// A site's kind from its address: the catalog, else Government for `.gov`/`.mil`, else Health for
/// a MyChart portal.
pub fn kind_for_site(host_or_url: &str) -> Option<AccountKind> {
    if let Some(s) = site_for(host_or_url) {
        return Some(s.kind);
    }
    let host = crate::doctor::host_of(host_or_url)?;
    if host.ends_with(".gov") || host.ends_with(".mil") {
        return Some(AccountKind::Government);
    }
    if host.split('.').any(|l| l == "mychart") {
        return Some(AccountKind::Health);
    }
    None
}

/// A weak guess from a secret's name and folder: a catalog site's name or domain ("Personal/Chase"),
/// else a keyword ("Banking/…", "Work/…"). The leaf name counts before its folders.
pub fn kind_from_name(path: &str) -> Option<AccountKind> {
    let segments: Vec<&str> = path.rsplit('/').filter(|s| !s.trim().is_empty()).collect();
    // A site's name: the leaf (or a folder) is the site ("Chase", "Bank of America", "github.com").
    for seg in &segments {
        let squashed = squash(seg);
        if squashed.len() >= 3 {
            for s in sites() {
                let names = std::iter::once(squash(&s.name)).chain(s.domains.iter().map(|d| squash(d.split('.').next().unwrap_or(d))));
                for n in names {
                    if n.len() >= 3 && n == squashed && !GENERIC_NAMES.contains(&n.as_str()) {
                        return Some(s.kind);
                    }
                }
            }
            if let Some(k) = kind_for_site(seg).filter(|_| seg.contains('.')) {
                return Some(k);
            }
        }
    }
    // A keyword, as a whole word or phrase ("Banking", "Credit cards").
    for seg in &segments {
        let words = words(seg);
        let singular: Vec<String> = words.iter().map(|w| w.strip_suffix('s').filter(|s| s.len() >= 3).unwrap_or(w).to_string()).collect();
        let text = format!(" {} ", words.join(" "));
        let text_singular = format!(" {} ", singular.join(" "));
        for (kind, keys) in &catalog().keywords {
            for k in keys {
                let needle = format!(" {} ", words_of_keyword(k));
                if text.contains(&needle) || text_singular.contains(&needle) {
                    return Some(*kind);
                }
            }
        }
    }
    None
}

/// The catalog site a secret's name or folder names ("Personal/Chase" → Chase, "E*TRADE" → E*TRADE,
/// "Bofa" → Bank of America, "github.com" → GitHub), for suggesting a website to a login saved
/// without one. The leaf counts before its folders; everyday words ("key", "public") never match.
pub fn suggest_site(path: &str) -> Option<&'static Site> {
    for seg in path.rsplit('/').filter(|s| !s.trim().is_empty()) {
        if seg.contains('.') {
            if let Some(s) = site_for(seg.trim()) {
                return Some(s);
            }
        }
        let squashed = squash(seg);
        if squashed.len() < 3 {
            continue;
        }
        let usable = |n: &String| n.len() >= 3 && !GENERIC_NAMES.contains(&n.as_str());
        let found = sites().iter().find(|s| site_names(s).any(|n| usable(&n) && n == squashed));
        if found.is_some() {
            return found;
        }
        // A site named by some of its words ("Chase checking", "My Bank of America card"): the
        // longest run of words that is a site's name wins.
        let w = words(seg);
        let mut best: Option<(usize, &'static Site)> = None;
        for i in 0..w.len() {
            for j in (i + 1)..=w.len() {
                let run: String = w[i..j].concat();
                if run.len() < 3 || best.is_some_and(|(len, _)| run.len() <= len) {
                    continue;
                }
                if let Some(site) = sites().iter().find(|s| site_names(s).any(|n| usable(&n) && n == run)) {
                    best = Some((run.len(), site));
                }
            }
        }
        if let Some((_, site)) = best {
            return Some(site);
        }
    }
    None
}

/// The catalog sites a search word names: by name, nickname or the first part of a domain
/// ("amex", "bofa", "twitter", "chase"). Case, spaces and punctuation are ignored.
pub fn sites_named(word: &str) -> Vec<&'static Site> {
    let w = squash(word);
    if w.len() < 2 {
        return Vec::new();
    }
    sites().iter().filter(|s| site_names(s).any(|n| n == w)).collect()
}

/// A site's names, squashed: its name, its nicknames, and the first label of each domain.
pub fn site_names(s: &Site) -> impl Iterator<Item = String> + '_ {
    std::iter::once(squash(&s.name))
        .chain(s.aliases.iter().map(|a| squash(a)))
        .chain(s.domains.iter().map(|d| squash(d.split('.').next().unwrap_or(d))))
}

/// Site names that are also everyday words, so a secret called "key" or "public" isn't taken for
/// KeyBank or Public.com.
const GENERIC_NAMES: &[&str] = &["key", "public", "box", "render", "linear", "medium", "principal", "stash", "expo", "mail", "visible", "login"];

fn squash(s: &str) -> String {
    s.chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect()
}

fn words(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).map(str::to_lowercase).collect()
}

fn words_of_keyword(k: &str) -> String {
    words(k).join(" ")
}

// ---------------------------------------------------------------------------- a secret's kind

/// The kind a secret's type implies, if any.
pub fn kind_for_type(type_id: &str) -> Option<AccountKind> {
    Some(match type_id.to_ascii_lowercase().as_str() {
        "credit_card" => AccountKind::CreditCard,
        "bank_account" => AccountKind::Bank,
        "email_account" => AccountKind::Email,
        "identity" => AccountKind::Government,
        "crypto_wallet" => AccountKind::Investing,
        "api_key" | "ssh_key" | "database" => AccountKind::Developer,
        _ => return None,
    })
}

/// The secret's website: its Website field (the first address), else a passkey's site, an API
/// endpoint or admin page, else any field that holds a web address. For an email account with
/// none, its address's domain when that's a known provider (`me@gmail.com` → Google).
pub fn website(info: &SecretInfo) -> Option<String> {
    let field = |k: &str| info.fields.iter().find(|(id, _)| eq_ic(id, k)).map(|(_, v)| v.as_str()).filter(|v| !v.trim().is_empty());
    for k in ["url", "website"] {
        if let Some(v) = field(k).and_then(|v| crate::types::addresses(v).into_iter().next()) {
            return Some(v.to_string());
        }
    }
    if let Some(rp) = field("rp_id") {
        return Some(format!("https://{}", rp.trim()));
    }
    for k in ["endpoint", "admin_url"] {
        if let Some(v) = field(k).and_then(|v| crate::types::addresses(v).into_iter().next()) {
            return Some(v.to_string());
        }
    }
    let any = info.fields.values().flat_map(|v| crate::types::addresses(v)).find(|a| {
        let a = a.to_ascii_lowercase();
        a.starts_with("https://") || a.starts_with("http://")
    });
    if let Some(a) = any {
        return Some(a.to_string());
    }
    if info.type_id.as_deref().is_some_and(|t| t.eq_ignore_ascii_case("email_account")) {
        let domain = info.username.as_deref()?.rsplit_once('@')?.1.trim().to_ascii_lowercase();
        if site_for(&domain).is_some() {
            return Some(format!("https://{domain}"));
        }
    }
    None
}

/// The secret's kind without the person's choice: from its type, website, name, or Other.
pub fn detect(info: &SecretInfo) -> Detected {
    if let Some(kind) = info.type_id.as_deref().and_then(kind_for_type) {
        // An API key or database for a known site takes the site's kind only when it's more
        // specific than "developer" (a Stripe key stays developer; that's fine).
        return Detected { kind, source: KindSource::Type };
    }
    if let Some(kind) = website(info).as_deref().and_then(kind_for_site) {
        return Detected { kind, source: KindSource::Site };
    }
    if let Some(kind) = kind_from_name(&info.name) {
        return Detected { kind, source: KindSource::Name };
    }
    Detected { kind: AccountKind::Other, source: KindSource::Default }
}

/// The secret's kind: the person's choice if they made one, else [`detect`].
pub fn kind_of(info: &SecretInfo, settings: &AccountSettings) -> Detected {
    match settings.get(&info.name).and_then(|s| s.kind) {
        Some(kind) => Detected { kind, source: KindSource::Chosen },
        None => detect(info),
    }
}

// ---------------------------------------------------------------------------- reset links

/// Where to change the secret's password: the link the person saved, else the catalog's curated one
/// for its site, else the site's `/.well-known/change-password`. None when it has no website (or
/// only a local one, such as a router at 192.168.1.1).
pub fn change_password_url(info: &SecretInfo, settings: &AccountSettings) -> Option<String> {
    if let Some(url) = settings.get(&info.name).and_then(|s| s.change_url.clone()) {
        return Some(url);
    }
    let site = website(info)?;
    if let Some(url) = site_for(&site).and_then(|s| s.change_password.clone()) {
        return Some(url);
    }
    well_known_change_password(&site)
}

/// `https://<host>/.well-known/change-password` for a web address (W3C "A Well-Known URL for
/// Changing Passwords"). Keeps the host as written (with "www."); drops any path, port or user.
/// None for an IP address or a name with no dot (a device on the local network).
pub fn well_known_change_password(url: &str) -> Option<String> {
    let first = crate::types::addresses(url).into_iter().next()?;
    let rest = first.split_once("://").map(|(_, r)| r).unwrap_or(first);
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    if host.starts_with('[') {
        return None; // an IPv6 address
    }
    let host = host.split(':').next()?.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || !host.contains('.') || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    if !host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
        return None;
    }
    Some(format!("https://{host}/.well-known/change-password"))
}

/// Checks a change-password link a person types: an https:// address with a host. Returns it
/// trimmed.
pub fn check_change_url(url: &str) -> Result<String> {
    let url = url.trim();
    let lower = url.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("https://") else {
        return Err(Error::msg("Use a web address that starts with https://."));
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() || host.contains('@') || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(Error::msg("That isn't a web address."));
    }
    Ok(url.to_string())
}

// ---------------------------------------------------------------------------- the person's choices

/// What the person set for one secret.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountSetting {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<AccountKind>,
    /// Their own change-password link (https only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_url: Option<String>,
    /// The person marked it "Not important" in the password check: its findings are set aside.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub not_important: bool,
    /// The person moved its one-time code to an authenticator app (Doctor's "Remove the code"): the
    /// password check doesn't ask for a code here again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub code_elsewhere: bool,
}

impl AccountSetting {
    fn is_empty(&self) -> bool {
        self.kind.is_none() && self.change_url.is_none() && !self.not_important && !self.code_elsewhere
    }
}

/// The per-secret choices in `account-settings.json`, keyed by the secret's full name.
#[derive(Debug, Clone, Default)]
pub struct AccountSettings {
    path: PathBuf,
    entries: BTreeMap<String, AccountSetting>,
}

#[derive(Serialize, Deserialize, Default)]
struct SettingsFile {
    #[serde(default)]
    secrets: BTreeMap<String, AccountSetting>,
}

impl AccountSettings {
    /// Reads the file in a data folder (none yet: empty). A damaged file reads as empty.
    pub fn load(dir: &Path) -> Self {
        let path = dir.join(SETTINGS_FILE);
        let entries = fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str::<SettingsFile>(&t).ok())
            .map(|f| f.secrets)
            .unwrap_or_default()
            .into_iter()
            // The file syncs from other devices unsigned: a link that isn't https is dropped.
            .map(|(k, mut v)| {
                v.change_url = v.change_url.as_deref().and_then(|u| check_change_url(u).ok());
                (k, v)
            })
            .filter(|(_, v)| !v.is_empty())
            .collect();
        AccountSettings { path, entries }
    }

    /// No file: for tests and callers without a data folder.
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn get(&self, name: &str) -> Option<&AccountSetting> {
        self.entries.get(name).or_else(|| self.entries.iter().find(|(k, _)| eq_ic(k, name)).map(|(_, v)| v))
    }

    /// Every secret with a choice.
    pub fn all(&self) -> &BTreeMap<String, AccountSetting> {
        &self.entries
    }

    fn key(&self, name: &str) -> String {
        self.entries.keys().find(|k| eq_ic(k, name)).cloned().unwrap_or_else(|| name.trim().to_string())
    }

    fn update(&mut self, name: &str, f: impl FnOnce(&mut AccountSetting)) -> Result<()> {
        let key = self.key(name);
        let entry = self.entries.entry(key.clone()).or_default();
        f(entry);
        if entry.is_empty() {
            self.entries.remove(&key);
        }
        self.save()
    }

    /// Sets the secret's kind; `None` goes back to the detected one.
    pub fn set_kind(&mut self, name: &str, kind: Option<AccountKind>) -> Result<()> {
        self.update(name, |e| e.kind = kind)
    }

    /// Saves the secret's own change-password link (checked: https only); `None` or blank clears it.
    pub fn set_change_url(&mut self, name: &str, url: Option<&str>) -> Result<()> {
        let url = match url.map(str::trim).filter(|u| !u.is_empty()) {
            Some(u) => Some(check_change_url(u)?),
            None => None,
        };
        self.update(name, |e| e.change_url = url)
    }

    /// Marks the secret "Not important" for the password check, or undoes it.
    pub fn set_not_important(&mut self, name: &str, not_important: bool) -> Result<()> {
        self.update(name, |e| e.not_important = not_important)
    }

    /// Notes that the secret's one-time code lives in an authenticator app now, or undoes it.
    pub fn set_code_elsewhere(&mut self, name: &str, elsewhere: bool) -> Result<()> {
        self.update(name, |e| e.code_elsewhere = elsewhere)
    }

    /// Whether the secret's one-time code was moved to an authenticator app.
    pub fn is_code_elsewhere(&self, name: &str) -> bool {
        self.get(name).is_some_and(|s| s.code_elsewhere)
    }

    /// Whether the person marked the secret "Not important".
    pub fn is_not_important(&self, name: &str) -> bool {
        self.get(name).is_some_and(|s| s.not_important)
    }

    /// A secret or folder was renamed: moves its choices, and those of everything under a folder.
    pub fn rename(&mut self, old: &str, new: &str) -> Result<()> {
        let (old, new) = (old.trim().trim_end_matches('/'), new.trim().trim_end_matches('/'));
        let prefix = format!("{}/", old.to_lowercase());
        let moved: Vec<String> = self.entries.keys().filter(|k| eq_ic(k, old) || k.to_lowercase().starts_with(&prefix)).cloned().collect();
        if moved.is_empty() {
            return Ok(());
        }
        for k in moved {
            let v = self.entries.remove(&k).unwrap();
            let renamed = format!("{new}{}", &k[old.len()..]);
            self.entries.insert(renamed, v);
        }
        self.save()
    }

    /// A secret or folder was deleted: drops its choices (and those of everything under a folder).
    pub fn remove(&mut self, name: &str) -> Result<()> {
        let name = name.trim().trim_end_matches('/');
        let prefix = format!("{}/", name.to_lowercase());
        let before = self.entries.len();
        self.entries.retain(|k, _| !(eq_ic(k, name) || k.to_lowercase().starts_with(&prefix)));
        if self.entries.len() == before {
            return Ok(());
        }
        self.save()
    }

    /// Secrets moved, `(old, new)` full names (exact, not folders). With `keep_existing` (Doctor
    /// combining a copy into a secret that exists) a choice already on `new` stays and the old one is
    /// dropped; otherwise the moved secret's choices go with it. Returns how many entries changed.
    pub fn rename_secrets(&mut self, pairs: &[(String, String)], keep_existing: bool) -> Result<usize> {
        let mut n = 0;
        for (old, new) in pairs {
            let Some(key) = self.entries.keys().find(|k| eq_ic(k, old)).cloned() else { continue };
            let v = self.entries.remove(&key).unwrap();
            let existing = self.entries.keys().find(|k| eq_ic(k, new)).cloned();
            match existing {
                Some(_) if keep_existing => {}
                Some(e) => {
                    self.entries.remove(&e);
                    self.entries.insert(new.trim().to_string(), v);
                }
                None => drop(self.entries.insert(new.trim().to_string(), v)),
            }
            n += 1;
        }
        if n > 0 {
            self.save()?;
        }
        Ok(n)
    }

    /// One secret was deleted: drops its choices (exactly that name, not a folder).
    pub fn remove_secret(&mut self, name: &str) -> Result<bool> {
        let Some(key) = self.entries.keys().find(|k| eq_ic(k, name.trim())).cloned() else { return Ok(false) };
        self.entries.remove(&key);
        self.save()?;
        Ok(true)
    }

    /// Adds choices from a backup: a secret without one here gets the backup's; with `overwrite` the
    /// backup's replace what's here. Returns how many were added or replaced.
    pub fn merge(&mut self, entries: &BTreeMap<String, AccountSetting>, overwrite: bool) -> Result<usize> {
        let mut n = 0;
        for (name, setting) in entries.iter().filter(|(_, s)| !s.is_empty()) {
            // A link from a backup is checked like one typed in.
            let setting = AccountSetting {
                kind: setting.kind,
                change_url: setting.change_url.as_deref().and_then(|u| check_change_url(u).ok()),
                not_important: setting.not_important,
                code_elsewhere: setting.code_elsewhere,
            };
            if setting.is_empty() {
                continue;
            }
            let key = self.entries.keys().find(|k| eq_ic(k, name)).cloned();
            match key {
                Some(_) if !overwrite => continue,
                Some(k) => drop(self.entries.insert(k, setting)),
                None => drop(self.entries.insert(name.trim().to_string(), setting)),
            }
            n += 1;
        }
        if n > 0 {
            self.save()?;
        }
        Ok(n)
    }

    fn save(&self) -> Result<()> {
        if self.path.as_os_str().is_empty() {
            return Ok(()); // in memory only
        }
        let json = serde_json::to_string_pretty(&SettingsFile { secrets: self.entries.clone() }).map_err(|e| Error::msg(e.to_string()))?;
        write_atomic(&self.path, json.as_bytes())
    }
}

pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temp = path.with_extension(format!("tmp{}", std::process::id()));
    fs::write(&temp, bytes)?;
    fs::rename(&temp, path).inspect_err(|_| {
        let _ = fs::remove_file(&temp);
    })?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::secrets::StorageKind;

    pub(crate) fn info(name: &str, type_id: Option<&str>, username: Option<&str>, url: Option<&str>) -> SecretInfo {
        let mut fields = BTreeMap::new();
        if let Some(u) = url {
            fields.insert("url".to_string(), u.to_string());
        }
        SecretInfo {
            custom_fields: Vec::new(),
            tags: Vec::new(),
            name: name.into(),
            category: crate::category::parent(name).map(str::to_string),
            username: username.map(str::to_string),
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
            fields,
            egress: Vec::new(),
            commands: Vec::new(),
            policy_tampered: false,
            binary: None,
            visibility: None,
        }
    }

    #[test]
    fn catalog_parses_with_unique_domains_and_https_links() {
        let file: CatalogFile = serde_json::from_str(CATALOG_JSON).expect("account_kinds.json parses");
        assert!(file.sites.len() > 150, "{} sites", file.sites.len());
        let mut seen = std::collections::BTreeSet::new();
        for s in &file.sites {
            assert!(!s.domains.is_empty(), "{}", s.name);
            for d in &s.domains {
                assert_eq!(d, &d.to_ascii_lowercase());
                assert!(seen.insert(d.clone()), "{d} is listed twice");
            }
            if let Some(u) = &s.change_password {
                assert!(u.starts_with("https://"), "{u}");
            }
        }
        // Every kind but Other has keywords.
        for k in AccountKind::ALL.into_iter().filter(|k| *k != AccountKind::Other) {
            assert!(file.keywords.contains_key(&k), "{k:?}");
        }
    }

    #[test]
    fn suggests_a_site_from_the_name_or_folder() {
        let site = |n: &str| suggest_site(n).map(|s| s.domains[0].as_str());
        assert_eq!(site("Personal/Chase"), Some("chase.com"));
        assert_eq!(site("E*TRADE"), Some("etrade.com"));
        assert_eq!(site("Bofa"), Some("bankofamerica.com"));
        assert_eq!(site("Amex"), Some("americanexpress.com"));
        assert_eq!(site("Chase/joint checking"), Some("chase.com"), "a folder names the site");
        assert_eq!(site("Chase checking"), Some("chase.com"));
        assert_eq!(site("My Bank of America card"), Some("bankofamerica.com"), "the longest name wins");
        assert_eq!(site("Dev/github.com"), Some("github.com"));
        assert_eq!(site("Work/login"), None);
        assert_eq!(site("Banking/joint"), None);
        assert_eq!(site("Personal/key"), None, "everyday words aren't sites");
        assert_eq!(site("Wi-Fi"), None);
        assert_eq!(sites_named("twitter").first().map(|s| s.name.as_str()), Some("X"));
        assert!(sites_named("x").is_empty(), "one letter names nothing");
    }

    #[test]
    fn ids_round_trip() {
        for k in AccountKind::ALL {
            assert_eq!(AccountKind::parse(k.id()), Some(k));
            assert_eq!(serde_json::to_string(&k).unwrap(), format!("\"{}\"", k.id()));
        }
        assert_eq!(AccountKind::parse("Credit_Card"), Some(AccountKind::CreditCard));
        assert_eq!(AccountKind::parse("nope"), None);
    }

    #[test]
    fn sites_match_by_base_domain_and_the_most_specific_host() {
        assert_eq!(site_for("https://secure.chase.com/web/auth").unwrap().name, "Chase");
        assert_eq!(kind_for_site("https://www.amazon.com/gp/cart"), Some(AccountKind::Shopping));
        assert_eq!(kind_for_site("https://us-east-1.console.aws.amazon.com/"), Some(AccountKind::Developer));
        assert_eq!(kind_for_site("mail.google.com"), Some(AccountKind::Email));
        assert_eq!(kind_for_site("https://www.dmv.ca.gov/portal"), Some(AccountKind::Government));
        assert_eq!(kind_for_site("https://mychart.examplehealth.org"), Some(AccountKind::Health));
        assert_eq!(kind_for_site("https://example.com"), None);
        assert_eq!(kind_for_site("http://192.168.1.1"), None);
    }

    #[test]
    fn carriers_and_password_managers() {
        assert_eq!(kind_for_site("https://www.att.com/my/"), Some(AccountKind::Carrier));
        assert_eq!(kind_for_site("https://account.t-mobile.com"), Some(AccountKind::Carrier));
        // A more specific host beats its parent: Google Fi isn't Gmail, Proton Pass isn't Proton Mail.
        assert_eq!(kind_for_site("https://fi.google.com/account"), Some(AccountKind::Carrier));
        assert_eq!(kind_for_site("https://pass.proton.me"), Some(AccountKind::PasswordManager));
        assert_eq!(kind_for_site("https://mail.proton.me"), Some(AccountKind::Email));
        assert_eq!(kind_for_site("https://my.1password.com"), Some(AccountKind::PasswordManager));
        assert_eq!(kind_for_site("https://vault.bitwarden.com"), Some(AccountKind::PasswordManager));
        assert_eq!(kind_from_name("Personal/LastPass"), Some(AccountKind::PasswordManager));
        assert_eq!(kind_from_name("Phone carrier/main"), Some(AccountKind::Carrier));
        assert_eq!(kind_from_name("Verizon"), Some(AccountKind::Carrier));
        // Weighted just below email (password manager) and between cards and government (carrier).
        assert!(AccountKind::PasswordManager.weight() > AccountKind::Bank.weight());
        assert!(AccountKind::Carrier.weight() > AccountKind::CreditCard.weight());
        assert_eq!(AccountKind::ALL[..6], [AccountKind::Email, AccountKind::PasswordManager, AccountKind::Bank, AccountKind::CreditCard, AccountKind::Investing, AccountKind::Carrier]);
        assert_eq!(AccountKind::Carrier.label(), "Phone carrier");
        assert_eq!(AccountKind::parse("password_manager"), Some(AccountKind::PasswordManager));
    }

    #[test]
    fn choices_and_done_flags_follow_moves_and_go_with_deletes() {
        use crate::relocate::{Relocator, Request};
        let dir = crate::testing::setup();
        let store = crate::store::SecretStore::new(Some(&dir), Some(&crate::testing::prefix()));
        for n in ["bank/chase", "bank/wells"] {
            let draft = crate::secrets::SecretDraft { name: n.into(), value: zeroize::Zeroizing::new(b"pw".to_vec()), ..Default::default() };
            store.save(&draft, None).unwrap();
        }
        let mut s = AccountSettings::load(&dir);
        s.set_kind("bank/chase", Some(AccountKind::Investing)).unwrap();
        s.set_kind("bank/wells", Some(AccountKind::Work)).unwrap();
        crate::panic_plan::start(&dir, crate::panic_plan::Exposure::Vault).unwrap();
        crate::panic_plan::set_done(&dir, "bank/chase", true).unwrap();

        let r = Relocator::new(&store, &dir);
        r.apply(&r.plan(&Request::folder("bank", "money")).unwrap()).unwrap().into_result().unwrap();
        let s = AccountSettings::load(&dir);
        assert_eq!(s.get("money/chase").unwrap().kind, Some(AccountKind::Investing));
        assert!(s.get("bank/chase").is_none());
        assert!(crate::panic_plan::load(&dir).unwrap().done.contains("money/chase"));

        assert!(store.delete("money/wells").unwrap());
        assert!(AccountSettings::load(&dir).get("money/wells").is_none());
        assert!(AccountSettings::load(&dir).get("money/chase").is_some());
    }

    #[test]
    fn exact_renames_removal_merge_and_unsafe_synced_links() {
        let dir = crate::testing::setup();
        let mut s = AccountSettings::load(&dir);
        s.set_kind("a", Some(AccountKind::Bank)).unwrap();
        s.set_kind("a/b", Some(AccountKind::Work)).unwrap();
        s.set_kind("c", Some(AccountKind::Social)).unwrap();
        // Exact names only: "a/b" doesn't move with "a".
        assert_eq!(s.rename_secrets(&[("A".into(), "x".into())], false).unwrap(), 1);
        assert_eq!(s.get("x").unwrap().kind, Some(AccountKind::Bank));
        assert_eq!(s.get("a/b").unwrap().kind, Some(AccountKind::Work));
        // Combining into an existing secret keeps its own choice.
        s.rename_secrets(&[("c".into(), "x".into())], true).unwrap();
        assert_eq!(s.get("x").unwrap().kind, Some(AccountKind::Bank));
        assert!(s.get("c").is_none());
        assert!(s.remove_secret("a/b").unwrap());
        assert!(!s.remove_secret("a/b").unwrap());

        let backup: BTreeMap<String, AccountSetting> = [
            ("x".to_string(), AccountSetting { kind: Some(AccountKind::Other), change_url: None, ..Default::default() }),
            ("y".to_string(), AccountSetting { kind: None, change_url: Some("javascript:alert(1)".into()), ..Default::default() }),
            ("z".to_string(), AccountSetting { kind: Some(AccountKind::Health), change_url: Some("https://z.example/pw".into()), ..Default::default() }),
        ]
        .into();
        assert_eq!(s.merge(&backup, false).unwrap(), 1, "x is kept; y's bad link leaves nothing; z is added");
        assert_eq!(s.get("x").unwrap().kind, Some(AccountKind::Bank));
        assert!(s.get("y").is_none());
        s.merge(&backup, true).unwrap();
        assert_eq!(AccountSettings::load(&dir).get("x").unwrap().kind, Some(AccountKind::Other));

        // A file edited elsewhere (or synced in) can't smuggle in a non-https link.
        std::fs::write(dir.join(SETTINGS_FILE), r#"{"secrets":{"q":{"changeUrl":"file:///etc/passwd"},"r":{"kind":"bank","changeUrl":"http://x"}}}"#).unwrap();
        let s = AccountSettings::load(&dir);
        assert!(s.get("q").is_none());
        assert_eq!(s.get("r"), Some(&AccountSetting { kind: Some(AccountKind::Bank), change_url: None, ..Default::default() }));
    }

    #[test]
    fn kind_comes_from_type_then_site_then_name() {
        assert_eq!(detect(&info("cards/visa", Some("credit_card"), None, None)), Detected { kind: AccountKind::CreditCard, source: KindSource::Type });
        assert_eq!(detect(&info("me", Some("identity"), None, None)).kind, AccountKind::Government);
        assert_eq!(detect(&info("x", Some("login"), None, Some("https://www.fidelity.com"))), Detected { kind: AccountKind::Investing, source: KindSource::Site });
        assert_eq!(detect(&info("Personal/Chase", Some("login"), None, None)), Detected { kind: AccountKind::Bank, source: KindSource::Name });
        assert_eq!(detect(&info("Personal/Bank of America", Some("login"), None, None)).kind, AccountKind::Bank);
        assert_eq!(detect(&info("Banking/joint", Some("login"), None, None)).kind, AccountKind::Bank);
        assert_eq!(detect(&info("Credit cards/main", Some("login"), None, None)).kind, AccountKind::CreditCard);
        assert_eq!(detect(&info("misc/thing", Some("login"), None, Some("https://example.com"))), Detected { kind: AccountKind::Other, source: KindSource::Default });
        // An email account's provider comes from its address.
        assert_eq!(website(&info("mail", Some("email_account"), Some("me@gmail.com"), None)).as_deref(), Some("https://gmail.com"));
    }

    #[test]
    fn the_persons_choice_wins_and_follows_renames() {
        let dir = crate::testing::setup();
        let mut s = AccountSettings::load(&dir);
        s.set_kind("Work/portal", Some(AccountKind::Health)).unwrap();
        s.set_change_url("Work/portal", Some(" https://portal.example.com/pw ")).unwrap();
        assert!(s.set_change_url("Work/portal", Some("javascript:alert(1)")).is_err());
        let i = info("Work/portal", Some("login"), None, Some("https://portal.example.com"));
        assert_eq!(kind_of(&i, &s), Detected { kind: AccountKind::Health, source: KindSource::Chosen });
        assert_eq!(change_password_url(&i, &s).as_deref(), Some("https://portal.example.com/pw"));

        let mut again = AccountSettings::load(&dir);
        again.rename("Work", "Job").unwrap();
        let again = AccountSettings::load(&dir);
        assert!(again.get("Work/portal").is_none());
        assert_eq!(again.get("job/PORTAL").unwrap().kind, Some(AccountKind::Health));
        let mut again = again;
        again.remove("Job").unwrap();
        assert!(AccountSettings::load(&dir).all().is_empty());

        // Clearing both choices drops the entry.
        let mut s = AccountSettings::load(&dir);
        s.set_kind("a", Some(AccountKind::Work)).unwrap();
        s.set_kind("a", None).unwrap();
        assert!(s.all().is_empty());
    }

    #[test]
    fn change_password_links() {
        let none = AccountSettings::empty();
        // Curated for a big site.
        assert_eq!(
            change_password_url(&info("gh", Some("login"), None, Some("https://github.com/login")), &none).as_deref(),
            Some("https://github.com/settings/security")
        );
        // Otherwise the well-known address on the site's own host.
        assert_eq!(
            change_password_url(&info("c", Some("login"), None, Some("https://secure.chase.com/web/auth?x=1")), &none).as_deref(),
            Some("https://secure.chase.com/.well-known/change-password")
        );
        assert_eq!(well_known_change_password("http://user@www.Example.com:8080/a").as_deref(), Some("https://www.example.com/.well-known/change-password"));
        assert_eq!(well_known_change_password("example.com").as_deref(), Some("https://example.com/.well-known/change-password"));
        assert_eq!(well_known_change_password("http://192.168.1.1/admin"), None);
        assert_eq!(well_known_change_password("http://router/"), None);
        assert_eq!(well_known_change_password("https://[::1]/"), None);
        assert_eq!(change_password_url(&info("n", None, None, None), &none), None);
    }
}

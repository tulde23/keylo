//! Autofill: which logins fit the app or website asking, and the values to fill. The phone's system
//! autofill (Android's AutofillService, iOS's credential provider) asks; the person confirms it's
//! them and picks one in Keylo's own screen. Values go straight to the field, never to an agent.

use std::collections::BTreeMap;

use keylo_core::types::{self, FieldKind as CoreKind};
use zeroize::Zeroizing;

use crate::{ensure_unlocked, find_type, KeyloError, Result, SecretSummary, Vault};

/// A login that fits the request, and why.
#[derive(Debug, Clone, uniffi::Record)]
pub struct AutofillMatch {
    pub summary: SecretSummary,
    /// What matched, in words: "github.com", "You chose it for this app".
    pub reason: String,
}

/// What to fill. Either can be missing (a secret with only a password).
#[derive(Debug, Clone, uniffi::Record)]
pub struct AutofillValues {
    pub username: Option<String>,
    pub password: Option<String>,
}

/// A login as the phone's autofill service sees it while Keylo is locked: enough to offer it by
/// name under a form, never its password. See [`Vault::autofill_index`].
#[derive(Debug, Clone, uniffi::Record)]
pub struct AutofillIndexLogin {
    pub name: String,
    pub title: String,
    pub username: Option<String>,
    /// The hosts of its web addresses ("github.com"), without "www.".
    pub hosts: Vec<String>,
    /// The Android apps it's for (its androidapp:// addresses), lowercase.
    pub apps: Vec<String>,
    /// The sites of `hosts` ("gist.github.com" → "github.com"), by the Public Suffix List, so the
    /// phone groups a site's addresses the way [`Vault::autofill_matches`] does without its own copy.
    pub sites: Vec<String>,
    /// Other sites that share a login with `sites` (keylo_core::related: "live.com" for a
    /// microsoft.com login). Offered there below logins saved for the site itself; iOS registers each.
    pub related: Vec<String>,
}

/// An Android app whose package doesn't read as its website ("com.infonow.bofa" →
/// "bankofamerica.com"), from keylo_core::related. Still only a possible match: any app can take a
/// package name.
#[derive(Debug, Clone, uniffi::Record)]
pub struct AutofillKnownApp {
    pub package: String,
    pub site: String,
}

/// The logins the person picked for an app or site, newest first. `key` is "web:<site>" or
/// "app:<package>#<certificate>", as [`Vault::autofill_remember`] keeps them.
#[derive(Debug, Clone, uniffi::Record)]
pub struct AutofillIndexPick {
    pub key: String,
    pub names: Vec<String>,
}

/// One field of a Web profile: its id ("full_name", "postal_code"…) and value.
#[derive(Debug, Clone, uniffi::Record)]
pub struct AutofillProfileValue {
    pub field: String,
    pub value: String,
}

/// A Web profile, for address and contact forms. Its fields are plain Text (readable without
/// unlocking), so the phone fills them without asking. The private notes are never included.
#[derive(Debug, Clone, uniffi::Record)]
pub struct AutofillIndexProfile {
    pub name: String,
    pub title: String,
    pub values: Vec<AutofillProfileValue>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AutofillIndex {
    pub logins: Vec<AutofillIndexLogin>,
    pub picks: Vec<AutofillIndexPick>,
    pub profiles: Vec<AutofillIndexProfile>,
    /// Apps whose package doesn't read as their site, for the guess from an app's package.
    pub known_apps: Vec<AutofillKnownApp>,
}

/// A card the fill screen lists: the secret, and enough to tell cards apart ("Visa", "4242").
#[derive(Debug, Clone, uniffi::Record)]
pub struct AutofillCardChoice {
    pub summary: SecretSummary,
    pub brand: Option<String>,
    pub last4: Option<String>,
}

/// What to fill into a payment form. The expiry is split so each form gets its own shape: "MM" and
/// "YYYY" here, written as "MM/YY", "MMYY" or separate fields by the phone.
#[derive(Debug, Clone, uniffi::Record)]
pub struct AutofillCard {
    /// Digits only.
    pub number: String,
    pub cardholder: Option<String>,
    pub expiry_month: Option<String>,
    pub expiry_year: Option<String>,
    pub security_code: Option<String>,
}

/// The type autofill fills into payment forms.
pub const CARD_TYPE: &str = "credit_card";

fn is_card(type_id: Option<&str>) -> bool {
    type_id.is_some_and(|t| t.eq_ignore_ascii_case(CARD_TYPE))
}

/// A card's expiry as written ("04/27", "4/2027", "04-27", "0427") as ("04", "2027").
pub(crate) fn split_expiry(text: &str) -> Option<(String, String)> {
    let digits: Vec<&str> = text.split(|c: char| !c.is_ascii_digit()).filter(|p| !p.is_empty()).collect();
    let (m, y) = match digits.as_slice() {
        [m, y] => (m.to_string(), y.to_string()),
        [all] if all.len() == 4 || all.len() == 6 => (all[..2].to_string(), all[2..].to_string()),
        _ => return None,
    };
    let month: u32 = m.parse().ok()?;
    if !(1..=12).contains(&month) {
        return None;
    }
    let year = match y.len() {
        2 => format!("20{y}"),
        4 => y,
        _ => return None,
    };
    Some((format!("{month:02}"), year))
}

/// The type of contact and address details that fill forms without unlocking.
pub const PROFILE_TYPE: &str = "web_profile";

/// The types autofill offers and fills: a Login, and a Password (a website's password without a
/// username). API keys, databases, Wi-Fi, cards and the rest have passwords too, but they don't
/// belong in a sign-in form, so they're never offered there, searched for, or filled.
pub const FILLABLE_TYPES: &[&str] = &["login", "password"];

pub(crate) fn fillable(type_id: Option<&str>) -> bool {
    type_id.is_some_and(|t| FILLABLE_TYPES.iter().any(|f| f.eq_ignore_ascii_case(t)))
}

/// How well a login fits: lower is better.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Fit {
    Chosen,
    Exact,
    Site,
    /// A site that shares its login (keylo_core::related).
    Related,
    Guess,
}

/// The site a host belongs to (see [`keylo_core::sites::site_of`]): "www.github.com" → "github.com",
/// "you.github.io" stays "you.github.io". Shared with the browser extension and Doctor.
pub(crate) fn site_of(host: &str) -> String {
    keylo_core::sites::site_of(host)
}

pub(crate) fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?.split(':').next()?;
    let host = host.trim().trim_start_matches("www.").to_lowercase();
    // A dotted name, or localhost (a site under development).
    (!host.is_empty() && (host.contains('.') || host == "localhost")).then_some(host)
}

/// An app's likely website from its package: a known app's site ("com.infonow.bofa" →
/// "bankofamerica.com", keylo_core::related::APP_SITES), else read from the package
/// ("com.github.android" → "github.com"). Only a guess, and any app can take any package name it
/// likes ("com.paypal.anything"), so it ranks last and is shown as a possible match to check, never
/// as the site.
pub(crate) fn site_from_package(package: &str) -> Option<String> {
    if let Some(site) = keylo_core::related::app_site(package) {
        return Some(site.to_string());
    }
    let parts: Vec<&str> = package.split('.').collect();
    let tlds = ["com", "org", "net", "io", "dev", "app", "co", "me", "ai", "uk", "de", "fr", "us", "ca", "au"];
    (parts.len() >= 2 && tlds.contains(&parts[0]) && parts[1].len() > 1).then(|| format!("{}.{}", parts[1], parts[0]))
}

/// Where a choice is remembered: "web:<site>" for a website (the phone passes a domain only from a
/// browser it verified), else "app:<package>#<certificate>", the app's package and the SHA-256 of
/// its signing certificate (base64url). Without the certificate there's no key: a package name alone
/// can be taken by any app.
fn key(domain: Option<&str>, package: Option<&str>, cert: Option<&str>) -> Option<String> {
    let cert = cert.map(str::trim).filter(|c| !c.is_empty());
    match (domain.and_then(host_of), package.map(str::trim).filter(|p| !p.is_empty()), cert) {
        (Some(d), _, _) => Some(format!("web:{}", site_of(&d))),
        (None, Some(p), Some(c)) => Some(format!("app:{}#{c}", p.to_lowercase())),
        _ => None,
    }
}

#[uniffi::export]
impl Vault {
    /// The logins that fit an app (`app_id`: its Android package; `app_cert`: the SHA-256 of its
    /// signing certificate, base64url) or website (`domain`, only from a browser the phone verified),
    /// best first: ones the person picked for it before, then the same address, the same site, and a
    /// guess from the app's name (a possible match to check). Only Logins and Passwords
    /// ([`FILLABLE_TYPES`]).
    pub fn autofill_matches(&self, domain: Option<String>, app_id: Option<String>, app_cert: Option<String>) -> Result<Vec<AutofillMatch>> {
        ensure_unlocked()?;
        let types = self.catalog().all()?;
        let secrets = self.store.list()?;
        let host = domain.as_deref().and_then(host_of);
        // `app_id`, not `package`: that's a reserved word in the generated JavaScript.
        let package = app_id.filter(|p| !p.trim().is_empty()).map(|p| p.trim().to_lowercase());
        let guess = if host.is_none() { package.as_deref().and_then(site_from_package) } else { None };
        let chosen: Vec<String> = key(domain.as_deref(), package.as_deref(), app_cert.as_deref()).and_then(|k| self.lists().autofill.get(&k).cloned()).unwrap_or_default();

        let mut found: Vec<(Fit, usize, String, SecretSummary)> = Vec::new();
        for s in &secrets {
            if !fillable(s.type_id.as_deref()) {
                continue;
            }
            let Some(t) = find_type(&types, s.type_id.as_deref()) else { continue };
            let urls: Vec<&str> = t.fields.iter().filter(|f| f.kind == CoreKind::Url).filter_map(|f| s.fields.get(&f.id)).flat_map(|v| keylo_core::types::addresses(v)).collect();
            let picked = chosen.iter().position(|c| keylo_core::eq_ic(c, &s.name));
            let fit = if picked.is_some() {
                Some((Fit::Chosen, "You chose it here before".to_string()))
            } else {
                // The best fit among its websites: an exact address on any of them beats a site match.
                urls.iter().filter_map(|u| {
                    if let (Some(p), Some(app)) = (&package, u.strip_prefix("androidapp://")) {
                        if keylo_core::eq_ic(app.trim_end_matches('/'), p) {
                            return Some((Fit::Exact, "This app".to_string()));
                        }
                    }
                    let h = host_of(u)?;
                    if let Some(want) = &host {
                        if &h == want {
                            return Some((Fit::Exact, h));
                        }
                        if site_of(&h) == site_of(want) {
                            return Some((Fit::Site, site_of(&h)));
                        }
                        // Only an https address shares its login with a related site.
                        if !u.trim().to_ascii_lowercase().starts_with("http://") && keylo_core::related::are_related(&h, want) {
                            return Some((Fit::Related, format!("Shares a login with {}", site_of(&h))));
                        }
                    }
                    if let Some(g) = &guess {
                        if site_of(&h) == *g || keylo_core::related::are_related(&h, g) {
                            return Some((Fit::Guess, format!("Possible match for {g}: check it's the real app")));
                        }
                    }
                    None
                })
                .min_by_key(|(fit, _)| *fit)
            };
            if let Some((fit, reason)) = fit {
                found.push((fit, picked.unwrap_or(0), reason, self.summary(s, &types)));
            }
        }
        // The person's own picks in the order they made them (newest first), the rest by name.
        found.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then_with(|| a.3.title.to_lowercase().cmp(&b.3.title.to_lowercase())));
        Ok(found.into_iter().map(|(_, _, reason, summary)| AutofillMatch { summary, reason }).collect())
    }

    /// What the phone's autofill service needs to offer logins by name under a form while Keylo is
    /// locked: each login with a web or app address (or one picked before), and the picks. No
    /// passwords, and no app-only secrets (the suggestions are drawn by the other app; they still
    /// show in Keylo's own fill screen). The app keeps it encrypted with a device key that needs no fingerprint, and the
    /// service matches it the way [`Vault::autofill_matches`] does (AutofillIndex.kt).
    pub fn autofill_index(&self) -> Result<AutofillIndex> {
        ensure_unlocked()?;
        let types = self.catalog().all()?;
        let picks: Vec<AutofillIndexPick> = self.lists().autofill.into_iter().map(|(key, names)| AutofillIndexPick { key, names }).collect();
        let mut logins = Vec::new();
        let mut profiles = Vec::new();
        for s in &self.store.list()? {
            if s.type_id.as_deref().is_some_and(|t| t.eq_ignore_ascii_case(PROFILE_TYPE)) {
                let Some(t) = find_type(&types, s.type_id.as_deref()) else { continue };
                let summary = self.summary(s, &types);
                if summary.app_only.is_some() {
                    continue;
                }
                // Only the plain Text fields: never a secret one (the notes).
                let values: Vec<AutofillProfileValue> = t
                    .fields
                    .iter()
                    .filter(|f| f.kind == CoreKind::Text)
                    .filter_map(|f| s.fields.get(&f.id).filter(|v| !v.trim().is_empty()).map(|v| AutofillProfileValue { field: f.id.clone(), value: v.trim().to_string() }))
                    .collect();
                if !values.is_empty() {
                    profiles.push(AutofillIndexProfile { name: summary.name, title: summary.title, values });
                }
                continue;
            }
            if !fillable(s.type_id.as_deref()) {
                continue;
            }
            let Some(t) = find_type(&types, s.type_id.as_deref()) else { continue };
            let urls: Vec<&str> = t.fields.iter().filter(|f| f.kind == CoreKind::Url).filter_map(|f| s.fields.get(&f.id)).flat_map(|v| keylo_core::types::addresses(v)).collect();
            let apps: Vec<String> = urls.iter().filter_map(|u| u.strip_prefix("androidapp://")).map(|a| a.trim_end_matches('/').trim().to_lowercase()).filter(|a| !a.is_empty()).collect();
            let hosts: Vec<String> = urls.iter().filter(|u| !u.starts_with("androidapp://")).filter_map(|u| host_of(u)).collect();
            let mut sites: Vec<String> = Vec::new();
            for site in hosts.iter().map(|h| site_of(h)) {
                if !sites.contains(&site) {
                    sites.push(site);
                }
            }
            // The sites that share their login, from https addresses only.
            let mut related: Vec<String> = Vec::new();
            for u in urls.iter().filter(|u| !u.trim().to_ascii_lowercase().starts_with("http://")) {
                let Some(h) = host_of(u) else { continue };
                for r in keylo_core::related::related_sites(&h) {
                    if !sites.iter().any(|s| s == r) && !related.iter().any(|x| x == r) {
                        related.push(r.to_string());
                    }
                }
            }
            let picked = picks.iter().any(|p| p.names.iter().any(|n| keylo_core::eq_ic(n, &s.name)));
            if hosts.is_empty() && apps.is_empty() && !picked {
                continue;
            }
            let summary = self.summary(s, &types);
            // App-only secrets show only inside Keylo; these suggestions are drawn in the other app.
            if summary.app_only.is_some() {
                continue;
            }
            logins.push(AutofillIndexLogin { name: summary.name, title: summary.title, username: summary.username, hosts, apps, sites, related });
        }
        let known_apps = keylo_core::related::APP_SITES.iter().map(|(package, site)| AutofillKnownApp { package: package.to_string(), site: site.to_string() }).collect();
        Ok(AutofillIndex { logins, picks, profiles, known_apps })
    }

    /// Remembers that the person filled `name` into this app (its package and signing certificate)
    /// or site, so it's offered first next time.
    pub fn autofill_remember(&self, name: String, domain: Option<String>, app_id: Option<String>, app_cert: Option<String>) -> Result<()> {
        ensure_unlocked()?;
        let Some(k) = key(domain.as_deref(), app_id.as_deref(), app_cert.as_deref()) else { return Ok(()) };
        let mut lists = self.lists();
        let names = lists.autofill.entry(k).or_default();
        names.retain(|n| !keylo_core::eq_ic(n, &name));
        names.insert(0, name);
        names.truncate(5);
        // Keep the file small: at most 200 apps and sites.
        if lists.autofill.len() > 200 {
            let first = lists.autofill.keys().next().cloned();
            if let Some(f) = first {
                lists.autofill.remove(&f);
            }
        }
        self.save_lists(&lists)
    }

    /// Logins and Passwords matching every word of `query`, for the fill screen's search: the same
    /// search as the app's list, limited to [`FILLABLE_TYPES`].
    pub fn autofill_search(&self, query: String) -> Result<Vec<SecretSummary>> {
        Ok(self.search(Some(query), None)?.into_iter().filter(|s| fillable(s.type_id.as_deref())).collect())
    }

    /// When nothing fits the app or site: the logins closest to it by name, best first, at most 10,
    /// for the fill screen to offer instead of an empty list. Searched for (Keylo's forgiving
    /// search) by the site's name ("chase" for secure.chase.com, "Chase" from the catalog, the company
    /// that shares its login) and the app's name as the phone shows it (`app_label`). Only Logins
    /// and Passwords; nothing is filled until the person picks one.
    pub fn autofill_closest(&self, domain: Option<String>, app_id: Option<String>, app_label: Option<String>) -> Result<Vec<SecretSummary>> {
        ensure_unlocked()?;
        let mut words: Vec<String> = Vec::new();
        let host = domain.as_deref().and_then(host_of);
        // An app's own name first (a website's name is sure; an app's site is only a guess).
        if host.is_none() {
            if let Some(label) = app_label.map(|l| l.trim().to_string()).filter(|l| !l.is_empty()) {
                // The whole name, then each word of it that says something ("Chase" of "Chase Mobile").
                const EMPTY: &[&str] = &["app", "apps", "mobile", "the", "and", "for", "online", "login", "sign", "account", "my"];
                let parts: Vec<String> = label.split_whitespace().map(str::to_string).filter(|w| !EMPTY.iter().any(|e| keylo_core::eq_ic(e, w))).collect();
                words.push(label.clone());
                words.extend(parts.into_iter().filter(|p| *p != label));
            }
        }
        let site = host.clone().or_else(|| app_id.as_deref().and_then(site_from_package)).map(|h| site_of(&h));
        if let Some(site) = &site {
            if let Some(c) = keylo_core::account_kind::site_for(site) {
                words.push(c.name.clone());
            }
            if let Some(g) = keylo_core::related::group_of(site) {
                words.push(g.name.to_string());
            }
            // The site's own name: "chase" from chase.com, "bankofamerica" from bankofamerica.com.
            if let Some(label) = site.split('.').next() {
                words.push(label.to_string());
            }
        }
        let mut out: Vec<SecretSummary> = Vec::new();
        for w in words.iter().filter(|w| keylo_core::search::fold(w).chars().count() >= 3) {
            for s in self.autofill_search(w.clone())? {
                if !out.iter().any(|o| keylo_core::eq_ic(&o.name, &s.name)) {
                    out.push(s);
                }
            }
            if out.len() >= 10 {
                break;
            }
        }
        out.truncate(10);
        Ok(out)
    }

    /// Saves the website (`domain`, only from a browser the phone verified) or the app (`app_id`) to
    /// a login the person picked from the closest matches, so it fits there next time. Its other
    /// addresses stay. Only Logins and Passwords.
    pub fn autofill_add_site(&self, name: String, domain: Option<String>, app_id: Option<String>) -> Result<SecretSummary> {
        ensure_unlocked()?;
        let url = match (domain.as_deref().and_then(host_of), app_id.map(|a| a.trim().to_lowercase()).filter(|a| !a.is_empty())) {
            (Some(h), _) => format!("https://{h}"),
            (None, Some(app)) => format!("androidapp://{app}"),
            (None, None) => return Err(KeyloError::Failed { message: "There's no website or app to save.".into() }),
        };
        let info = keylo_core::doctor::add_website(&self.store, &self.catalog(), &name, &url)?;
        let types = self.catalog().all()?;
        Ok(self.summary(&info, &types))
    }

    /// The username and password to fill from a Login or Password: its first username and password
    /// fields. Any other type is refused. The app asks the person to confirm it's them first.
    pub fn autofill_values(&self, name: String) -> Result<AutofillValues> {
        ensure_unlocked()?;
        let secret = self.store.get(&name)?;
        if !fillable(secret.info.type_id.as_deref()) {
            return Err(KeyloError::Failed { message: format!("Only logins and passwords can be filled into a form, and '{name}' is neither.") });
        }
        let types = self.catalog().all()?;
        let t = find_type(&types, secret.info.type_id.as_deref()).ok_or_else(|| KeyloError::NotFound { message: format!("'{name}' has no type to fill from.") })?;
        let values: BTreeMap<String, String> = types::read_fields(&t, &secret.info, &secret.value, false).into_iter().collect();
        let pick = |kind: CoreKind| t.fields.iter().filter(|f| f.kind == kind).find_map(|f| values.get(&f.id).filter(|v| !v.is_empty()).cloned());
        let password = pick(CoreKind::Password).map(Zeroizing::new);
        self.note_read("fill", &name);
        Ok(AutofillValues { username: pick(CoreKind::Username).or_else(|| secret.info.username.clone()), password: password.map(|p| p.to_string()) })
    }

    /// The cards to choose from in the fill screen, matching every word of `query` when there is one,
    /// by name. Each with its brand and last four digits (read from the card: Keylo is unlocked).
    pub fn autofill_cards(&self, query: Option<String>) -> Result<Vec<AutofillCardChoice>> {
        ensure_unlocked()?;
        let types = self.catalog().all()?;
        let Some(t) = find_type(&types, Some(CARD_TYPE)) else { return Ok(vec![]) };
        let mut found = Vec::new();
        for s in self.search(query.filter(|q| !q.trim().is_empty()), None)?.into_iter().filter(|s| is_card(s.type_id.as_deref())) {
            let secret = self.store.get(&s.name)?;
            let values = types::read_fields(&t, &secret.info, &secret.value, false);
            let digits: String = values.get("number").map(|n| n.chars().filter(char::is_ascii_digit).collect()).unwrap_or_default();
            let last4 = (digits.len() >= 4).then(|| digits[digits.len() - 4..].to_string());
            let brand = values.get("brand").map(|b| b.trim().to_string()).filter(|b| !b.is_empty());
            found.push(AutofillCardChoice { summary: s, brand, last4 });
        }
        Ok(found)
    }

    /// The details to fill from a Credit card. Any other type is refused. The app asks the person to
    /// confirm it's them first.
    pub fn autofill_card(&self, name: String) -> Result<AutofillCard> {
        ensure_unlocked()?;
        let secret = self.store.get(&name)?;
        if !is_card(secret.info.type_id.as_deref()) {
            return Err(KeyloError::Failed { message: format!("'{name}' isn't a card.") });
        }
        let types = self.catalog().all()?;
        let t = find_type(&types, Some(CARD_TYPE)).ok_or_else(|| KeyloError::NotFound { message: "Keylo is missing its Credit card type.".into() })?;
        let values = types::read_fields(&t, &secret.info, &secret.value, false);
        let get = |k: &str| values.get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let number: String = get("number").unwrap_or_default().chars().filter(char::is_ascii_digit).collect();
        if number.is_empty() {
            return Err(KeyloError::Failed { message: format!("'{name}' has no card number to fill.") });
        }
        let expiry = get("expiry").as_deref().and_then(split_expiry);
        self.note_read("fill", &name);
        Ok(AutofillCard {
            number,
            cardholder: get("cardholder").or_else(|| secret.info.username.clone()),
            expiry_month: expiry.as_ref().map(|e| e.0.clone()),
            expiry_year: expiry.map(|e| e.1),
            security_code: get("cvv"),
        })
    }

    /// Saves a login the phone offered to keep after the person signed in somewhere. Adds a Login
    /// (in `folder`, if given) named after the site or app; an existing name gets " 2", " 3"….
    #[allow(clippy::too_many_arguments)]
    pub fn autofill_save(
        &self,
        title: String,
        username: Option<String>,
        password: String,
        domain: Option<String>,
        app_id: Option<String>,
        app_cert: Option<String>,
        folder: Option<String>,
    ) -> Result<SecretSummary> {
        ensure_unlocked()?;
        if password.is_empty() {
            return Err(KeyloError::Failed { message: "There's no password to save.".into() });
        }
        let url = domain.as_deref().and_then(host_of).map(|h| format!("https://{h}")).or_else(|| app_id.as_ref().map(|p| format!("androidapp://{p}")));
        let mut fields = std::collections::HashMap::from([("password".to_string(), password)]);
        if let Some(u) = username.filter(|u| !u.is_empty()) {
            fields.insert("username".into(), u);
        }
        if let Some(u) = url {
            fields.insert("url".into(), u);
        }
        let folder = folder.map(|f| f.trim().to_string()).filter(|f| !f.is_empty());
        let base = {
            let t = title.trim();
            if t.is_empty() { "Login".to_string() } else { t.replace('/', "-") }
        };
        let taken: Vec<String> = self.store.list()?.into_iter().map(|s| s.name.to_lowercase()).collect();
        let full = |n: &str| match &folder {
            Some(f) => format!("{f}/{n}").to_lowercase(),
            None => n.to_lowercase(),
        };
        let mut name = base.clone();
        let mut i = 2;
        while taken.contains(&full(&name)) {
            name = format!("{base} {i}");
            i += 1;
        }
        let summary = self.add(crate::SecretInput { name, folder, type_id: Some("login".into()), fields, notes: None })?;
        let _ = self.autofill_remember(summary.name.clone(), domain, app_id, app_cert);
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_dates_read_every_common_way() {
        let e = |s: &str| split_expiry(s);
        assert_eq!(e("04/27"), Some(("04".into(), "2027".into())));
        assert_eq!(e("4/2027"), Some(("04".into(), "2027".into())));
        assert_eq!(e("04-27"), Some(("04".into(), "2027".into())));
        assert_eq!(e("0427"), Some(("04".into(), "2027".into())));
        assert_eq!(e("12 / 2030"), Some(("12".into(), "2030".into())));
        assert_eq!(e("13/27"), None);
        assert_eq!(e("soon"), None);
    }

    #[test]
    fn sites_group_subdomains() {
        assert_eq!(site_of("accounts.google.com"), "google.com");
        assert_eq!(site_of("github.com"), "github.com");
        assert_eq!(site_of("login.bank.co.uk"), "bank.co.uk");
        assert_eq!(site_of("192.168.1.10"), "192.168.1.10");
        assert_eq!(host_of("https://www.GitHub.com/login?x=1").as_deref(), Some("github.com"));
        assert_eq!(host_of("http://localhost:8099/login.html").as_deref(), Some("localhost"));
        assert_eq!(site_of("localhost"), "localhost");
        assert_eq!(host_of("notes"), None, "a bare word isn't a website");
        assert_eq!(host_of("androidapp://com.foo"), Some("com.foo".into()), "a package looks like a host; matching checks the scheme first");
        assert_eq!(site_from_package("com.github.android").as_deref(), Some("github.com"));
        assert_eq!(site_from_package("org.mozilla.firefox").as_deref(), Some("mozilla.org"));
        assert_eq!(site_from_package("github"), None);
    }

    /// The attack: a page on someone's github.io (or any shared host) was the "same site" as every
    /// other page there, so Keylo offered their login. The Public Suffix List, private section
    /// included, keeps each owner's site apart.
    #[test]
    fn shared_hosts_are_separate_sites() {
        for (host, site) in [
            ("evil.github.io", "evil.github.io"),
            ("victim.github.io", "victim.github.io"),
            ("docs.victim.github.io", "victim.github.io"),
            ("app.vercel.app", "app.vercel.app"),
            ("myapp.herokuapp.com", "myapp.herokuapp.com"),
            ("someone.blogspot.com", "someone.blogspot.com"),
            ("bucket.s3.amazonaws.com", "bucket.s3.amazonaws.com"),
            ("www.bbc.co.uk", "bbc.co.uk"),
            ("shop.example.com.au", "example.com.au"),
            ("github.io", "github.io"),
        ] {
            assert_eq!(site_of(host), site, "{host}");
        }
        assert_ne!(site_of("evil.github.io"), site_of("victim.github.io"));
        assert_ne!(site_of("a.herokuapp.com"), site_of("b.herokuapp.com"));
    }

    #[test]
    fn keys_prefer_the_website() {
        assert_eq!(key(Some("m.facebook.com"), Some("com.android.chrome"), None).as_deref(), Some("web:facebook.com"));
        assert_eq!(key(None, Some("com.Foo.App"), Some("q1w2")).as_deref(), Some("app:com.foo.app#q1w2"));
        // A package name alone isn't the app: any app can take it.
        assert_eq!(key(None, Some("com.foo.app"), None), None);
        assert_eq!(key(None, None, None), None);
    }
}

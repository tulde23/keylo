//! Autofill: which logins fit the app or website asking, and the values to fill. The phone's system
//! autofill (Android's AutofillService, iOS's credential provider) asks; the person confirms it's
//! them and picks one in Keylo's own screen. Values go straight to the field, never to an agent.

use std::collections::BTreeMap;

use keylo_core::types::{self, FieldKind as CoreKind};
use zeroize::Zeroizing;

use crate::{ensure_unlocked, find_type, KeyloError, Result, SecretSummary, Vault, PLAIN_FIELD};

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

/// How well a login fits: lower is better.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Fit {
    Chosen,
    Exact,
    Site,
    Guess,
}

/// "www.github.com" → "github.com"; "app.example.co.uk" → "example.co.uk". Good enough to group a
/// site's subdomains; a short list of two-part endings stands in for the public suffix list.
pub(crate) fn site_of(host: &str) -> String {
    let host = host.trim().trim_end_matches('.').to_lowercase();
    let labels: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() <= 2 {
        return labels.join(".");
    }
    let n = labels.len();
    let second = labels[n - 2];
    let take = if labels[n - 1].len() == 2 && ["co", "com", "org", "net", "ac", "gov", "edu", "ne", "or"].contains(&second) { 3 } else { 2 };
    labels[n - take..].join(".")
}

pub(crate) fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?.split(':').next()?;
    let host = host.trim().trim_start_matches("www.").to_lowercase();
    (!host.is_empty() && host.contains('.')).then_some(host)
}

/// An app's likely website from its package: "com.github.android" → "github.com". Only a guess,
/// so it ranks last.
pub(crate) fn site_from_package(package: &str) -> Option<String> {
    let parts: Vec<&str> = package.split('.').collect();
    let tlds = ["com", "org", "net", "io", "dev", "app", "co", "me", "ai", "uk", "de", "fr", "us", "ca", "au"];
    (parts.len() >= 2 && tlds.contains(&parts[0]) && parts[1].len() > 1).then(|| format!("{}.{}", parts[1], parts[0]))
}

fn key(domain: Option<&str>, package: Option<&str>) -> Option<String> {
    match (domain.and_then(host_of), package.filter(|p| !p.trim().is_empty())) {
        (Some(d), _) => Some(format!("web:{}", site_of(&d))),
        (None, Some(p)) => Some(format!("app:{}", p.trim().to_lowercase())),
        _ => None,
    }
}

#[uniffi::export]
impl Vault {
    /// The logins that fit an app (`app_id`: its Android package) or website (`domain`), best first: ones the
    /// person picked for it before, then the same address, the same site, and a guess from the app's
    /// name. Only secrets with a password field.
    pub fn autofill_matches(&self, domain: Option<String>, app_id: Option<String>) -> Result<Vec<AutofillMatch>> {
        ensure_unlocked()?;
        let types = self.catalog().all()?;
        let secrets = self.store.list()?;
        let host = domain.as_deref().and_then(host_of);
        // `app_id`, not `package`: that's a reserved word in the generated JavaScript.
        let package = app_id.filter(|p| !p.trim().is_empty()).map(|p| p.trim().to_lowercase());
        let guess = if host.is_none() { package.as_deref().and_then(site_from_package) } else { None };
        let chosen: Vec<String> = key(domain.as_deref(), package.as_deref()).and_then(|k| self.lists().autofill.get(&k).cloned()).unwrap_or_default();

        let mut found: Vec<(Fit, usize, String, SecretSummary)> = Vec::new();
        for s in &secrets {
            let Some(t) = find_type(&types, s.type_id.as_deref()) else { continue };
            if !t.fields.iter().any(|f| f.kind == CoreKind::Password) {
                continue;
            }
            let urls: Vec<&String> = t.fields.iter().filter(|f| f.kind == CoreKind::Url).filter_map(|f| s.fields.get(&f.id)).collect();
            let picked = chosen.iter().position(|c| keylo_core::eq_ic(c, &s.name));
            let fit = if picked.is_some() {
                Some((Fit::Chosen, "You chose it here before".to_string()))
            } else {
                urls.iter().find_map(|u| {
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
                    }
                    if let Some(g) = &guess {
                        if site_of(&h) == *g {
                            return Some((Fit::Guess, g.clone()));
                        }
                    }
                    None
                })
            };
            if let Some((fit, reason)) = fit {
                found.push((fit, picked.unwrap_or(0), reason, self.summary(s, &types)));
            }
        }
        // The person's own picks in the order they made them (newest first), the rest by name.
        found.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then_with(|| a.3.title.to_lowercase().cmp(&b.3.title.to_lowercase())));
        Ok(found.into_iter().map(|(_, _, reason, summary)| AutofillMatch { summary, reason }).collect())
    }

    /// Remembers that the person filled `name` into this app or site, so it's offered first next time.
    pub fn autofill_remember(&self, name: String, domain: Option<String>, app_id: Option<String>) -> Result<()> {
        ensure_unlocked()?;
        let Some(k) = key(domain.as_deref(), app_id.as_deref()) else { return Ok(()) };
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

    /// The username and password to fill from a secret: its first username and password fields (a
    /// one-value secret's value is the password). The app asks the person to confirm it's them first.
    pub fn autofill_values(&self, name: String) -> Result<AutofillValues> {
        ensure_unlocked()?;
        let secret = self.store.get(&name)?;
        let types = self.catalog().all()?;
        match find_type(&types, secret.info.type_id.as_deref()) {
            Some(t) => {
                let values: BTreeMap<String, String> = types::read_fields(&t, &secret.info, &secret.value, false).into_iter().collect();
                let pick = |kind: CoreKind| t.fields.iter().filter(|f| f.kind == kind).find_map(|f| values.get(&f.id).filter(|v| !v.is_empty()).cloned());
                Ok(AutofillValues { username: pick(CoreKind::Username).or_else(|| secret.info.username.clone()), password: pick(CoreKind::Password) })
            }
            None => {
                let value = Zeroizing::new(types::decode_text(&secret.value).ok_or_else(|| KeyloError::NotFound { message: format!("'{name}' has no {PLAIN_FIELD} to fill.") })?);
                Ok(AutofillValues { username: secret.info.username.clone(), password: Some(value.to_string()) })
            }
        }
    }

    /// Saves a login the phone offered to keep after the person signed in somewhere. Adds a Login
    /// (in `folder`, if given) named after the site or app; an existing name gets " 2", " 3"….
    pub fn autofill_save(&self, title: String, username: Option<String>, password: String, domain: Option<String>, app_id: Option<String>, folder: Option<String>) -> Result<SecretSummary> {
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
        let _ = self.autofill_remember(summary.name.clone(), domain, app_id);
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sites_group_subdomains() {
        assert_eq!(site_of("accounts.google.com"), "google.com");
        assert_eq!(site_of("github.com"), "github.com");
        assert_eq!(site_of("login.bank.co.uk"), "bank.co.uk");
        assert_eq!(host_of("https://www.GitHub.com/login?x=1").as_deref(), Some("github.com"));
        assert_eq!(host_of("androidapp://com.foo"), Some("com.foo".into()), "a package looks like a host; matching checks the scheme first");
        assert_eq!(site_from_package("com.github.android").as_deref(), Some("github.com"));
        assert_eq!(site_from_package("org.mozilla.firefox").as_deref(), Some("mozilla.org"));
        assert_eq!(site_from_package("github"), None);
    }

    #[test]
    fn keys_prefer_the_website() {
        assert_eq!(key(Some("m.facebook.com"), Some("com.android.chrome")).as_deref(), Some("web:facebook.com"));
        assert_eq!(key(None, Some("com.Foo.App")).as_deref(), Some("app:com.foo.app"));
        assert_eq!(key(None, None), None);
    }
}

//! **Logins with no website**: a Login or Password saved without a web address is never offered by
//! autofill (the phones and the browser extension match by website) and search finds it only by
//! name. Doctor lists them, suggests a website from the name or folder using the built-in site
//! catalog ("Chase" → chase.com, "E*TRADE" → etrade.com), and adds the ones you confirm in one go.
//! A login that's only for an Android app (an androidapp:// address) has what it needs.

use serde::Serialize;

use crate::secrets::SecretInfo;
use crate::store::SecretStore;
use crate::types::{self, FieldKind, SecretTypeCatalog, SecretTypeDefinition};
use crate::{bail, eq_ic, Error, Result};

/// The types autofill fills: a Login, and a Password (a website's password without a username).
pub const FILLABLE_TYPES: &[&str] = &["login", "password"];

/// A login without a website, and the one Keylo suggests.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct NoWebsite {
    pub name: String,
    pub leaf: String,
    pub folder: Option<String>,
    pub username: Option<String>,
    /// "https://chase.com", from the catalog site its name or folder names.
    pub suggested_url: Option<String>,
    /// The catalog site's name ("Chase").
    pub suggested_site: Option<String>,
}

fn website_field(t: &SecretTypeDefinition) -> Option<&types::FieldDefinition> {
    t.fields.iter().find(|f| f.kind == FieldKind::Url)
}

/// Whether a Login or Password has no address at all (no website, no app).
fn lacks_website(t: &SecretTypeDefinition, s: &SecretInfo) -> bool {
    !t.fields.iter().filter(|f| f.kind == FieldKind::Url).any(|f| s.fields.get(&f.id).is_some_and(|v| !types::addresses(v).is_empty()))
}

/// The suggestion for a secret's name: the catalog site it names, as ("https://site", "Site").
pub fn suggest(name: &str) -> Option<(String, String)> {
    let site = crate::account_kind::suggest_site(name)?;
    let domain = site.domains.first()?;
    Some((format!("https://{domain}"), site.name.clone()))
}

/// Every Login and Password with no website (links to other vaults aside: their addresses live
/// there), by name, each with a suggested website when its name or folder names a known site.
pub fn no_website(secrets: &[SecretInfo], all_types: &[SecretTypeDefinition]) -> Vec<NoWebsite> {
    let mut out: Vec<NoWebsite> = secrets
        .iter()
        .filter(|s| s.type_id.as_deref().is_some_and(|t| FILLABLE_TYPES.iter().any(|f| eq_ic(f, t))) && !crate::links::is_linked(s))
        .filter(|s| {
            let t = all_types.iter().find(|t| s.type_id.as_deref().is_some_and(|id| eq_ic(&t.id, id)));
            t.is_some_and(|t| website_field(t).is_some() && lacks_website(t, s))
        })
        .map(|s| {
            let suggestion = suggest(&s.name);
            NoWebsite {
                name: s.name.clone(),
                leaf: s.name.rsplit('/').next().unwrap_or(&s.name).to_string(),
                folder: s.category.clone(),
                username: s.username.clone(),
                suggested_url: suggestion.as_ref().map(|x| x.0.clone()),
                suggested_site: suggestion.map(|x| x.1),
            }
        })
        .collect();
    // The ones with a suggestion first (they're one click), then by name.
    out.sort_by(|a, b| a.suggested_url.is_none().cmp(&b.suggested_url.is_none()).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    out
}

/// A web address as typed ("chase.com", "https://secure.chase.com/login") made tidy: https:// when
/// no scheme is written. Refuses anything that isn't a web address with a dotted host.
pub fn clean_website(url: &str) -> Result<String> {
    let url = url.trim();
    if url.is_empty() || url.contains(char::is_whitespace) {
        bail!("'{url}' isn't a web address.");
    }
    let with_scheme = if url.contains("://") { url.to_string() } else { format!("https://{url}") };
    let a = crate::sites::parse(&with_scheme).ok_or_else(|| Error::msg(format!("'{url}' isn't a web address.")))?;
    if !matches!(a.scheme.as_str(), "https" | "http") || !(a.host.contains('.') || a.host == "localhost") {
        bail!("'{url}' isn't a web address.");
    }
    Ok(with_scheme)
}

/// Adds `url` to a Login's or Password's website (after any it already has). Reads the secret and
/// saves it again with the same values, folder, rules and style; only the website changes.
pub fn add_website(store: &SecretStore, catalog: &SecretTypeCatalog, name: &str, url: &str) -> Result<SecretInfo> {
    let url = if url.starts_with("androidapp://") { url.trim().to_string() } else { clean_website(url)? };
    let secret = store.get(name)?;
    let info = &secret.info;
    if !info.type_id.as_deref().is_some_and(|t| FILLABLE_TYPES.iter().any(|f| eq_ic(f, t))) {
        bail!("'{name}' isn't a login, so it has no website to set.");
    }
    if crate::links::is_linked(info) {
        bail!("'{name}' is a link: set its website in the vault it links to.");
    }
    let t = catalog.find(info.type_id.as_deref())?.ok_or_else(|| Error::msg(format!("'{name}' has a type Keylo doesn't know.")))?;
    let field = website_field(&t).ok_or_else(|| Error::msg(format!("'{name}' has no website field.")))?;
    let mut fields = types::read_fields(&t, info, &secret.value, false);
    let current = fields.get(&field.id).cloned().unwrap_or_default();
    if types::addresses(&current).iter().any(|a| eq_ic(a, &url)) {
        return Ok(info.clone());
    }
    let joined = if current.trim().is_empty() { url } else { format!("{}\n{url}", current.trim_end()) };
    fields.insert(field.id.clone(), joined);
    let draft = types::typed_draft(&t, info.name.rsplit('/').next().unwrap_or(&info.name), &fields, info.category.clone(), info.notes.clone(), info.icon.clone(), info.color.clone())?;
    store.save(&draft, Some(&info.name))
}

/// [`add_website`] for each (name, url): the names that got their website. Stops at the first
/// failure, reporting it with the secret's name.
pub fn add_websites(store: &SecretStore, catalog: &SecretTypeCatalog, pairs: &[(String, String)]) -> Result<Vec<String>> {
    let mut done = Vec::new();
    for (name, url) in pairs {
        match add_website(store, catalog, name, url) {
            Ok(_) => done.push(name.clone()),
            Err(e) if done.is_empty() => return Err(e),
            Err(e) => return Err(Error::msg(format!("Added {} website{}, then {name}: {e}", done.len(), if done.len() == 1 { "" } else { "s" }))),
        }
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;

    fn save(store: &SecretStore, name: &str, url: Option<&str>) {
        let t = SecretTypeCatalog::default().find(Some("login")).unwrap().unwrap();
        let mut f = std::collections::BTreeMap::from([("username".to_string(), "alex".to_string()), ("password".to_string(), "pw-1234567".to_string())]);
        if let Some(u) = url {
            f.insert("url".into(), u.into());
        }
        let leaf = name.rsplit('/').next().unwrap();
        let draft = types::typed_draft(&t, leaf, &f, crate::category::parent(name).map(str::to_string), Some("keep me".into()), None, None).unwrap();
        store.save(&draft, None).unwrap();
    }

    #[test]
    fn lists_logins_without_a_website_and_adds_them_in_one_pass() {
        let dir = testing::setup();
        let store = SecretStore::new(Some(&dir), Some(&testing::prefix()));
        let catalog = SecretTypeCatalog::in_dir(&dir);
        save(&store, "Personal/Chase", None);
        save(&store, "Investing/E-TRADE", None);
        save(&store, "Misc/thing", None);
        save(&store, "Work/github", Some("https://github.com"));
        save(&store, "Phone/bank app", Some("androidapp://com.bank.mobile"));

        let found = no_website(&store.list().unwrap(), &catalog.all().unwrap());
        let names: Vec<&str> = found.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["Investing/E-TRADE", "Personal/Chase", "Misc/thing"], "suggestions first; app logins have an address");
        assert_eq!(found[0].suggested_url.as_deref(), Some("https://etrade.com"));
        assert_eq!(found[1].suggested_site.as_deref(), Some("Chase"));
        assert_eq!(found[2].suggested_url, None);

        let pairs = vec![("Personal/Chase".to_string(), "https://chase.com".to_string()), ("Misc/thing".to_string(), "thing.example".to_string())];
        assert_eq!(add_websites(&store, &catalog, &pairs).unwrap().len(), 2);
        let chase = store.get("Personal/Chase").unwrap();
        assert_eq!(chase.info.fields["url"], "https://chase.com");
        assert_eq!(chase.info.notes.as_deref(), Some("keep me"));
        assert_eq!(chase.info.username.as_deref(), Some("alex"));
        let t = catalog.find(Some("login")).unwrap().unwrap();
        assert_eq!(types::read_fields(&t, &chase.info, &chase.value, false)["password"], "pw-1234567", "the password is kept");
        assert_eq!(store.get("Misc/thing").unwrap().info.fields["url"], "https://thing.example");

        // A second address goes after the first; the same one isn't added twice.
        add_website(&store, &catalog, "Work/github", "gist.github.com").unwrap();
        add_website(&store, &catalog, "Work/github", "https://gist.github.com").unwrap();
        assert_eq!(store.get("Work/github").unwrap().info.fields["url"], "https://github.com\nhttps://gist.github.com");
        assert_eq!(no_website(&store.list().unwrap(), &catalog.all().unwrap()).len(), 1);

        assert!(add_website(&store, &catalog, "Personal/Chase", "not a site").is_err());
        assert!(add_website(&store, &catalog, "Personal/Chase", "javascript:alert(1)").is_err());
        assert!(clean_website("ftp://x.com").is_err());
    }
}
